//! Offline validation of the reviewed NULS Mars PBFT mainnet genesis manifest.
//!
//! The production profile is PBFT with ML-DSA-87 validator identities.  This
//! tool validates the public manifest and produces a deterministic commitment;
//! it does not create keys, select validators, or activate a chain.  AIPOW
//! manifests are intentionally rejected here and remain testnet-only.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use nuls_core::{ChainId, CryptoSuite, NulsHash};
use nuls_crypto::{CryptoRegistry, SignatureBundle};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const MANIFEST_SCHEMA: &str = "nuls-mars.mainnet-genesis-manifest.v1";
const PBFT_PROTOCOL_VERSION: u32 = 3;
const PBFT_MLDSA87_PUBLIC_KEY_BYTES: usize = 2_592;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SEED_NODES: usize = 128;
const MAX_VALIDATORS: usize = 128;
const MAX_TEXT_LEN: usize = 2_048;
const MAX_EVIDENCE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const VALIDATOR_SET_EVIDENCE_FILE: &str = "validator-set-source.bin";
const CONSENSUS_EVIDENCE_FILE: &str = "consensus-source.bin";
const PROPOSER_SIGNER_EVIDENCE_FILE: &str = "proposer-signer-source.bin";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisManifest {
    #[serde(default)]
    template: bool,
    schema: String,
    protocol_version: u32,
    chain_id: u16,
    magic_number: u32,
    packing_interval_secs: u32,
    coinbase_unlock_height: u64,
    network: GenesisNetwork,
    pbft: GenesisPbft,
    release: ReleaseBinding,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisNetwork {
    p2p_port: u16,
    seed_nodes: Vec<String>,
    required_matching_peers: usize,
    min_peer_score: i32,
    confirmation_depth: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisPbft {
    economic_mode: String,
    view_change_timeout_ms: u64,
    governance_threshold: u8,
    emergency_threshold: u8,
    genesis_nodes: Vec<GenesisValidator>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisValidator {
    public_key: String,
    name: String,
    organization: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseBinding {
    validator_set_source_sha256: String,
    consensus_source_sha256: String,
    proposer_signer_source_sha256: String,
    finality_attestations: Vec<GenesisAttestation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisAttestation {
    validator_public_key: String,
    signature: String,
}

#[derive(Debug)]
struct Options {
    manifest_path: PathBuf,
    artifacts_dir: PathBuf,
    expected_sha256: Option<String>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("nuls-mainnet-genesis-check: {error}");
        process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let options = parse_options()?;
    let bytes = read_manifest(&options.manifest_path)?;
    let artifact_sha256 = sha256_hex(&bytes);
    if let Some(expected_sha256) = options.expected_sha256 {
        validate_sha256("--expected-sha256", &expected_sha256)?;
        if expected_sha256 != artifact_sha256 {
            return Err(format!(
                "genesis artifact digest mismatch: expected {expected_sha256}, got {artifact_sha256}"
            ));
        }
    }
    let manifest: GenesisManifest =
        serde_json::from_slice(&bytes).map_err(|error| format!("parse manifest JSON: {error}"))?;
    validate_manifest(&manifest)?;
    validate_release_evidence(&manifest.release, &options.artifacts_dir)?;
    let commitment = canonical_genesis_commitment(&manifest);
    println!(
        "{{\"valid\":true,\"schema\":\"{}\",\"protocol_version\":{},\"chain_id\":{},\"consensus\":\"pbft\",\"validators\":{},\"artifact_sha256\":\"{}\",\"genesis_commitment\":\"{}\"}}",
        MANIFEST_SCHEMA,
        manifest.protocol_version,
        manifest.chain_id,
        manifest.pbft.genesis_nodes.len(),
        artifact_sha256,
        hex_lower(commitment.as_bytes()),
    );
    Ok(())
}

fn parse_options() -> Result<Options, String> {
    let mut manifest_path = None;
    let mut artifacts_dir = None;
    let mut expected_sha256 = None;
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--manifest" => {
                manifest_path = Some(PathBuf::from(next_argument(&mut arguments, &argument)?))
            }
            "--artifacts" => {
                artifacts_dir = Some(PathBuf::from(next_argument(&mut arguments, &argument)?))
            }
            "--expected-sha256" => {
                expected_sha256 = Some(next_argument(&mut arguments, &argument)?)
            }
            "--help" | "-h" => return Err(usage()),
            _ => return Err(format!("unknown option {argument}\n{}", usage())),
        }
    }
    Ok(Options {
        manifest_path: manifest_path.ok_or_else(usage)?,
        artifacts_dir: artifacts_dir.ok_or_else(usage)?,
        expected_sha256,
    })
}

fn next_argument(
    arguments: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, String> {
    arguments
        .next()
        .ok_or_else(|| format!("{option} requires a value"))
}

fn usage() -> String {
    "usage: nuls-mainnet-genesis-check --manifest PATH --artifacts DIR [--expected-sha256 HEX]"
        .to_owned()
}

fn read_manifest(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("read manifest metadata {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest {} is not a bounded regular file",
            path.display()
        ));
    }
    fs::read(path).map_err(|error| format!("read manifest {}: {error}", path.display()))
}

fn validate_manifest(manifest: &GenesisManifest) -> Result<(), String> {
    if manifest.template {
        return Err(
            "non-production template manifest cannot be used as mainnet release material"
                .to_owned(),
        );
    }
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(format!("unsupported manifest schema {}", manifest.schema));
    }
    if manifest.protocol_version != PBFT_PROTOCOL_VERSION {
        return Err(format!(
            "manifest protocol_version must be {PBFT_PROTOCOL_VERSION}, got {}",
            manifest.protocol_version
        ));
    }
    if manifest.chain_id == 0 || manifest.magic_number == 0 {
        return Err("chain_id and magic_number must be nonzero".to_owned());
    }
    if manifest.packing_interval_secs < 2 {
        return Err("PBFT packing_interval_secs must be at least 2".to_owned());
    }
    ChainId::new(manifest.chain_id).map_err(|error| format!("invalid chain_id: {error}"))?;
    validate_network(&manifest.network, manifest.pbft.genesis_nodes.len())?;
    validate_pbft(&manifest.pbft)?;
    validate_release_binding(&manifest.release)?;
    validate_finality_attestations(manifest)
}

fn validate_network(network: &GenesisNetwork, validator_count: usize) -> Result<(), String> {
    if network.p2p_port == 0
        || network.seed_nodes.is_empty()
        || network.seed_nodes.len() > MAX_SEED_NODES
    {
        return Err("network requires 1..=128 seed_nodes and a nonzero p2p_port".to_owned());
    }
    if network.required_matching_peers == 0
        || network.required_matching_peers > network.seed_nodes.len() + validator_count
    {
        return Err("network.required_matching_peers is outside the bootstrap peer set".to_owned());
    }
    if network.min_peer_score < 0 {
        return Err("network.min_peer_score must be non-negative".to_owned());
    }
    let mut seen = HashSet::new();
    for seed in &network.seed_nodes {
        validate_seed_node(seed)?;
        if !seen.insert(seed.as_str()) {
            return Err(format!("duplicate seed node {seed}"));
        }
    }
    Ok(())
}

fn validate_seed_node(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_TEXT_LEN || value.chars().any(char::is_whitespace) {
        return Err(format!("invalid seed node {value:?}"));
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("seed node must be host:port: {value}"))?;
    if host.trim_matches(['[', ']']).is_empty() || port.parse::<u16>().unwrap_or(0) == 0 {
        return Err(format!("seed node must have a nonzero port: {value}"));
    }
    if matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]") {
        return Err(format!(
            "loopback seed node is not allowed in genesis: {value}"
        ));
    }
    if host.ends_with(".invalid")
        || host.contains("REQUIRED_")
        || host.contains("PLACEHOLDER")
        || host.contains("CHANGE_ME")
    {
        return Err(format!(
            "non-production placeholder seed node is not allowed in genesis: {value}"
        ));
    }
    Ok(())
}

fn validate_pbft(pbft: &GenesisPbft) -> Result<(), String> {
    if pbft.economic_mode != "no_coin" && pbft.economic_mode != "fixed_supply" {
        return Err("PBFT economic_mode must be no_coin or fixed_supply".to_owned());
    }
    if pbft.view_change_timeout_ms == 0 {
        return Err("PBFT view_change_timeout_ms must be nonzero".to_owned());
    }
    if pbft.genesis_nodes.len() < 4 || pbft.genesis_nodes.len() > MAX_VALIDATORS {
        return Err(format!(
            "PBFT mainnet requires 4..={} genesis validators, got {}",
            MAX_VALIDATORS,
            pbft.genesis_nodes.len()
        ));
    }
    let quorum = (pbft.genesis_nodes.len() * 2 / 3) + 1;
    if usize::from(pbft.governance_threshold) < quorum
        || usize::from(pbft.governance_threshold) > pbft.genesis_nodes.len()
        || usize::from(pbft.emergency_threshold) < quorum
        || usize::from(pbft.emergency_threshold) > pbft.genesis_nodes.len()
    {
        return Err(format!(
            "PBFT governance/emergency thresholds must be between quorum {quorum} and validator count {}",
            pbft.genesis_nodes.len()
        ));
    }
    let mut public_keys = HashSet::new();
    for validator in &pbft.genesis_nodes {
        validate_nonempty("PBFT validator name", &validator.name)?;
        validate_nonempty("PBFT validator organization", &validator.organization)?;
        let public_key = parse_nonzero_hex_array::<PBFT_MLDSA87_PUBLIC_KEY_BYTES>(
            "PBFT validator public_key",
            &validator.public_key,
        )?;
        if !public_keys.insert(public_key) {
            return Err("duplicate PBFT genesis validator public_key".to_owned());
        }
    }
    Ok(())
}

fn validate_release_binding(binding: &ReleaseBinding) -> Result<(), String> {
    validate_nonzero_sha256(
        "release.validator_set_source_sha256",
        &binding.validator_set_source_sha256,
    )?;
    validate_nonzero_sha256(
        "release.consensus_source_sha256",
        &binding.consensus_source_sha256,
    )?;
    validate_nonzero_sha256(
        "release.proposer_signer_source_sha256",
        &binding.proposer_signer_source_sha256,
    )?;
    if binding.finality_attestations.len() > MAX_VALIDATORS {
        return Err("release.finality_attestations exceeds validator bound".to_owned());
    }
    Ok(())
}

/// The three source digests are part of the signed genesis commitment.  A
/// releasable manifest is therefore not sufficient by itself: the external
/// evidence directory must provide the exact bytes whose digests were signed
/// by the finality quorum.  The fixed filenames make this binding unambiguous
/// and prevent a checklist or a copied manifest from being treated as proof.
fn validate_release_evidence(binding: &ReleaseBinding, artifacts_dir: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(artifacts_dir).map_err(|error| {
        format!(
            "read release evidence directory metadata {}: {error}",
            artifacts_dir.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "release evidence directory is not a regular directory: {}",
            artifacts_dir.display()
        ));
    }
    validate_evidence_file(
        artifacts_dir,
        VALIDATOR_SET_EVIDENCE_FILE,
        &binding.validator_set_source_sha256,
    )?;
    validate_evidence_file(
        artifacts_dir,
        CONSENSUS_EVIDENCE_FILE,
        &binding.consensus_source_sha256,
    )?;
    validate_evidence_file(
        artifacts_dir,
        PROPOSER_SIGNER_EVIDENCE_FILE,
        &binding.proposer_signer_source_sha256,
    )?;
    Ok(())
}

fn validate_evidence_file(
    artifacts_dir: &Path,
    name: &str,
    expected_sha256: &str,
) -> Result<(), String> {
    let path = artifacts_dir.join(name);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| format!("read required release evidence {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || metadata.len() > MAX_EVIDENCE_FILE_BYTES
    {
        return Err(format!(
            "required release evidence must be a bounded regular file: {}",
            path.display()
        ));
    }
    let actual_sha256 = sha256_hex(
        &fs::read(&path)
            .map_err(|error| format!("read release evidence {}: {error}", path.display()))?,
    );
    if actual_sha256 != expected_sha256 {
        return Err(format!(
            "release evidence digest mismatch for {name}: expected {expected_sha256}, got {actual_sha256}"
        ));
    }
    Ok(())
}

fn validate_finality_attestations(manifest: &GenesisManifest) -> Result<(), String> {
    let quorum = (manifest.pbft.genesis_nodes.len() * 2 / 3) + 1;
    if manifest.release.finality_attestations.len() < quorum {
        return Err(format!(
            "mainnet genesis requires at least {quorum} PBFT finality attestations"
        ));
    }
    let validator_keys = manifest
        .pbft
        .genesis_nodes
        .iter()
        .map(|validator| validator.public_key.as_str())
        .collect::<HashSet<_>>();
    let mut attesting_keys = HashSet::new();
    let message = finality_attestation_message(manifest);
    let registry = CryptoRegistry::new();
    for attestation in &manifest.release.finality_attestations {
        if !validator_keys.contains(attestation.validator_public_key.as_str()) {
            return Err("PBFT finality attestation is not from a genesis validator".to_owned());
        }
        if !attesting_keys.insert(attestation.validator_public_key.as_str()) {
            return Err("duplicate PBFT finality attestation validator".to_owned());
        }
        let public_key = parse_nonzero_hex_array::<PBFT_MLDSA87_PUBLIC_KEY_BYTES>(
            "PBFT attestation validator_public_key",
            &attestation.validator_public_key,
        )?;
        let signature = decode_hex(&attestation.signature)?;
        if signature.len() != 4_627 {
            return Err("PBFT finality attestation signature must be 4627 bytes".to_owned());
        }
        registry
            .verify(
                &message,
                &SignatureBundle {
                    suite: CryptoSuite::PqHigh,
                    public_key: public_key.to_vec(),
                    signature,
                },
            )
            .map_err(|error| format!("invalid PBFT finality attestation signature: {error}"))?;
    }
    Ok(())
}

fn finality_attestation_message(manifest: &GenesisManifest) -> Vec<u8> {
    let mut message = b"nuls-mars:mainnet-genesis:pbft-attestation:v1".to_vec();
    message.extend_from_slice(canonical_genesis_commitment(manifest).as_bytes());
    message
}

fn canonical_genesis_commitment(manifest: &GenesisManifest) -> NulsHash {
    let mut bytes = b"nuls-mars:mainnet-genesis:pbft:v1".to_vec();
    push_u32(&mut bytes, manifest.protocol_version);
    push_u16(&mut bytes, manifest.chain_id);
    push_u32(&mut bytes, manifest.magic_number);
    push_u32(&mut bytes, manifest.packing_interval_secs);
    push_u64(&mut bytes, manifest.coinbase_unlock_height);

    let mut seeds = manifest.network.seed_nodes.iter().collect::<Vec<_>>();
    seeds.sort_unstable();
    push_u32(
        &mut bytes,
        u32::try_from(seeds.len()).expect("bounded seed count"),
    );
    for seed in seeds {
        push_field(&mut bytes, seed);
    }
    push_u16(&mut bytes, manifest.network.p2p_port);
    push_u64(
        &mut bytes,
        u64::try_from(manifest.network.required_matching_peers).expect("bounded peer count"),
    );
    push_u64(&mut bytes, manifest.network.min_peer_score as u64);
    push_u64(&mut bytes, manifest.network.confirmation_depth);

    push_field(&mut bytes, &manifest.pbft.economic_mode);
    push_u64(&mut bytes, manifest.pbft.view_change_timeout_ms);
    bytes.push(manifest.pbft.governance_threshold);
    bytes.push(manifest.pbft.emergency_threshold);
    let mut validators = manifest.pbft.genesis_nodes.iter().collect::<Vec<_>>();
    validators.sort_unstable_by(|left, right| left.public_key.cmp(&right.public_key));
    push_u32(
        &mut bytes,
        u32::try_from(validators.len()).expect("bounded validator count"),
    );
    for validator in validators {
        for field in [
            &validator.public_key,
            &validator.name,
            &validator.organization,
        ] {
            push_field(&mut bytes, field);
        }
    }
    for field in [
        &manifest.release.validator_set_source_sha256,
        &manifest.release.consensus_source_sha256,
        &manifest.release.proposer_signer_source_sha256,
    ] {
        push_field(&mut bytes, field);
    }
    NulsHash::digest(bytes)
}

fn push_field(out: &mut Vec<u8>, value: &str) {
    push_u32(
        out,
        u32::try_from(value.len()).expect("manifest field length is bounded"),
    );
    out.extend_from_slice(value.as_bytes());
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn parse_nonzero_hex_array<const N: usize>(name: &str, value: &str) -> Result<[u8; N], String> {
    let bytes = decode_hex(value)?;
    let bytes: [u8; N] = bytes
        .try_into()
        .map_err(|_| format!("{name} must be exactly {N} bytes"))?;
    if bytes == [0; N] {
        return Err(format!("{name} must not be all zero"));
    }
    if value != hex_lower(&bytes) {
        return Err(format!("{name} must use canonical lowercase hex"));
    }
    Ok(bytes)
}

fn validate_nonempty(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_TEXT_LEN || value.chars().any(char::is_control) {
        return Err(format!("{name} must be nonempty bounded text"));
    }
    Ok(())
}

fn validate_nonzero_sha256(name: &str, value: &str) -> Result<(), String> {
    validate_sha256(name, value)?;
    if value.bytes().all(|byte| byte == b'0') {
        return Err(format!("{name} must not be all zero"));
    }
    let first = value.as_bytes()[0];
    if value.as_bytes().iter().all(|byte| *byte == first) {
        return Err(format!("{name} must contain an evidence-derived digest"));
    }
    Ok(())
}

fn validate_sha256(name: &str, value: &str) -> Result<(), String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{name} must be a 32-byte SHA-256 hex digest"));
    }
    if value != value.to_ascii_lowercase() {
        return Err(format!("{name} must use canonical lowercase hex"));
    }
    Ok(())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("hex value has an odd length".to_owned());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?))
        .collect()
}

fn hex_nibble(value: u8) -> Result<u8, String> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err("hex value contains a non-hex character".to_owned()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_crypto::KeyPair;

    #[test]
    fn pbft_manifest_is_deterministic_and_requires_pq_validators() {
        let mut manifest = valid_manifest();
        validate_manifest(&manifest).unwrap();
        let commitment = canonical_genesis_commitment(&manifest);
        manifest.pbft.genesis_nodes.swap(0, 1);
        assert_eq!(canonical_genesis_commitment(&manifest), commitment);
        validate_manifest(&manifest).unwrap();

        manifest.pbft.genesis_nodes[1].public_key = "aa".repeat(32);
        assert!(validate_manifest(&manifest)
            .unwrap_err()
            .contains("must be exactly 2592 bytes"));
    }

    #[test]
    fn aipow_field_is_not_accepted_by_the_mainnet_schema() {
        let json = br#"{
          "schema":"nuls-mars.mainnet-genesis-manifest.v1",
          "protocol_version":3,
          "chain_id":1,
          "magic_number":1,
          "packing_interval_secs":1,
          "coinbase_unlock_height":1,
          "network":{"p2p_port":18000,"seed_nodes":["seed.example:18000"],"required_matching_peers":1,"min_peer_score":1,"confirmation_depth":1},
          "aipow":{},
          "release":{}
        }"#;
        assert!(serde_json::from_slice::<GenesisManifest>(json).is_err());
    }

    #[test]
    fn non_production_template_is_rejected_before_other_material_checks() {
        let mut manifest = valid_manifest();
        manifest.template = true;
        assert!(validate_manifest(&manifest)
            .unwrap_err()
            .contains("non-production template"));
    }

    #[test]
    fn placeholder_seed_node_is_rejected() {
        let mut manifest = valid_manifest();
        manifest.network.seed_nodes[0] = "seed.example.invalid:18000".to_owned();
        assert!(validate_manifest(&manifest)
            .unwrap_err()
            .contains("placeholder seed node"));
    }

    #[test]
    fn external_evidence_bytes_must_match_the_finality_bound_digests() {
        let manifest = valid_manifest();
        let directory = std::env::temp_dir().join(format!(
            "nuls-mars-genesis-evidence-check-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        fs::write(
            directory.join(VALIDATOR_SET_EVIDENCE_FILE),
            b"unit-test-validator-set-evidence",
        )
        .unwrap();
        fs::write(
            directory.join(CONSENSUS_EVIDENCE_FILE),
            b"unit-test-consensus-evidence",
        )
        .unwrap();
        fs::write(
            directory.join(PROPOSER_SIGNER_EVIDENCE_FILE),
            b"unit-test-signer-evidence",
        )
        .unwrap();

        validate_release_evidence(&manifest.release, &directory).unwrap();
        fs::write(directory.join(CONSENSUS_EVIDENCE_FILE), b"tampered").unwrap();
        assert!(validate_release_evidence(&manifest.release, &directory)
            .unwrap_err()
            .contains("release evidence digest mismatch"));
        fs::remove_dir_all(directory).unwrap();
    }

    fn valid_manifest() -> GenesisManifest {
        let keypairs = (1..=4)
            .map(|seed| KeyPair::from_pq_high_seed([seed; 32]))
            .collect::<Vec<_>>();
        let mut manifest = GenesisManifest {
            template: false,
            schema: MANIFEST_SCHEMA.to_owned(),
            protocol_version: PBFT_PROTOCOL_VERSION,
            chain_id: 1,
            magic_number: 1,
            packing_interval_secs: 2,
            coinbase_unlock_height: 1_000,
            network: GenesisNetwork {
                p2p_port: 18_000,
                seed_nodes: vec![
                    "seed-a.example.test:18000".to_owned(),
                    "seed-b.example.test:18000".to_owned(),
                ],
                required_matching_peers: 3,
                min_peer_score: 1,
                confirmation_depth: 6,
            },
            pbft: GenesisPbft {
                economic_mode: "no_coin".to_owned(),
                view_change_timeout_ms: 5_000,
                governance_threshold: 3,
                emergency_threshold: 3,
                genesis_nodes: keypairs
                    .iter()
                    .enumerate()
                    .map(|(index, keypair)| GenesisValidator {
                        public_key: hex_lower(&keypair.public_key()),
                        name: format!("validator-{}", index + 1),
                        organization: format!("org-{}", index + 1),
                    })
                    .collect(),
            },
            release: ReleaseBinding {
                validator_set_source_sha256: sha256_hex(b"unit-test-validator-set-evidence"),
                consensus_source_sha256: sha256_hex(b"unit-test-consensus-evidence"),
                proposer_signer_source_sha256: sha256_hex(b"unit-test-signer-evidence"),
                finality_attestations: Vec::new(),
            },
        };
        let message = finality_attestation_message(&manifest);
        let registry = CryptoRegistry::new();
        manifest.release.finality_attestations = keypairs
            .iter()
            .map(|keypair| {
                let signature = registry.sign(keypair, &message).unwrap();
                GenesisAttestation {
                    validator_public_key: hex_lower(&keypair.public_key()),
                    signature: hex_lower(&signature.signature),
                }
            })
            .collect();
        manifest
    }

    #[test]
    fn pbft_manifest_rejects_interval_below_runtime_minimum() {
        let mut manifest = valid_manifest();
        manifest.packing_interval_secs = 1;
        assert!(validate_manifest(&manifest)
            .unwrap_err()
            .contains("PBFT packing_interval_secs must be at least 2"));
    }
}
