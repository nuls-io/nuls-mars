//! Offline validation for the AIPOW v3 production-admission bundle.
//!
//! This utility verifies local artifact digests and trusted auditor signatures.
//! It never activates a fork, alters node configuration, or changes the v2
//! production gate.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process;

use nuls_core::{CryptoSuite, NulsHash};
use nuls_crypto::{CryptoRegistry, SignatureBundle};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MANIFEST_SCHEMA: &str = "nuls-mars.aipow-v3-admission-manifest.v1";
const AIPOW_V3_PROTOCOL_VERSION: u32 = 3;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionManifest {
    schema: String,
    protocol_version: u32,
    activation: ActivationPlan,
    work_algorithm: VersionedComponent,
    rfc9381_verifier: VersionedComponent,
    benchmarks: Vec<BenchmarkReport>,
    audits: Vec<AuditAttestation>,
    governance: GovernanceProof,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationPlan {
    mode: ActivationMode,
    network_magic: u32,
    activation_height: u64,
    minimum_finalized_height: u64,
    genesis_manifest_file: String,
    genesis_manifest_sha256: String,
    migration_tool_sha256: Option<String>,
    rollback_plan_url: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum ActivationMode {
    FreshGenesis,
    HardFork,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionedComponent {
    id: String,
    source_revision: String,
    source_sha256: String,
    lockfile_sha256: String,
    vector_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchmarkReport {
    artifact_file: String,
    artifact_sha256: String,
    public_url: String,
    hardware_class: HardwareClass,
    vendor: String,
    device_model: String,
    operating_system: String,
    driver: String,
    compiler: String,
    power_limit_watts: u32,
    source_revision: String,
    source_sha256: String,
    lockfile_sha256: String,
    rfc9381_verifier_id: String,
    rfc9381_verifier_source_sha256: String,
    dataset_epoch: u64,
    samples: u32,
    median_throughput: u64,
    p95_throughput: u64,
    throughput_unit: String,
    verifier_p95_micros: u64,
    peak_memory_bytes: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
enum HardwareClass {
    Gpu,
    Cpu,
    Asic,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BenchmarkArtifact {
    schema: String,
    work_algorithm_id: String,
    source_revision: String,
    source_sha256: String,
    lockfile_sha256: String,
    rfc9381_verifier_id: String,
    rfc9381_verifier_source_sha256: String,
    hardware_class: HardwareClass,
    vendor: String,
    device_model: String,
    operating_system: String,
    driver: String,
    compiler: String,
    power_limit_watts: u32,
    dataset_epoch: u64,
    samples: u32,
    median_throughput: u64,
    p95_throughput: u64,
    throughput_unit: String,
    verifier_p95_micros: u64,
    peak_memory_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditAttestation {
    auditor_id: String,
    scope: AuditScope,
    report_file: String,
    report_sha256: String,
    public_url: String,
    signature: DetachedSignature,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
enum AuditScope {
    AipowWorkAlgorithm,
    Rfc9381Verifier,
}

impl AuditScope {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::AipowWorkAlgorithm => "aipow-work-algorithm",
            Self::Rfc9381Verifier => "rfc9381-verifier",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetachedSignature {
    suite: String,
    public_key_hex: String,
    signature_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GovernanceProof {
    finalized_proposal_tx_hash: String,
    finality_certificate_sha256: String,
    certificate_file: String,
    certificate_sha256: String,
    public_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrustedAuditor {
    suite: CryptoSuite,
    public_key: Vec<u8>,
}

#[derive(Debug)]
struct Options {
    manifest_path: PathBuf,
    artifacts_dir: Option<PathBuf>,
    trusted_auditors: Vec<TrustedAuditor>,
    print_audit_subject: Option<usize>,
    print_genesis_artifact: bool,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("aipow-v3-admission-check: {error}");
        process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let options = parse_options()?;
    let manifest = read_manifest(&options.manifest_path)?;
    if options.print_genesis_artifact {
        println!(
            "{}\t{}",
            manifest.activation.genesis_manifest_file, manifest.activation.genesis_manifest_sha256
        );
        return Ok(());
    }
    if let Some(audit_index) = options.print_audit_subject {
        let audit = manifest
            .audits
            .get(audit_index)
            .ok_or_else(|| format!("audit index {audit_index} is out of range"))?;
        println!(
            "{}",
            hex_encode(audit_signature_subject(&manifest, audit).as_bytes())
        );
        return Ok(());
    }
    validate_manifest(
        &manifest,
        options
            .artifacts_dir
            .as_deref()
            .expect("checker command requires artifacts_dir"),
        &options.trusted_auditors,
    )?;
    println!(
        "{{\"valid\":true,\"schema\":\"{}\",\"protocol_version\":{},\"activation_height\":{}}}",
        MANIFEST_SCHEMA, manifest.protocol_version, manifest.activation.activation_height
    );
    Ok(())
}

fn parse_options() -> Result<Options, String> {
    let mut manifest_path = None;
    let mut artifacts_dir = None;
    let mut trusted_auditors = Vec::new();
    let mut print_audit_subject = None;
    let mut print_genesis_artifact = false;
    let mut arguments = env::args().skip(1);

    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--manifest" => {
                manifest_path = Some(PathBuf::from(next_argument(&mut arguments, &argument)?))
            }
            "--artifacts-dir" => {
                artifacts_dir = Some(PathBuf::from(next_argument(&mut arguments, &argument)?))
            }
            "--trusted-auditor" => trusted_auditors.push(parse_trusted_auditor(&next_argument(
                &mut arguments,
                &argument,
            )?)?),
            "--print-audit-subject" => {
                let value = next_argument(&mut arguments, &argument)?;
                print_audit_subject = Some(
                    value
                        .parse()
                        .map_err(|_| format!("invalid audit index {value}"))?,
                );
            }
            "--print-genesis-artifact" => print_genesis_artifact = true,
            "--help" | "-h" => return Err(usage()),
            _ => return Err(format!("unknown option {argument}\n{}", usage())),
        }
    }

    let manifest_path = manifest_path.ok_or_else(usage)?;
    if print_audit_subject.is_some() && print_genesis_artifact {
        return Err(
            "--print-audit-subject and --print-genesis-artifact are mutually exclusive".to_owned(),
        );
    }
    let print_only = print_audit_subject.is_some() || print_genesis_artifact;
    if !print_only && artifacts_dir.is_none() {
        return Err(usage());
    }
    if !print_only && trusted_auditors.is_empty() {
        return Err(format!(
            "at least one --trusted-auditor is required\n{}",
            usage()
        ));
    }
    Ok(Options {
        manifest_path,
        artifacts_dir,
        trusted_auditors,
        print_audit_subject,
        print_genesis_artifact,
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
    "usage: aipow-v3-admission-check --manifest PATH [--print-audit-subject INDEX | --print-genesis-artifact | --artifacts-dir DIR --trusted-auditor SUITE:PUBLIC_KEY_HEX [--trusted-auditor ...]]".to_owned()
}

fn parse_trusted_auditor(value: &str) -> Result<TrustedAuditor, String> {
    let (suite, public_key_hex) = value
        .split_once(':')
        .ok_or_else(|| "trusted auditor must be SUITE:PUBLIC_KEY_HEX".to_owned())?;
    Ok(TrustedAuditor {
        suite: parse_crypto_suite(suite)?,
        public_key: decode_hex(public_key_hex)?,
    })
}

fn read_manifest(path: &Path) -> Result<AdmissionManifest, String> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("read manifest metadata {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest {} is not a bounded regular file",
            path.display()
        ));
    }
    let bytes =
        fs::read(path).map_err(|error| format!("read manifest {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("parse manifest JSON: {error}"))
}

fn validate_manifest(
    manifest: &AdmissionManifest,
    artifacts_dir: &Path,
    trusted_auditors: &[TrustedAuditor],
) -> Result<(), String> {
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(format!("unsupported manifest schema {}", manifest.schema));
    }
    if manifest.protocol_version != AIPOW_V3_PROTOCOL_VERSION {
        return Err(format!(
            "manifest protocol_version must be {AIPOW_V3_PROTOCOL_VERSION}, got {}",
            manifest.protocol_version
        ));
    }
    validate_activation(&manifest.activation, artifacts_dir)?;
    validate_component("work_algorithm", &manifest.work_algorithm)?;
    validate_component("rfc9381_verifier", &manifest.rfc9381_verifier)?;
    if manifest.work_algorithm.id == "sha3-256-v1" {
        return Err("v3 admission cannot approve sha3-256-v1".to_owned());
    }
    if manifest.rfc9381_verifier.id.contains("experimental") {
        return Err("v3 admission cannot approve an experimental RFC 9381 verifier".to_owned());
    }

    let mut hardware_classes = HashSet::new();
    let mut gpu_vendors = HashSet::new();
    for benchmark in &manifest.benchmarks {
        validate_benchmark(
            benchmark,
            &manifest.work_algorithm,
            &manifest.rfc9381_verifier,
            artifacts_dir,
        )?;
        if benchmark.hardware_class == HardwareClass::Gpu {
            gpu_vendors.insert(benchmark.vendor.trim().to_ascii_lowercase());
        }
        hardware_classes.insert(&benchmark.hardware_class);
    }
    if gpu_vendors.len() < 2 {
        return Err(
            "admission requires benchmark reports from at least two GPU vendors".to_owned(),
        );
    }
    for required in [HardwareClass::Cpu, HardwareClass::Asic] {
        if !hardware_classes.contains(&required) {
            return Err(format!(
                "admission requires a representative {} benchmark report",
                hardware_class_name(&required)
            ));
        }
    }

    let mut audit_scopes = HashSet::new();
    for audit in &manifest.audits {
        validate_audit(manifest, audit, artifacts_dir, trusted_auditors)?;
        audit_scopes.insert(&audit.scope);
    }
    for required in [AuditScope::AipowWorkAlgorithm, AuditScope::Rfc9381Verifier] {
        if !audit_scopes.contains(&required) {
            return Err(format!(
                "admission requires an independent audit for {}",
                required.as_str()
            ));
        }
    }
    validate_governance(&manifest.governance, artifacts_dir)
}

fn validate_activation(activation: &ActivationPlan, artifacts_dir: &Path) -> Result<(), String> {
    if activation.network_magic == 0 {
        return Err("activation network_magic must be nonzero".to_owned());
    }
    if activation.minimum_finalized_height == 0
        || activation.activation_height <= activation.minimum_finalized_height
    {
        return Err(
            "activation_height must be greater than a nonzero minimum_finalized_height".to_owned(),
        );
    }
    validate_sha256(
        "activation.genesis_manifest_sha256",
        &activation.genesis_manifest_sha256,
    )?;
    verify_artifact(
        artifacts_dir,
        &activation.genesis_manifest_file,
        &activation.genesis_manifest_sha256,
    )?;
    validate_public_url(
        "activation.rollback_plan_url",
        &activation.rollback_plan_url,
    )?;
    match activation.mode {
        ActivationMode::FreshGenesis if activation.migration_tool_sha256.is_some() => {
            Err("fresh-genesis activation must not declare a migration tool".to_owned())
        }
        ActivationMode::HardFork => {
            let migration = activation
                .migration_tool_sha256
                .as_deref()
                .ok_or("hard-fork activation requires migration_tool_sha256")?;
            validate_sha256("activation.migration_tool_sha256", migration)
        }
        ActivationMode::FreshGenesis => Ok(()),
    }
}

fn validate_component(name: &str, component: &VersionedComponent) -> Result<(), String> {
    validate_nonempty(&format!("{name}.id"), &component.id)?;
    validate_nonempty(
        &format!("{name}.source_revision"),
        &component.source_revision,
    )?;
    validate_sha256(&format!("{name}.source_sha256"), &component.source_sha256)?;
    validate_sha256(
        &format!("{name}.lockfile_sha256"),
        &component.lockfile_sha256,
    )?;
    validate_sha256(&format!("{name}.vector_sha256"), &component.vector_sha256)
}

fn validate_benchmark(
    benchmark: &BenchmarkReport,
    work_algorithm: &VersionedComponent,
    rfc9381_verifier: &VersionedComponent,
    artifacts_dir: &Path,
) -> Result<(), String> {
    for (name, value) in [
        ("benchmark.vendor", &benchmark.vendor),
        ("benchmark.device_model", &benchmark.device_model),
        ("benchmark.operating_system", &benchmark.operating_system),
        ("benchmark.driver", &benchmark.driver),
        ("benchmark.compiler", &benchmark.compiler),
        ("benchmark.source_revision", &benchmark.source_revision),
        ("benchmark.throughput_unit", &benchmark.throughput_unit),
    ] {
        validate_nonempty(name, value)?;
    }
    if benchmark.power_limit_watts == 0
        || benchmark.samples < 30
        || benchmark.median_throughput == 0
        || benchmark.p95_throughput == 0
        || benchmark.verifier_p95_micros == 0
        || benchmark.peak_memory_bytes == 0
    {
        return Err("benchmark is missing a positive power, sample, throughput, verifier, or memory measurement".to_owned());
    }
    if benchmark.source_revision != work_algorithm.source_revision
        || benchmark.source_sha256 != work_algorithm.source_sha256
        || benchmark.lockfile_sha256 != work_algorithm.lockfile_sha256
    {
        return Err(
            "benchmark source and lockfile identifiers must match work_algorithm".to_owned(),
        );
    }
    if benchmark.rfc9381_verifier_id != rfc9381_verifier.id
        || benchmark.rfc9381_verifier_source_sha256 != rfc9381_verifier.source_sha256
    {
        return Err("benchmark verifier identifiers must match rfc9381_verifier".to_owned());
    }
    validate_sha256("benchmark.artifact_sha256", &benchmark.artifact_sha256)?;
    validate_public_url("benchmark.public_url", &benchmark.public_url)?;
    let bytes = verified_artifact_bytes(
        artifacts_dir,
        &benchmark.artifact_file,
        &benchmark.artifact_sha256,
    )?;
    let artifact: BenchmarkArtifact = serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "parse benchmark artifact {}: {error}",
            benchmark.artifact_file
        )
    })?;
    validate_benchmark_artifact(benchmark, work_algorithm, rfc9381_verifier, &artifact)
}

fn validate_benchmark_artifact(
    benchmark: &BenchmarkReport,
    work_algorithm: &VersionedComponent,
    rfc9381_verifier: &VersionedComponent,
    artifact: &BenchmarkArtifact,
) -> Result<(), String> {
    if artifact.schema != "nuls-mars.aipow-hardware-benchmark.v1" {
        return Err("benchmark artifact has an unsupported schema".to_owned());
    }
    let matches_manifest = artifact.work_algorithm_id == work_algorithm.id
        && artifact.source_revision == benchmark.source_revision
        && artifact.source_sha256 == benchmark.source_sha256
        && artifact.lockfile_sha256 == benchmark.lockfile_sha256
        && artifact.rfc9381_verifier_id == rfc9381_verifier.id
        && artifact.rfc9381_verifier_source_sha256 == benchmark.rfc9381_verifier_source_sha256
        && artifact.hardware_class == benchmark.hardware_class
        && artifact.vendor == benchmark.vendor
        && artifact.device_model == benchmark.device_model
        && artifact.operating_system == benchmark.operating_system
        && artifact.driver == benchmark.driver
        && artifact.compiler == benchmark.compiler
        && artifact.power_limit_watts == benchmark.power_limit_watts
        && artifact.dataset_epoch == benchmark.dataset_epoch
        && artifact.samples == benchmark.samples
        && artifact.median_throughput == benchmark.median_throughput
        && artifact.p95_throughput == benchmark.p95_throughput
        && artifact.throughput_unit == benchmark.throughput_unit
        && artifact.verifier_p95_micros == benchmark.verifier_p95_micros
        && artifact.peak_memory_bytes == benchmark.peak_memory_bytes;
    if !matches_manifest {
        return Err("benchmark artifact fields do not match the admission manifest".to_owned());
    }
    Ok(())
}

fn validate_audit(
    manifest: &AdmissionManifest,
    audit: &AuditAttestation,
    artifacts_dir: &Path,
    trusted_auditors: &[TrustedAuditor],
) -> Result<(), String> {
    validate_nonempty("audit.auditor_id", &audit.auditor_id)?;
    validate_sha256("audit.report_sha256", &audit.report_sha256)?;
    validate_public_url("audit.public_url", &audit.public_url)?;
    verify_artifact(artifacts_dir, &audit.report_file, &audit.report_sha256)?;

    let suite = parse_crypto_suite(&audit.signature.suite)?;
    let public_key = decode_hex(&audit.signature.public_key_hex)?;
    if !trusted_auditors.iter().any(|trusted| {
        trusted.suite == suite && trusted.public_key.as_slice() == public_key.as_slice()
    }) {
        return Err(format!(
            "audit {} is not signed by a trusted auditor",
            audit.auditor_id
        ));
    }
    let signature = SignatureBundle {
        suite,
        public_key,
        signature: decode_hex(&audit.signature.signature_hex)?,
    };
    CryptoRegistry::new()
        .verify(
            audit_signature_subject(manifest, audit).as_bytes(),
            &signature,
        )
        .map_err(|_| {
            format!(
                "audit signature verification failed for {}",
                audit.auditor_id
            )
        })
}

fn validate_governance(governance: &GovernanceProof, artifacts_dir: &Path) -> Result<(), String> {
    validate_sha256(
        "governance.finalized_proposal_tx_hash",
        &governance.finalized_proposal_tx_hash,
    )?;
    validate_sha256(
        "governance.finality_certificate_sha256",
        &governance.finality_certificate_sha256,
    )?;
    validate_sha256(
        "governance.certificate_sha256",
        &governance.certificate_sha256,
    )?;
    validate_public_url("governance.public_url", &governance.public_url)?;
    verify_artifact(
        artifacts_dir,
        &governance.certificate_file,
        &governance.certificate_sha256,
    )
}

fn audit_signature_subject(manifest: &AdmissionManifest, audit: &AuditAttestation) -> NulsHash {
    let mut bytes = b"nuls-mars:aipow-v3:audit-attestation:v1".to_vec();
    for field in [
        manifest.protocol_version.to_string(),
        manifest.work_algorithm.id.clone(),
        manifest.work_algorithm.source_sha256.clone(),
        manifest.rfc9381_verifier.id.clone(),
        manifest.rfc9381_verifier.source_sha256.clone(),
        audit.scope.as_str().to_owned(),
        audit.auditor_id.clone(),
        audit.report_sha256.clone(),
    ] {
        let length = u32::try_from(field.len()).expect("bounded manifest field length");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(field.as_bytes());
    }
    NulsHash::digest(bytes)
}

fn verify_artifact(
    artifacts_dir: &Path,
    artifact_file: &str,
    expected_sha256: &str,
) -> Result<(), String> {
    let _ = verified_artifact_bytes(artifacts_dir, artifact_file, expected_sha256)?;
    Ok(())
}

fn verified_artifact_bytes(
    artifacts_dir: &Path,
    artifact_file: &str,
    expected_sha256: &str,
) -> Result<Vec<u8>, String> {
    let relative_path = Path::new(artifact_file);
    if artifact_file.is_empty()
        || relative_path.is_absolute()
        || relative_path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(format!(
            "artifact path {artifact_file:?} must be a safe relative path"
        ));
    }
    let path = artifacts_dir.join(relative_path);
    let metadata = fs::metadata(&path)
        .map_err(|error| format!("read artifact metadata {}: {error}", path.display()))?;
    if !metadata.is_file() || metadata.len() > MAX_ARTIFACT_BYTES {
        return Err(format!(
            "artifact {} is not a bounded regular file",
            path.display()
        ));
    }
    let bytes =
        fs::read(&path).map_err(|error| format!("read artifact {}: {error}", path.display()))?;
    let actual = sha256_hex(&bytes);
    if actual != expected_sha256 {
        return Err(format!(
            "artifact digest mismatch for {}: expected {}, got {}",
            artifact_file, expected_sha256, actual
        ));
    }
    Ok(bytes)
}

fn validate_nonempty(name: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    Ok(())
}

fn validate_public_url(name: &str, value: &str) -> Result<(), String> {
    if !value.starts_with("https://") || value.chars().any(char::is_whitespace) {
        return Err(format!("{name} must be a whitespace-free https URL"));
    }
    Ok(())
}

fn validate_sha256(name: &str, value: &str) -> Result<(), String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{name} must be a 32-byte SHA-256 hex digest"));
    }
    Ok(())
}

fn parse_crypto_suite(value: &str) -> Result<CryptoSuite, String> {
    match value {
        "ed25519" => Ok(CryptoSuite::Ed25519),
        "pq-standard" => Ok(CryptoSuite::PqStandard),
        _ => Err(format!("unsupported auditor signature suite {value}")),
    }
}

fn hardware_class_name(class: &HardwareClass) -> &'static str {
    match class {
        HardwareClass::Gpu => "GPU",
        HardwareClass::Cpu => "CPU",
        HardwareClass::Asic => "ASIC",
    }
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("hex value has an odd length".to_owned());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_nibble(pair[0])?;
            let low = hex_nibble(pair[1])?;
            Ok((high << 4) | low)
        })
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
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut output, "{byte:02x}").expect("write to String cannot fail");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_crypto::KeyPair;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn validates_signed_multivendor_bundle_and_rejects_missing_asic() {
        let directory = std::env::temp_dir().join(format!(
            "nuls-mars-aipow-admission-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();

        fs::write(directory.join("algorithm-audit.pdf"), "algorithm audit").unwrap();
        fs::write(directory.join("vrf-audit.pdf"), "vrf audit").unwrap();
        fs::write(directory.join("governance.cert"), "finality certificate").unwrap();
        fs::write(directory.join("genesis-manifest.json"), "genesis manifest").unwrap();

        let algorithm_digest = "11".repeat(32);
        let verifier_digest = "22".repeat(32);
        let lockfile_digest = "33".repeat(32);
        let component = |id: &str, digest: &str| VersionedComponent {
            id: id.to_owned(),
            source_revision: "abc123".to_owned(),
            source_sha256: digest.to_owned(),
            lockfile_sha256: lockfile_digest.clone(),
            vector_sha256: "44".repeat(32),
        };
        let benchmark = |file: &str, class: HardwareClass, vendor: &str| {
            let artifact = BenchmarkArtifact {
                schema: "nuls-mars.aipow-hardware-benchmark.v1".to_owned(),
                work_algorithm_id: "candidate-v2".to_owned(),
                source_revision: "abc123".to_owned(),
                source_sha256: algorithm_digest.clone(),
                lockfile_sha256: lockfile_digest.clone(),
                rfc9381_verifier_id: "audited-rfc9381-v1".to_owned(),
                rfc9381_verifier_source_sha256: verifier_digest.clone(),
                hardware_class: class.clone(),
                vendor: vendor.to_owned(),
                device_model: "reference device".to_owned(),
                operating_system: "test-os".to_owned(),
                driver: "test-driver".to_owned(),
                compiler: "test-compiler".to_owned(),
                power_limit_watts: 100,
                dataset_epoch: 0,
                samples: 30,
                median_throughput: 1,
                p95_throughput: 1,
                throughput_unit: "hashes-per-second".to_owned(),
                verifier_p95_micros: 1,
                peak_memory_bytes: 1,
            };
            fs::write(directory.join(file), serde_json::to_vec(&artifact).unwrap()).unwrap();
            BenchmarkReport {
                artifact_file: file.to_owned(),
                artifact_sha256: sha256_hex(&fs::read(directory.join(file)).unwrap()),
                public_url: format!("https://example.invalid/{file}"),
                hardware_class: class,
                vendor: vendor.to_owned(),
                device_model: "reference device".to_owned(),
                operating_system: "test-os".to_owned(),
                driver: "test-driver".to_owned(),
                compiler: "test-compiler".to_owned(),
                power_limit_watts: 100,
                source_revision: "abc123".to_owned(),
                source_sha256: algorithm_digest.clone(),
                lockfile_sha256: lockfile_digest.clone(),
                rfc9381_verifier_id: "audited-rfc9381-v1".to_owned(),
                rfc9381_verifier_source_sha256: verifier_digest.clone(),
                dataset_epoch: 0,
                samples: 30,
                median_throughput: 1,
                p95_throughput: 1,
                throughput_unit: "hashes-per-second".to_owned(),
                verifier_p95_micros: 1,
                peak_memory_bytes: 1,
            }
        };
        let unsigned_audit = |scope: AuditScope, file: &str| AuditAttestation {
            auditor_id: "independent-auditor".to_owned(),
            scope,
            report_file: file.to_owned(),
            report_sha256: sha256_hex(&fs::read(directory.join(file)).unwrap()),
            public_url: format!("https://example.invalid/{file}"),
            signature: DetachedSignature {
                suite: "ed25519".to_owned(),
                public_key_hex: String::new(),
                signature_hex: String::new(),
            },
        };
        let mut manifest = AdmissionManifest {
            schema: MANIFEST_SCHEMA.to_owned(),
            protocol_version: AIPOW_V3_PROTOCOL_VERSION,
            activation: ActivationPlan {
                mode: ActivationMode::HardFork,
                network_magic: 1,
                activation_height: 200,
                minimum_finalized_height: 100,
                genesis_manifest_file: "genesis-manifest.json".to_owned(),
                genesis_manifest_sha256: sha256_hex(
                    &fs::read(directory.join("genesis-manifest.json")).unwrap(),
                ),
                migration_tool_sha256: Some("66".repeat(32)),
                rollback_plan_url: "https://example.invalid/rollback".to_owned(),
            },
            work_algorithm: component("candidate-v2", &algorithm_digest),
            rfc9381_verifier: component("audited-rfc9381-v1", &verifier_digest),
            benchmarks: vec![
                benchmark("gpu-a.json", HardwareClass::Gpu, "vendor-a"),
                benchmark("gpu-b.json", HardwareClass::Gpu, "vendor-b"),
                benchmark("cpu.json", HardwareClass::Cpu, "cpu-vendor"),
                benchmark("asic.json", HardwareClass::Asic, "asic-vendor"),
            ],
            audits: vec![
                unsigned_audit(AuditScope::AipowWorkAlgorithm, "algorithm-audit.pdf"),
                unsigned_audit(AuditScope::Rfc9381Verifier, "vrf-audit.pdf"),
            ],
            governance: GovernanceProof {
                finalized_proposal_tx_hash: "77".repeat(32),
                finality_certificate_sha256: "88".repeat(32),
                certificate_file: "governance.cert".to_owned(),
                certificate_sha256: sha256_hex(
                    &fs::read(directory.join("governance.cert")).unwrap(),
                ),
                public_url: "https://example.invalid/governance.cert".to_owned(),
            },
        };
        let signer = KeyPair::from_ed25519_seed([7; 32]);
        let registry = CryptoRegistry::new();
        for index in 0..manifest.audits.len() {
            let subject = audit_signature_subject(&manifest, &manifest.audits[index]);
            let signature = registry.sign(&signer, subject.as_bytes()).unwrap();
            manifest.audits[index].signature = DetachedSignature {
                suite: "ed25519".to_owned(),
                public_key_hex: hex_encode(&signature.public_key),
                signature_hex: hex_encode(&signature.signature),
            };
        }
        let trusted = [TrustedAuditor {
            suite: CryptoSuite::Ed25519,
            public_key: signer.public_key(),
        }];
        validate_manifest(&manifest, &directory, &trusted).unwrap();

        let original_vendor = manifest.benchmarks[0].vendor.clone();
        manifest.benchmarks[0].vendor = "wrong-vendor".to_owned();
        assert!(validate_manifest(&manifest, &directory, &trusted)
            .unwrap_err()
            .contains("benchmark artifact fields"));
        manifest.benchmarks[0].vendor = original_vendor;

        manifest
            .benchmarks
            .retain(|benchmark| benchmark.hardware_class != HardwareClass::Asic);
        assert!(validate_manifest(&manifest, &directory, &trusted)
            .unwrap_err()
            .contains("ASIC"));

        fs::remove_dir_all(&directory).unwrap();
    }
}
