//! Reproducible verifier-cost measurement for the isolated Ethash candidate.
//!
//! This binary never emits a consensus transaction or a miner-performance
//! claim. Its JSON report is an input to algorithm evaluation only.

use std::{env, process, time::Instant};

use nuls_consensus_aipow::{
    canonical_ethash_light_candidate_header, EthashLightCandidateVerifier, SubmitComputeProofData,
    ETHASH_LIGHT_CANDIDATE_EPOCH_LENGTH, MAX_ETHASH_LIGHT_CANDIDATE_EPOCH,
};
use nuls_core::{Address, AddressType, ChainId, CryptoSuite, NulsHash};

const DEFAULT_DAG_EPOCH: u64 = 0;
const DEFAULT_SAMPLES: usize = 5;
const MAX_SAMPLES: usize = 100;
const DEFAULT_NONCE: u64 = 0;

#[derive(Debug, Clone, Copy)]
struct Options {
    dag_epoch: u64,
    samples: usize,
    nonce: u64,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("aipow-ethash-light-bench: {error}");
        process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let options = parse_options()?;
    let proof = reference_compute_proof();
    let header = canonical_ethash_light_candidate_header(&proof, options.dag_epoch);

    let initialization_started = Instant::now();
    let verifier =
        EthashLightCandidateVerifier::new(options.dag_epoch).map_err(|error| error.to_string())?;
    let initialization_micros = initialization_started.elapsed().as_micros();

    let mut verification_micros = Vec::with_capacity(options.samples);
    let mut first_candidate = None;
    for sample in 0..options.samples {
        let nonce = options
            .nonce
            .checked_add(u64::try_from(sample).map_err(|_| "sample index overflow")?)
            .ok_or("nonce range overflow")?;
        let candidate = verifier.evaluate(&proof, nonce);
        let verification_started = Instant::now();
        verifier
            .validate(&proof, &candidate)
            .map_err(|error| error.to_string())?;
        verification_micros.push(verification_started.elapsed().as_micros());
        if first_candidate.is_none() {
            first_candidate = Some(candidate);
        }
    }
    verification_micros.sort_unstable();
    let first_candidate = first_candidate.ok_or("at least one sample is required")?;
    let p95_index = ((verification_micros.len() * 95).div_ceil(100)).saturating_sub(1);

    println!(
        concat!(
            "{{\n",
            "  \"schema\": \"nuls-mars.aipow.ethash-light-verifier-benchmark.v1\",\n",
            "  \"scope\": \"candidate-verifier-only; not a miner benchmark or consensus input\",\n",
            "  \"candidate\": \"ethash-light-candidate\",\n",
            "  \"candidate_consensus_status\": \"not-admitted\",\n",
            "  \"dag_epoch\": {},\n",
            "  \"epoch_length\": {},\n",
            "  \"cache_bytes\": {},\n",
            "  \"full_dataset_bytes\": {},\n",
            "  \"initialization_micros\": {},\n",
            "  \"verification_samples\": {},\n",
            "  \"verification_micros\": {{\"min\": {}, \"median\": {}, \"p95\": {}, \"max\": {}}},\n",
            "  \"reference_proof\": {{\n",
            "    \"header\": \"{}\",\n",
            "    \"nonce\": {},\n",
            "    \"mix_hash\": \"{}\",\n",
            "    \"work_hash\": \"{}\"\n",
            "  }},\n",
            "  \"runtime\": {{\"os\": \"{}\", \"arch\": \"{}\"}}\n",
            "}}"
        ),
        options.dag_epoch,
        ETHASH_LIGHT_CANDIDATE_EPOCH_LENGTH,
        verifier.cache_bytes(),
        verifier.full_dataset_bytes(),
        initialization_micros,
        options.samples,
        verification_micros[0],
        verification_micros[(verification_micros.len() - 1) / 2],
        verification_micros[p95_index],
        verification_micros[verification_micros.len() - 1],
        hex(header.as_bytes()),
        first_candidate.nonce,
        hex(first_candidate.mix_hash.as_bytes()),
        hex(first_candidate.work_hash.as_bytes()),
        env::consts::OS,
        env::consts::ARCH,
    );
    Ok(())
}

fn parse_options() -> Result<Options, String> {
    let mut options = Options {
        dag_epoch: DEFAULT_DAG_EPOCH,
        samples: DEFAULT_SAMPLES,
        nonce: DEFAULT_NONCE,
    };
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--epoch" => options.dag_epoch = parse_next(&mut arguments, "--epoch")?,
            "--samples" => options.samples = parse_next(&mut arguments, "--samples")?,
            "--nonce" => options.nonce = parse_next(&mut arguments, "--nonce")?,
            "--help" | "-h" => return Err(usage()),
            _ => return Err(format!("unknown option {argument}\n{}", usage())),
        }
    }
    if options.dag_epoch > MAX_ETHASH_LIGHT_CANDIDATE_EPOCH {
        return Err(format!(
            "--epoch must not exceed {MAX_ETHASH_LIGHT_CANDIDATE_EPOCH}"
        ));
    }
    if options.samples == 0 || options.samples > MAX_SAMPLES {
        return Err(format!("--samples must be in 1..={MAX_SAMPLES}"));
    }
    Ok(options)
}

fn parse_next<T>(arguments: &mut impl Iterator<Item = String>, option: &str) -> Result<T, String>
where
    T: std::str::FromStr,
{
    let value = arguments
        .next()
        .ok_or_else(|| format!("{option} requires a value"))?;
    value
        .parse()
        .map_err(|_| format!("invalid value for {option}: {value}"))
}

fn usage() -> String {
    "usage: aipow-ethash-light-bench [--epoch N] [--samples N] [--nonce N]".to_owned()
}

fn reference_compute_proof() -> SubmitComputeProofData {
    let chain_id = ChainId::new(1).expect("fixed nonzero benchmark chain ID");
    let address = Address::from_public_key_hash(
        chain_id,
        AddressType::External,
        CryptoSuite::Ed25519,
        [0x42; NulsHash::LENGTH],
    );
    SubmitComputeProofData::new(
        NulsHash::digest(b"nuls-mars:aipow:ethash-light-benchmark:challenge:v1"),
        address,
        1,
        1,
        1,
        NulsHash::digest(b"nuls-mars:aipow:ethash-light-benchmark:gpu-claim:v1"),
    )
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(HEX[usize::from(byte >> 4)] as char);
        value.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    value
}
