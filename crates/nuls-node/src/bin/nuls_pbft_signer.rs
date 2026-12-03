//! Standalone PBFT signer. The node connects to this process over an
//! owner-only Unix socket and never receives the seed or private key.

use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nuls_core::NulsHash;
use nuls_node::pbft_signer::{PbftSignerServerConfig, UnixSocketPbftSignerServer};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;

fn main() {
    if let Err(error) = run() {
        eprintln!("nuls-pbft-signer: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let options = Options::parse(env::args().skip(1))?;
    let genesis = parse_hash(&options.genesis)?;
    let server = UnixSocketPbftSignerServer::open(PbftSignerServerConfig {
        socket_path: options.socket,
        seed_path: options.seed,
        journal_directory: options.journal,
        chain_id: options.chain_id,
        genesis_commitment: genesis,
        validator_index: options.validator_index,
        io_timeout: Duration::from_millis(options.timeout_ms),
    })
    .map_err(|error| error.to_string())?;
    eprintln!(
        "NPB1 PBFT signer ready: validator_index={} public_key_bytes={}",
        options.validator_index,
        server.public_key().len()
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal_shutdown = Arc::clone(&shutdown);
    ctrlc::set_handler(move || signal_shutdown.store(true, Ordering::Release))
        .map_err(|error| format!("cannot install shutdown handler: {error}"))?;
    server
        .serve_until(&shutdown)
        .map_err(|error| error.to_string())
}

struct Options {
    socket: PathBuf,
    seed: PathBuf,
    journal: PathBuf,
    chain_id: u16,
    validator_index: u16,
    genesis: String,
    timeout_ms: u64,
}

impl Options {
    fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut socket = None;
        let mut seed = None;
        let mut journal = None;
        let mut chain_id = None;
        let mut validator_index = None;
        let mut genesis = None;
        let mut timeout_ms = None;
        let mut args = arguments.into_iter();
        while let Some(flag) = args.next() {
            if flag == "--help" || flag == "-h" {
                return Err(usage());
            }
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {flag}"))?;
            match flag.as_str() {
                "--socket" => socket = Some(PathBuf::from(value)),
                "--seed-file" => seed = Some(PathBuf::from(value)),
                "--journal-dir" => journal = Some(PathBuf::from(value)),
                "--chain-id" => {
                    chain_id = Some(value.parse().map_err(|_| "--chain-id is invalid")?)
                }
                "--validator-index" => {
                    validator_index =
                        Some(value.parse().map_err(|_| "--validator-index is invalid")?)
                }
                "--genesis" => genesis = Some(value),
                "--io-timeout-ms" => {
                    timeout_ms = Some(value.parse().map_err(|_| "--io-timeout-ms is invalid")?)
                }
                _ => return Err(format!("unknown flag {flag}\n{}", usage())),
            }
        }
        Ok(Self {
            socket: socket.ok_or_else(|| "missing --socket".to_owned())?,
            seed: seed.ok_or_else(|| "missing --seed-file".to_owned())?,
            journal: journal.ok_or_else(|| "missing --journal-dir".to_owned())?,
            chain_id: chain_id.ok_or_else(|| "missing --chain-id".to_owned())?,
            validator_index: validator_index
                .ok_or_else(|| "missing --validator-index".to_owned())?,
            genesis: genesis.ok_or_else(|| "missing --genesis".to_owned())?,
            timeout_ms: timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
        })
    }
}

fn parse_hash(value: &str) -> Result<NulsHash, String> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() != NulsHash::LENGTH * 2 {
        return Err("--genesis must contain exactly 64 bytes of hex".to_owned());
    }
    let mut bytes = [0u8; NulsHash::LENGTH];
    for (index, destination) in bytes.iter_mut().enumerate() {
        *destination = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| "--genesis contains non-hexadecimal data".to_owned())?;
    }
    Ok(NulsHash::from_bytes(bytes))
}

fn usage() -> String {
    "usage: nuls-pbft-signer --socket ABSOLUTE --seed-file ABSOLUTE --journal-dir ABSOLUTE --chain-id 1..65535 --validator-index N --genesis 128_HEX [--io-timeout-ms 1..60000]".to_owned()
}
