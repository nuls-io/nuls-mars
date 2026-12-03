use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nuls_block::BlockSigningContext;
use nuls_core::{ChainId, NulsHash};
use nuls_node::block_signer::{ProposerSignerServerConfig, UnixSocketProposerSignerServer};

const DEFAULT_IO_TIMEOUT_MS: u64 = 5_000;
const MAX_IO_TIMEOUT_MS: u64 = 60_000;

fn main() {
    match run() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("nuls-proposer-signer: {error}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<(), String> {
    let options = match parse_arguments(env::args_os().skip(1))? {
        ParseOutcome::Help => {
            print_usage();
            return Ok(());
        }
        ParseOutcome::Run(options) => options,
    };
    let chain_id = ChainId::new(options.chain_id).map_err(|error| error.to_string())?;
    let genesis_commitment = NulsHash::from_bytes(parse_hex_hash(&options.genesis)?);
    let config = ProposerSignerServerConfig {
        socket_path: options.socket_path,
        seed_path: options.seed_path,
        journal_directory: options.journal_directory,
        context: BlockSigningContext::new(chain_id, genesis_commitment),
        io_timeout: Duration::from_millis(options.io_timeout_ms),
    };
    let server = UnixSocketProposerSignerServer::open(config).map_err(|error| error.to_string())?;
    eprintln!(
        "NPS4 software signer ready: suite={} address={} public_key={}",
        server.identity().suite,
        encode_hex(server.identity().packing_address.as_bytes()),
        encode_hex(&server.identity().public_key)
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_for_signal = Arc::clone(&shutdown);
    ctrlc::set_handler(move || shutdown_for_signal.store(true, Ordering::Release))
        .map_err(|error| format!("cannot install shutdown handler: {error}"))?;
    server
        .serve_until(&shutdown)
        .map_err(|error| error.to_string())
}

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    socket_path: PathBuf,
    seed_path: PathBuf,
    journal_directory: PathBuf,
    chain_id: u16,
    genesis: String,
    io_timeout_ms: u64,
}

enum ParseOutcome {
    Help,
    Run(CliOptions),
}

fn parse_arguments(arguments: impl IntoIterator<Item = OsString>) -> Result<ParseOutcome, String> {
    let mut arguments = arguments.into_iter();
    let mut socket_path = None;
    let mut seed_path = None;
    let mut journal_directory = None;
    let mut chain_id = None;
    let mut genesis = None;
    let mut io_timeout_ms = None;

    while let Some(argument) = arguments.next() {
        let flag = argument
            .to_str()
            .ok_or_else(|| "flag names must be valid UTF-8".to_owned())?;
        if flag == "--help" || flag == "-h" {
            return Ok(ParseOutcome::Help);
        }
        let value = arguments
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag {
            "--socket" => set_once(&mut socket_path, PathBuf::from(value), flag)?,
            "--seed-file" => set_once(&mut seed_path, PathBuf::from(value), flag)?,
            "--journal-dir" => {
                set_once(&mut journal_directory, PathBuf::from(value), flag)?;
            }
            "--chain-id" => {
                let value = os_value_to_string(value, flag)?;
                let parsed = value
                    .parse::<u16>()
                    .map_err(|_| "--chain-id must be an integer from 1 through 65535".to_owned())?;
                set_once(&mut chain_id, parsed, flag)?;
            }
            "--genesis" => {
                set_once(&mut genesis, os_value_to_string(value, flag)?, flag)?;
            }
            "--io-timeout-ms" => {
                let value = os_value_to_string(value, flag)?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    "--io-timeout-ms must be an integer from 1 through 60000".to_owned()
                })?;
                if !(1..=MAX_IO_TIMEOUT_MS).contains(&parsed) {
                    return Err("--io-timeout-ms must be from 1 through 60000".to_owned());
                }
                set_once(&mut io_timeout_ms, parsed, flag)?;
            }
            _ => return Err(format!("unknown flag {flag}; use --help")),
        }
    }

    Ok(ParseOutcome::Run(CliOptions {
        socket_path: socket_path.ok_or_else(|| "missing required --socket".to_owned())?,
        seed_path: seed_path.ok_or_else(|| "missing required --seed-file".to_owned())?,
        journal_directory: journal_directory
            .ok_or_else(|| "missing required --journal-dir".to_owned())?,
        chain_id: chain_id.ok_or_else(|| "missing required --chain-id".to_owned())?,
        genesis: genesis.ok_or_else(|| "missing required --genesis".to_owned())?,
        io_timeout_ms: io_timeout_ms.unwrap_or(DEFAULT_IO_TIMEOUT_MS),
    }))
}

fn set_once<T>(target: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if target.replace(value).is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    Ok(())
}

fn os_value_to_string(value: OsString, flag: &str) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("value for {flag} must be valid UTF-8"))
}

fn parse_hex_hash(value: &str) -> Result<[u8; NulsHash::LENGTH], String> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() != NulsHash::LENGTH * 2 {
        return Err(format!(
            "--genesis must be exactly {} bytes ({} hexadecimal digits)",
            NulsHash::LENGTH,
            NulsHash::LENGTH * 2
        ));
    }
    let mut bytes = [0u8; NulsHash::LENGTH];
    for (index, destination) in bytes.iter_mut().enumerate() {
        let offset = index * 2;
        *destination = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| "--genesis contains a non-hexadecimal digit".to_owned())?;
    }
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn print_usage() {
    println!(
        "\
Usage: nuls-proposer-signer \\
  --socket ABSOLUTE_PATH \\
  --seed-file ABSOLUTE_PATH \\
  --journal-dir ABSOLUTE_PATH \\
  --chain-id 1..65535 \\
  --genesis 128_HEX_DIGITS \\
  [--io-timeout-ms 1..60000]\n\n\
The seed file must contain a pq-high suite byte (0x01) followed by 32 raw\n\
ML-DSA-87 seed bytes, and be owned by\n\
the service user with mode 0600. The socket parent and journal parent must be\n\
owner-only directories with mode 0700. This is a software-key signer, not an HSM."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_requires_explicit_identity_and_storage_flags() {
        let error = match parse_arguments(Vec::<OsString>::new()) {
            Ok(_) => panic!("empty arguments must fail"),
            Err(error) => error,
        };
        assert_eq!(error, "missing required --socket");
    }

    #[test]
    fn genesis_parser_accepts_exactly_64_hex_bytes() {
        let parsed = parse_hex_hash(&"ab".repeat(NulsHash::LENGTH)).unwrap();
        assert_eq!(parsed, [0xab; NulsHash::LENGTH]);
        assert!(parse_hex_hash("ab").is_err());
        assert!(parse_hex_hash(&"zz".repeat(NulsHash::LENGTH)).is_err());
    }
}
