use std::env;
use std::ffi::OsString;
use std::path::PathBuf;

use nuls_storage::{migrate_legacy_rust_disk_snapshot_to_redb, StorageMigrationReport};

fn main() {
    if let Err(error) = run() {
        eprintln!("nuls-storage-migrate: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    match parse_arguments(env::args_os().skip(1))? {
        ParseOutcome::Help => {
            print_usage();
            Ok(())
        }
        ParseOutcome::Run(options) => {
            let report =
                migrate_legacy_rust_disk_snapshot_to_redb(&options.source, &options.destination)
                    .map_err(|error| error.to_string())?;
            println!("{}", format_report(report));
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    source: PathBuf,
    destination: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseOutcome {
    Help,
    Run(CliOptions),
}

fn parse_arguments(arguments: impl IntoIterator<Item = OsString>) -> Result<ParseOutcome, String> {
    let arguments = arguments.into_iter().collect::<Vec<_>>();
    if arguments.len() == 1 && arguments[0] == "--help" {
        return Ok(ParseOutcome::Help);
    }

    let mut source = None;
    let mut destination = None;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let flag = argument
            .to_str()
            .ok_or_else(|| "flag names must be valid UTF-8".to_owned())?;
        match flag {
            "--from-rust-disk" => set_once(
                &mut source,
                PathBuf::from(next_value(&mut arguments, flag)?),
                flag,
            )?,
            "--to-redb" => set_once(
                &mut destination,
                PathBuf::from(next_value(&mut arguments, flag)?),
                flag,
            )?,
            "--help" => return Err("--help must be used alone".to_owned()),
            _ => return Err(format!("unknown flag {flag}; use --help")),
        }
    }

    Ok(ParseOutcome::Run(CliOptions {
        source: source.ok_or_else(|| "missing required --from-rust-disk".to_owned())?,
        destination: destination.ok_or_else(|| "missing required --to-redb".to_owned())?,
    }))
}

fn next_value(
    arguments: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<OsString, String> {
    arguments
        .next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn set_once<T>(target: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if target.replace(value).is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    Ok(())
}

fn format_report(report: StorageMigrationReport) -> String {
    format!(
        "{{\"column_family_count\":{},\"record_count\":{},\"digest\":\"{}\"}}",
        report.column_family_count,
        report.record_count,
        encode_hex(report.digest.as_bytes())
    )
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn print_usage() {
    println!(
        "Usage: nuls-storage-migrate --from-rust-disk SOURCE --to-redb DESTINATION\n\n\
The node must be stopped. SOURCE is preserved, and DESTINATION must not exist.\n\
No overwrite or force mode is available."
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuls_core::NulsHash;
    use nuls_storage::StorageMigrationReport;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn parser_accepts_exact_required_pair_in_either_order() {
        let expected = CliOptions {
            source: "legacy.db".into(),
            destination: "chain.redb".into(),
        };
        assert_eq!(
            parse_arguments(args(&[
                "--from-rust-disk",
                "legacy.db",
                "--to-redb",
                "chain.redb",
            ]))
            .unwrap(),
            ParseOutcome::Run(expected.clone())
        );
        assert_eq!(
            parse_arguments(args(&[
                "--to-redb",
                "chain.redb",
                "--from-rust-disk",
                "legacy.db",
            ]))
            .unwrap(),
            ParseOutcome::Run(expected)
        );
    }

    #[test]
    fn parser_accepts_help_alone() {
        assert_eq!(
            parse_arguments(args(&["--help"])).unwrap(),
            ParseOutcome::Help
        );
    }

    #[test]
    fn parser_rejects_missing_duplicate_and_unapproved_arguments() {
        for invalid in [
            args(&[]),
            args(&["--from-rust-disk", "legacy.db"]),
            args(&["--to-redb", "chain.redb"]),
            args(&[
                "--from-rust-disk",
                "a",
                "--from-rust-disk",
                "b",
                "--to-redb",
                "c",
            ]),
            args(&["--from-rust-disk", "a", "--to-redb", "b", "--force"]),
            args(&["--from-rust-disk", "a", "--to-redb", "b", "--overwrite"]),
            args(&["--help", "--force"]),
            args(&["-h"]),
        ] {
            assert!(parse_arguments(invalid).is_err());
        }
    }

    #[test]
    fn report_output_is_canonical_lowercase_json() {
        let report = StorageMigrationReport {
            column_family_count: 3,
            record_count: 42,
            digest: NulsHash::from_bytes([0xab; NulsHash::LENGTH]),
        };
        assert_eq!(
            format_report(report),
            format!(
                "{{\"column_family_count\":3,\"record_count\":42,\"digest\":\"{}\"}}",
                "ab".repeat(NulsHash::LENGTH)
            )
        );
    }
}
