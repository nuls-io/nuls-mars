//! Read-only legacy snapshot coverage screening; no database or RPC credentials.
use std::collections::BTreeSet;
use std::path::Path;
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() < 2
        || args.len() > 65
        || args[1..]
            .iter()
            .any(|key| !nuls_service_api::is_valid_chain_key(key))
    {
        eprintln!("Usage: snapshot-inspect SNAPSHOT_FILE|- CHAIN_KEY [CHAIN_KEY ...]");
        std::process::exit(2);
    }
    let registered = args[1..].iter().cloned().collect::<BTreeSet<_>>();
    let result = if args[0] == "-" {
        nuls_service_api::snapshot_inspect::inspect_snapshot_reader(
            std::io::stdin().lock(),
            &registered,
        )
    } else {
        nuls_service_api::snapshot_inspect::inspect_snapshot(Path::new(&args[0]), &registered)
    };
    match result {
        Ok(report) => println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("inspection report serializes")
        ),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
