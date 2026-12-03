// Offline recovery utility for a copied Redb chain store.
//
// Copying an audited testnet store also copies its transport identity.  This
// utility removes only the two locally generated identity secrets so a node
// will create a distinct identity at its next start. It deliberately
// requires an explicit acknowledgement and must be run while the node is
// stopped.

use std::env;
use std::path::PathBuf;

use nuls_storage::{RedbEngine, StorageBackend, StorageConfig, StorageEngine, WriteBatch};

const META_CF: &str = "node_chain_meta";
const EVIDENCE_SIGNER_SEED: &[u8] = b"evidence_certificate_signer_seed";
const P2P_NOISE_PRIVATE_KEY: &[u8] = b"p2p_noise_static_private_key";

fn main() {
    if let Err(error) = run() {
        eprintln!("nuls-testnet-rekey-transport: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let acknowledgement = args.next().ok_or_else(usage)?;
    let path = args.next().map(PathBuf::from).ok_or_else(usage)?;
    if !matches!(
        acknowledgement.as_str(),
        "--i-understand-transport-rekey" | "--i-understand-testnet-only"
    ) || args.next().is_some()
    {
        return Err(usage());
    }
    if !path.is_absolute() || !path.is_file() {
        return Err("path must name an existing absolute Redb file".to_owned());
    }

    let engine = RedbEngine::open(
        &path,
        &StorageConfig {
            backend: StorageBackend::Redb,
        },
    )
    .map_err(|error| error.to_string())?;
    let mut batch = WriteBatch::new();
    batch.delete(META_CF, EVIDENCE_SIGNER_SEED.to_vec());
    batch.delete(META_CF, P2P_NOISE_PRIVATE_KEY.to_vec());
    engine
        .write_batch(batch)
        .map_err(|error| error.to_string())?;
    println!("rekeyed_transport_store={}", path.display());
    Ok(())
}

fn usage() -> String {
    "usage: nuls-rekey-transport --i-understand-transport-rekey /absolute/path/chain.redb"
        .to_owned()
}
