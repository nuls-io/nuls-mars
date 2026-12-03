//! Offline PoC descriptor check. This is never PBFT/mainnet admission.
use nuls_node::NodeConfig;

fn main() {
    if let Err(error) = run() {
        eprintln!("PoC genesis check failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.len() != 2 || arguments[0] != "--config" {
        return Err("usage: nuls-poc-genesis-check --config NODE_CONFIG (offline descriptor only; not production admission)".to_owned());
    }
    let raw = std::fs::read_to_string(&arguments[1]).map_err(|error| error.to_string())?;
    // Intentionally compute the expected descriptor commitment before the
    // operator has copied that result into global.genesis_commitment. Runtime
    // startup separately validates the complete NodeConfig and exact binding.
    let config: NodeConfig = toml::from_str(&raw).map_err(|error| error.to_string())?;
    let commitment = config
        .poc_genesis_commitment()
        .map_err(|error| error.to_string())?;
    let encoded = commitment
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    println!(
        "{}",
        serde_json::json!({"valid":true,"consensus":"poc","chain_id":config.global.chain_id,
        "genesis_commitment":encoded,"production_admission":false})
    );
    Ok(())
}
