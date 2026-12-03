use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nuls_node::{
    format_node_health_status, init_runtime_logging, HealthHttpServer, NodeConfig, NodeService,
    PublicApiHttpServer,
};

fn main() {
    if let Err(message) = run() {
        eprintln!("nuls-node failed: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = parse_args(env::args().skip(1).collect())?;
    if args.help {
        print_usage();
        return Ok(());
    }

    let config_path = args.config_path.unwrap_or_else(resolve_default_config_path);
    let config = NodeConfig::from_toml_file(&config_path)
        .map_err(|err| format!("load config {} failed: {err}", config_path.display()))?;

    if args.print_config {
        println!("{config:#?}");
    }
    if args.inspect_chain_tip {
        let (height, hash) = config
            .persisted_chain_tip()
            .map_err(|error| format!("read persisted chain tip failed: {error}"))?
            .ok_or_else(|| "persisted chain has no canonical tip".to_owned())?;
        println!("best_height={height}");
        println!("best_hash={}", hex_lower(hash.as_bytes()));
        return Ok(());
    }
    if args.check_config {
        println!(
            "config check passed: {}",
            config_path.canonicalize().unwrap_or(config_path).display()
        );
        return Ok(());
    }

    init_runtime_logging(&config.observability.log)
        .map_err(|error| format!("initialize runtime logging failed: {error}"))?;
    log::info!(
        target: "nuls-node",
        "node startup requested config={} chain_id={} p2p_bind={}:{} consensus={} production_enabled={}",
        config_path.display(),
        config.global.chain_id,
        config.network.bind_ip,
        config.network.port,
        config.consensus.consensus_type,
        config.production.enabled,
    );

    let health_bind_addr = config
        .health_bind_addr()
        .map_err(|err| format!("invalid health HTTP config: {err}"))?;
    let public_api_bind_addr = config
        .public_api_bind_addr()
        .map_err(|err| format!("invalid public API config: {err}"))?;
    let public_api_config = config.public_api.clone();
    let signal_shutdown_requested = install_shutdown_signal_handler()?;
    let service = Arc::new(Mutex::new(NodeService::start_from_config(config).map_err(
        |err| {
            log::error!(target: "nuls-node", "node service startup failed error={err}");
            format!("start node service failed: {err}")
        },
    )?));
    {
        let service_snapshot = service
            .lock()
            .map_err(|_| "node service lock poisoned".to_owned())?;
        log::info!(
            target: "nuls-node",
            "node service started chain_id={} local_addr={} transport_mode={} transport_peer_id={}",
            service_snapshot.config().global.chain_id,
            service_snapshot.runtime().local_addr(),
            service_snapshot.runtime().transport_mode(),
            service_snapshot
                .transport_peer_id()
                .map(|peer_id| peer_id.to_string())
                .unwrap_or_else(|| "none".to_owned()),
        );
    }

    if args.health_check {
        let mut service = service
            .lock()
            .map_err(|_| "node service lock poisoned".to_owned())?;
        let health = service
            .health_status()
            .map_err(|err| format!("read node health failed: {err}"))?;
        println!("{}", format_node_health_status(&health));
        let healthy = health.healthy;
        service
            .stop()
            .map_err(|err| format!("stop node service failed: {err}"))?;
        if !healthy {
            return Err("node health check failed".to_owned());
        }
        return Ok(());
    }

    let mut health_http = match health_bind_addr {
        Some(bind_addr) => Some(
            HealthHttpServer::start(bind_addr, Arc::clone(&service))
                .map_err(|err| {
                    log::error!(target: "nuls-node", "health HTTP startup failed bind_addr={bind_addr} error={err}");
                    format!("start health HTTP endpoint failed: {err}")
                })?,
        ),
        None => None,
    };
    let mut public_api_http = match public_api_bind_addr {
        Some(bind_addr) => Some(
            PublicApiHttpServer::start(bind_addr, Arc::clone(&service), public_api_config)
                .map_err(|err| {
                    log::error!(target: "nuls-node", "public API startup failed bind_addr={bind_addr} error={err}");
                    format!("start public API endpoint failed: {err}")
                })?,
        ),
        None => None,
    };

    let local_addr = service
        .lock()
        .map_err(|_| "node service lock poisoned".to_owned())?
        .runtime()
        .local_addr();

    println!(
        "nuls-node started, using config: {}",
        config_path.canonicalize().unwrap_or(config_path).display()
    );
    log::info!(target: "nuls-node", "nuls-node is ready for runtime traffic");
    println!("p2p runtime is running on {local_addr}. press Ctrl+C to stop this process.");
    if let Some(health_http) = &health_http {
        println!(
            "health endpoint is listening on http://{}{}",
            health_http.local_addr(),
            nuls_node::HEALTH_HTTP_PATH
        );
        log::info!(
            target: "nuls-node",
            "health HTTP endpoint listening local_addr={} path={}",
            health_http.local_addr(),
            nuls_node::HEALTH_HTTP_PATH
        );
        println!(
            "loopback shutdown endpoint is listening on http://{}{}",
            health_http.local_addr(),
            nuls_node::NODE_SHUTDOWN_HTTP_PATH
        );
    }
    if let Some(public_api_http) = &public_api_http {
        println!(
            "public API endpoint is listening on http://{}{}",
            public_api_http.local_addr(),
            nuls_node::NODE_OPENAPI_HTTP_PATH
        );
        log::info!(
            target: "nuls-node",
            "public API endpoint listening local_addr={} path={}",
            public_api_http.local_addr(),
            nuls_node::NODE_OPENAPI_HTTP_PATH
        );
    }

    let mut fatal_runtime_error = None;
    loop {
        let http_shutdown_requested = health_http
            .as_ref()
            .is_some_and(|server| server.node_shutdown_requested());
        if signal_shutdown_requested.load(Ordering::SeqCst) || http_shutdown_requested {
            if signal_shutdown_requested.load(Ordering::SeqCst) {
                println!("received process termination signal; stopping nuls-node gracefully.");
                log::info!(target: "nuls-node", "process termination signal received");
            }
            if http_shutdown_requested {
                log::info!(target: "nuls-node", "shutdown requested through local health endpoint");
            }
            break;
        }
        let producer_health = service
            .lock()
            .map_err(|_| "node service lock poisoned".to_owned())?
            .block_producer_health()
            .map_err(|error| format!("read block producer health failed: {error}"))?;
        if producer_health.requires_restart {
            let reason = producer_health
                .last_error
                .unwrap_or_else(|| "block producer requested a controlled restart".to_owned());
            eprintln!("critical block producer failure; stopping for supervisor restart: {reason}");
            log::error!(
                target: "nuls-node",
                "critical block producer failure; controlled restart required reason={reason}"
            );
            fatal_runtime_error = Some(reason);
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    if let Some(health_http) = &mut health_http {
        health_http.stop();
    }
    if let Some(public_api_http) = &mut public_api_http {
        public_api_http.stop();
    }
    service
        .lock()
        .map_err(|_| "node service lock poisoned".to_owned())?
        .stop()
        .map_err(|err| format!("stop node service failed: {err}"))?;
    println!("nuls-node stopped.");
    log::info!(target: "nuls-node", "nuls-node stopped gracefully");

    if let Some(reason) = fatal_runtime_error {
        return Err(format!(
            "critical block producer failure requires restart: {reason}"
        ));
    }

    Ok(())
}

fn install_shutdown_signal_handler() -> Result<Arc<AtomicBool>, String> {
    let shutdown_requested = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&shutdown_requested);
    ctrlc::set_handler(move || {
        handler_flag.store(true, Ordering::SeqCst);
    })
    .map_err(|error| format!("install process shutdown signal handler: {error}"))?;
    Ok(shutdown_requested)
}

#[derive(Debug, Default)]
struct Args {
    config_path: Option<PathBuf>,
    help: bool,
    check_config: bool,
    print_config: bool,
    health_check: bool,
    inspect_chain_tip: bool,
}

fn parse_args(raw_args: Vec<String>) -> Result<Args, String> {
    let mut args = Args::default();
    let mut iter = raw_args.into_iter();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value for --config/-c".to_owned())?;
                args.config_path = Some(PathBuf::from(value));
            }
            "-h" | "--help" => {
                args.help = true;
            }
            "--check-config" => {
                args.check_config = true;
            }
            "--print-config" => {
                args.print_config = true;
            }
            "--health-check" => {
                args.health_check = true;
            }
            "--inspect-chain-tip" => {
                args.inspect_chain_tip = true;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    Ok(args)
}

fn resolve_default_config_path() -> PathBuf {
    let nuls_path = PathBuf::from("nuls.toml");
    if nuls_path.exists() {
        nuls_path
    } else {
        PathBuf::from("node.toml")
    }
}

fn print_usage() {
    println!(
        "Usage: nuls-node [--config <path>] [--check-config] [--print-config] [--health-check] [--inspect-chain-tip] [--help]"
    );
    println!("  -c, --config   Path to TOML config file (default: ./nuls.toml or ./node.toml)");
    println!("      --check-config  Validate config and exit without starting network");
    println!("      --print-config  Print parsed config structure");
    println!("      --health-check  Start node, print health status, then exit");
    println!("      --inspect-chain-tip  Read the stopped node's durable tip and exit");
    println!("  -h, --help     Show this help message");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_health_check() {
        let args = parse_args(vec![
            "--config".to_owned(),
            "node.toml".to_owned(),
            "--health-check".to_owned(),
        ])
        .unwrap();

        assert_eq!(args.config_path, Some(PathBuf::from("node.toml")));
        assert!(args.health_check);
        assert!(!args.check_config);
        assert!(!args.inspect_chain_tip);
    }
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
