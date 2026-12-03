use std::fs;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use nuls_api::{ApiServer, SecurityPolicy, UpstreamEndpoint, UpstreamPool, DEFAULT_MAX_BODY_BYTES};

fn main() {
    if let Err(error) = run() {
        eprintln!("nuls-api: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!("nuls-api --listen 127.0.0.1:18003 --node http://127.0.0.1:18081 [--node URL ...] [--max-body-bytes N] [--event-capacity N] [--auth-token-file PATH] [--rate-limit N]");
        return Ok(());
    }
    let listen = value(&args, "--listen")
        .unwrap_or("127.0.0.1:18003")
        .parse::<SocketAddr>()
        .map_err(|_| "--listen must be an IP socket address".to_owned())?;
    let nodes = values(&args, "--node");
    if nodes.is_empty() {
        return Err("at least one --node URL is required".to_owned());
    }
    let endpoints = nodes
        .into_iter()
        .map(UpstreamEndpoint::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let max_body_bytes = value(&args, "--max-body-bytes")
        .unwrap_or("1048576")
        .parse::<usize>()
        .map_err(|_| "--max-body-bytes is invalid".to_owned())?;
    if max_body_bytes > DEFAULT_MAX_BODY_BYTES {
        return Err("--max-body-bytes cannot exceed 1 MiB".to_owned());
    }
    let event_capacity = value(&args, "--event-capacity")
        .unwrap_or("256")
        .parse::<usize>()
        .map_err(|_| "--event-capacity is invalid".to_owned())?;
    let token = value(&args, "--auth-token-file")
        .map(load_token)
        .transpose()?;
    let rate_limit = value(&args, "--rate-limit")
        .unwrap_or("120")
        .parse::<u32>()
        .map_err(|_| "--rate-limit is invalid".to_owned())?;
    let security = SecurityPolicy::new(token, rate_limit, Duration::from_secs(60))?;
    let pool = UpstreamPool::new(endpoints, Duration::from_secs(5), max_body_bytes)?;
    let server = ApiServer::start_secured(listen, pool, max_body_bytes, event_capacity, security)?;
    println!("nuls-api ready: listen={}", server.local_addr());
    let stopping = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stopping);
    ctrlc::set_handler(move || {
        signal.store(true, Ordering::Relaxed);
    })
    .map_err(|error| format!("install signal handler: {error}"))?;
    while !stopping.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
    }
    server.stop()
}

fn load_token(path: &str) -> Result<Vec<u8>, String> {
    let path = Path::new(path);
    let metadata = fs::metadata(path).map_err(|error| format!("read token metadata: {error}"))?;
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("auth token file must have owner-only permissions".to_owned());
    }
    let token = String::from_utf8(
        fs::read(path).map_err(|error| format!("read auth token file: {error}"))?,
    )
    .map_err(|_| "auth token must be UTF-8".to_owned())?;
    Ok(token.trim().as_bytes().to_vec())
}

fn value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|argument| argument == name)
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
}

fn values<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.iter()
        .enumerate()
        .filter_map(|(index, argument)| {
            (argument == name)
                .then(|| args.get(index + 1).map(String::as_str))
                .flatten()
        })
        .collect()
}
