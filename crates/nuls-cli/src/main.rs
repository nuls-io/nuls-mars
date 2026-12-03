use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nuls_api_bridge::{method, ContractSimulationRequest, SubmitTransactionRequest};
use nuls_cli::{
    decode_hex, format_address, hex_lower, parse_address, unix_timestamp, NativeRpcClient, Wallet,
};
use nuls_core::{ChainId, CryptoSuite, NulsHash};
use nuls_transaction::{PocTxDataV1, Transaction, VmType};
use serde_json::{json, Value};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::Message;

const DEFAULT_RPC_URL: &str = "http://127.0.0.1:18003/v1/native/jsonrpc";

fn main() {
    if let Err(error) = run() {
        eprintln!("nuls-cli: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let Some(command) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };
    match command {
        "help" | "--help" | "-h" => print_usage(),
        "wallet" => wallet_command(&args[1..])?,
        "chain" => {
            print_value(
                rpc(&args[1..])?.call(method::CHAIN_INFO, json!([]))?,
                &args[1..],
            );
        }
        "balance" => {
            let address = address_arg(&args[1..])?;
            print_value(
                rpc(&args[1..])?.call(method::BALANCE, json!([address]))?,
                &args[1..],
            );
        }
        "account" => {
            let address = address_arg(&args[1..])?;
            print_value(
                rpc(&args[1..])?.call(method::ACCOUNT, json!([address]))?,
                &args[1..],
            );
        }
        "block" => {
            let height = required(&args[1..], "--height")?
                .parse::<u64>()
                .map_err(|_| "--height must be an unsigned integer".to_owned())?;
            let include = flag(&args[1..], "--include-transactions");
            print_value(
                rpc(&args[1..])?.call(method::BLOCK_BY_HEIGHT, json!([height, include]))?,
                &args[1..],
            );
        }
        "transaction" => {
            let hash = required(&args[1..], "--hash")?;
            print_value(
                rpc(&args[1..])?.call(method::TRANSACTION_BY_HASH, json!([hash]))?,
                &args[1..],
            );
        }
        "receipt" => {
            let hash = required(&args[1..], "--hash")?;
            print_value(
                rpc(&args[1..])?.call(method::RECEIPT_BY_HASH, json!([hash]))?,
                &args[1..],
            );
        }
        "contract" => contract_command(&args[1..])?,
        "subscribe" => subscribe_command(&args[1..])?,
        "testnet" => testnet_command(&args[1..])?,
        "transfer" => transfer_command(&args[1..])?,
        "poc" => poc_command(&args[1..])?,
        other => return Err(format!("unknown command: {other}")),
    }
    Ok(())
}

fn wallet_command(args: &[String]) -> Result<(), String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err("wallet requires create, import, address, evm-address, or migrate".to_owned());
    };
    match action {
        "create" => {
            let path = PathBuf::from(required(&args[1..], "--file")?);
            let chain_id = chain_id(&args[1..])?;
            let suite = wallet_suite(&args[1..], CryptoSuite::PqHigh)?;
            let wallet = Wallet::create_with_suite(&path, chain_id, suite)?;
            println!("{}", display_wallet_address(&wallet, &args[1..]));
        }
        "import" => {
            let path = PathBuf::from(required(&args[1..], "--file")?);
            let chain_id = chain_id(&args[1..])?;
            let seed_file = PathBuf::from(required(&args[1..], "--seed-file")?);
            let suite = wallet_suite(&args[1..], CryptoSuite::PqHigh)?;
            let wallet = Wallet::import_with_suite(&path, chain_id, &seed_file, suite)?;
            println!("{}", display_wallet_address(&wallet, &args[1..]));
        }
        "address" => {
            let path = PathBuf::from(required(&args[1..], "--file")?);
            let wallet = Wallet::open(&path)?;
            println!("{}", display_wallet_address(&wallet, &args[1..]));
        }
        "evm-address" => {
            let path = PathBuf::from(required(&args[1..], "--file")?);
            let wallet = Wallet::open(&path)?;
            println!("{}", hex_lower(wallet.evm_address()?.as_bytes()));
        }
        "migrate" => migrate_wallet_command(&args[1..])?,
        other => return Err(format!("unknown wallet action: {other}")),
    }
    Ok(())
}

fn display_wallet_address(wallet: &Wallet, args: &[String]) -> String {
    if flag(args, "--hex") {
        hex_lower(wallet.address().as_bytes())
    } else {
        format_address(&wallet.address())
    }
}

fn migrate_wallet_command(args: &[String]) -> Result<(), String> {
    let source = Wallet::open(&PathBuf::from(required(args, "--from-wallet")?))?;
    let destination = Wallet::open(&PathBuf::from(required(args, "--to-wallet")?))?;
    if source.suite() != CryptoSuite::PqHigh || destination.suite() != CryptoSuite::PqHigh {
        return Err(
            "v3 accepts only ML-DSA-87 (pq-high) wallets; create fresh wallets for this test chain"
                .to_owned(),
        );
    }
    if source.chain_id() != destination.chain_id() {
        return Err("wallet migration requires both wallets to use the same chain ID".to_owned());
    }

    let source_address = hex_lower(source.address().as_bytes());
    let account = rpc(args)?.call(method::ACCOUNT, json!([source_address]))?;
    let available = account
        .get("available")
        .and_then(Value::as_str)
        .ok_or_else(|| "RPC account response is missing available balance".to_owned())?
        .parse::<u128>()
        .map_err(|_| "RPC account available balance is invalid".to_owned())?;
    let nonce = optional(args, "--nonce")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| "--nonce must be an unsigned integer".to_owned())
        })
        .transpose()?
        .unwrap_or_else(|| {
            account
                .get("nonce")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX)
        });
    if nonce == u64::MAX {
        return Err(
            "RPC account response is missing a valid nonce; pass --nonce explicitly".to_owned(),
        );
    }
    let amount = optional(args, "--amount")
        .map(|value| {
            value
                .parse::<u128>()
                .map_err(|_| "--amount must be an unsigned NA amount".to_owned())
        })
        .transpose()?
        .unwrap_or(available);
    if amount == 0 || amount > available {
        return Err(
            "migration amount must be greater than zero and no greater than available balance"
                .to_owned(),
        );
    }

    let transaction =
        source.sign_transfer(destination.address(), amount, nonce, timestamp_arg(args)?)?;
    let idempotency_key = optional(args, "--idempotency-key")
        .map(str::to_owned)
        .unwrap_or_else(|| hex_lower(transaction.hash().as_bytes()));
    submit_signed(transaction, idempotency_key, args)
}

fn transfer_command(args: &[String]) -> Result<(), String> {
    let wallet = Wallet::open(&PathBuf::from(required(args, "--wallet")?))?;
    let recipient = parse_address(required(args, "--to")?)?;
    let amount = required(args, "--amount")?
        .parse::<u128>()
        .map_err(|_| "--amount must be an unsigned NA amount".to_owned())?;
    let nonce = required(args, "--nonce")?
        .parse::<u64>()
        .map_err(|_| "--nonce must be an unsigned integer".to_owned())?;
    let timestamp = timestamp_arg(args)?;
    let transaction = wallet.sign_transfer(recipient, amount, nonce, timestamp)?;
    let tx_hash = hex_lower(transaction.hash().as_bytes());
    let idempotency_key = optional(args, "--idempotency-key")
        .map(str::to_owned)
        .unwrap_or_else(|| tx_hash.clone());
    submit_signed(transaction, idempotency_key, args)
}

fn poc_hash_arg(args: &[String], name: &str) -> Result<NulsHash, String> {
    let raw = decode_hex(required(args, name)?)?;
    let bytes: [u8; NulsHash::LENGTH] = raw.try_into().map_err(|_| {
        format!(
            "{name} must be a {}-byte transaction hash",
            NulsHash::LENGTH
        )
    })?;
    Ok(NulsHash::from_bytes(bytes))
}

fn poc_page(args: &[String]) -> Result<Value, String> {
    let limit = optional(args, "--limit")
        .unwrap_or("50")
        .parse::<u32>()
        .map_err(|_| "--limit must be an unsigned integer".to_owned())?;
    if limit == 0 || limit > nuls_api_bridge::MAX_POC_PAGE_LIMIT {
        return Err(format!(
            "--limit must be in 1..={}",
            nuls_api_bridge::MAX_POC_PAGE_LIMIT
        ));
    }
    let cursor = optional(args, "--cursor").map(str::to_owned);
    if let Some(cursor) = &cursor {
        nuls_api_bridge::parse_poc_cursor(cursor).map_err(|error| error.to_string())?;
    }
    Ok(json!({"limit":limit,"cursor":cursor}))
}

fn poc_payload(action: &str, args: &[String]) -> Result<PocTxDataV1, String> {
    let amount = |name| {
        required(args, name)?
            .parse::<u128>()
            .map_err(|_| format!("{name} must be an unsigned NA amount"))
    };
    match action {
        "register" => {
            let commission_bps = required(args, "--commission-bps")?
                .parse::<u16>()
                .map_err(|_| "--commission-bps must be an unsigned integer".to_owned())?;
            if commission_bps > 10_000 || commission_bps % 100 != 0 {
                return Err("PoC v1 commission must be a whole percentage in basis points (e.g. 1000 = 10%); chain-specific limits also apply".to_owned());
            }
            Ok(PocTxDataV1::RegisterAgent {
                packing_address: parse_address(required(args, "--packing-address")?)?,
                reward_address: parse_address(required(args, "--reward-address")?)?,
                deposit: amount("--deposit")?,
                commission_bps,
            })
        }
        "delegate" => Ok(PocTxDataV1::Delegate {
            agent_hash: poc_hash_arg(args, "--agent")?,
            amount: amount("--amount")?,
        }),
        "cancel" => Ok(PocTxDataV1::CancelDelegate {
            delegation_hash: poc_hash_arg(args, "--delegation")?,
        }),
        "stop" => Ok(PocTxDataV1::StopAgent {
            agent_hash: poc_hash_arg(args, "--agent")?,
        }),
        "append" => Ok(PocTxDataV1::AppendDeposit {
            agent_hash: poc_hash_arg(args, "--agent")?,
            amount: amount("--amount")?,
        }),
        "reduce" => Ok(PocTxDataV1::ReduceDeposit {
            agent_hash: poc_hash_arg(args, "--agent")?,
            amount: amount("--amount")?,
        }),
        _ => Err(format!("unknown PoC action: {action}")),
    }
}

fn poc_command(args: &[String]) -> Result<(), String> {
    let action = args.first().map(String::as_str)
        .ok_or_else(|| "poc requires register, delegate, cancel, stop, append, reduce, agents, delegations, round, or evidence".to_owned())?;
    let options = &args[1..];
    if action == "evidence" {
        let proof = poc_evidence(options)?;
        print_value(
            rpc(options)?.call(method::POC_SUBMIT_FORK_EVIDENCE, json!([proof]))?,
            options,
        );
        return Ok(());
    }
    if action == "agents" {
        print_value(
            rpc(options)?.call(method::POC_AGENTS, json!([poc_page(options)?]))?,
            options,
        );
        return Ok(());
    }
    if action == "delegations" {
        let agent = optional(options, "--agent")
            .map(|_| poc_hash_arg(options, "--agent"))
            .transpose()?
            .map(|hash| hex_lower(hash.as_bytes()));
        print_value(
            rpc(options)?.call(method::POC_DELEGATIONS, json!([agent, poc_page(options)?]))?,
            options,
        );
        return Ok(());
    }
    if action == "round" {
        print_value(rpc(options)?.call(method::POC_ROUND, json!([]))?, options);
        return Ok(());
    }
    // Resolve the action before opening a private wallet or doing network I/O.
    let data = poc_payload(action, options)?;
    let wallet = Wallet::open(&PathBuf::from(required(options, "--wallet")?))?;
    let transaction =
        wallet.sign_poc_transaction(data, nonce_arg(options)?, timestamp_arg(options)?)?;
    let hash = hex_lower(transaction.hash().as_bytes());
    if flag(options, "--unsigned") {
        return Err("PoC commands require authenticated PQ wallet signing".to_owned());
    }
    if flag(options, "--offline") {
        print_value(
            json!({"transaction_hash":hash,"raw_transaction_hex":hex_lower(&transaction.to_bytes()),"submitted":false}),
            options,
        );
        return Ok(());
    }
    let key = optional(options, "--idempotency-key")
        .map(str::to_owned)
        .unwrap_or(hash);
    submit_signed(transaction, key, options)
}

fn poc_evidence(args: &[String]) -> Result<String, String> {
    const MAX_PROOF_BYTES: usize = 64 * 1024;
    let bytes = match (
        optional(args, "--evidence-hex"),
        optional(args, "--proof-file"),
    ) {
        (Some(proof), None) => {
            if proof.len() > MAX_PROOF_BYTES * 2 {
                return Err("PoC fork proof exceeds 64 KiB".into());
            }
            decode_hex(proof)?
        }
        (None, Some(path)) => {
            use std::io::Read;
            let file = fs::File::open(path).map_err(|error| format!("read proof: {error}"))?;
            let mut proof = Vec::new();
            file.take((MAX_PROOF_BYTES + 1) as u64)
                .read_to_end(&mut proof)
                .map_err(|error| format!("read proof: {error}"))?;
            proof
        }
        _ => {
            return Err(
                "provide exactly one of --evidence-hex or --proof-file (binary POCF1 proof)".into(),
            )
        }
    };
    if bytes.len() > MAX_PROOF_BYTES || !bytes.starts_with(b"POCF1") {
        return Err("PoC fork proof must be a POCF1 proof of at most 64 KiB".into());
    }
    Ok(hex_lower(&bytes))
}

fn contract_command(args: &[String]) -> Result<(), String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err(
            "contract requires deploy, call, delete, simulate, code, storage, account-data, or receipt"
                .to_owned(),
        );
    };
    let options = &args[1..];
    match action {
        "deploy" => {
            let wallet = Wallet::open(&PathBuf::from(required(options, "--wallet")?))?;
            let bytecode_path = PathBuf::from(required(options, "--bytecode-file")?);
            let bytecode = fs::read(&bytecode_path)
                .map_err(|error| format!("read bytecode {}: {error}", bytecode_path.display()))?;
            if bytecode.is_empty() || bytecode.len() > nuls_api_bridge::MAX_CONTRACT_INPUT_HEX_BYTES
            {
                return Err("contract bytecode must be between 1 byte and 1 MiB".to_owned());
            }
            let vm = vm_type(options)?;
            let transaction = wallet.sign_contract_deploy_with_gas(
                vm,
                bytecode,
                nonce_arg(options)?,
                timestamp_arg(options)?,
                contract_gas_arg(options)?,
            )?;
            let key = optional(options, "--idempotency-key")
                .map(str::to_owned)
                .unwrap_or_else(|| hex_lower(transaction.hash().as_bytes()));
            submit_signed(transaction, key, options)
        }
        "call" => {
            let wallet = Wallet::open(&PathBuf::from(required(options, "--wallet")?))?;
            let contract = parse_address(required(options, "--contract")?)?;
            let input = decode_hex(optional(options, "--input-hex").unwrap_or(""))?;
            if input.len() > nuls_api_bridge::MAX_CONTRACT_INPUT_HEX_BYTES {
                return Err("contract input exceeds 1 MiB".to_owned());
            }
            let vm = vm_type(options)?;
            let transaction = wallet.sign_contract_call_with_gas(
                vm,
                contract,
                input,
                nonce_arg(options)?,
                timestamp_arg(options)?,
                contract_gas_arg(options)?,
            )?;
            let key = optional(options, "--idempotency-key")
                .map(str::to_owned)
                .unwrap_or_else(|| hex_lower(transaction.hash().as_bytes()));
            submit_signed(transaction, key, options)
        }
        "delete" => {
            let wallet = Wallet::open(&PathBuf::from(required(options, "--wallet")?))?;
            let contract = parse_address(required(options, "--contract")?)?;
            let vm = vm_type(options)?;
            let transaction = wallet.sign_contract_delete(
                vm,
                contract,
                nonce_arg(options)?,
                timestamp_arg(options)?,
            )?;
            let key = optional(options, "--idempotency-key")
                .map(str::to_owned)
                .unwrap_or_else(|| hex_lower(transaction.hash().as_bytes()));
            submit_signed(transaction, key, options)
        }
        "simulate" => {
            let contract = parse_address(required(options, "--contract")?)?;
            let caller = optional(options, "--caller")
                .map(parse_address)
                .transpose()?;
            let request = ContractSimulationRequest {
                contract_address: hex_lower(contract.as_bytes()),
                caller_address: caller.map(|address| hex_lower(address.as_bytes())),
                input_hex: optional(options, "--input-hex").unwrap_or("").to_owned(),
                gas_limit: optional(options, "--gas")
                    .unwrap_or("1000000")
                    .parse::<u64>()
                    .map_err(|_| "--gas must be an unsigned integer".to_owned())?,
                value_na: optional(options, "--value-na").map(str::to_owned),
                gas_price_na: optional(options, "--gas-price-na")
                    .map(|value| {
                        value
                            .parse::<u64>()
                            .map_err(|_| "--gas-price-na must be an unsigned integer".to_owned())
                    })
                    .transpose()?,
                max_fee_per_gas_na: optional(options, "--max-fee-per-gas-na")
                    .map(|value| {
                        value.parse::<u64>().map_err(|_| {
                            "--max-fee-per-gas-na must be an unsigned integer".to_owned()
                        })
                    })
                    .transpose()?,
                max_priority_fee_per_gas_na: optional(options, "--max-priority-fee-per-gas-na")
                    .map(|value| {
                        value.parse::<u64>().map_err(|_| {
                            "--max-priority-fee-per-gas-na must be an unsigned integer".to_owned()
                        })
                    })
                    .transpose()?,

                ..ContractSimulationRequest::default()
            };
            request.validate().map_err(|error| error.message)?;
            let result = rpc(options)?.call(
                method::CONTRACT_SIMULATE,
                json!([serde_json::to_value(request).map_err(|error| error.to_string())?]),
            )?;
            print_value(result, options);
            Ok(())
        }
        "code" => {
            let contract = parse_address(required(options, "--contract")?)?;
            let result = rpc(options)?.call(
                method::CONTRACT_CODE,
                json!([hex_lower(contract.as_bytes())]),
            )?;
            print_value(result, options);
            Ok(())
        }
        "storage" => {
            let contract = parse_address(required(options, "--contract")?)?;
            let result = rpc(options)?.call(
                method::CONTRACT_STORAGE,
                json!([hex_lower(contract.as_bytes()), required(options, "--slot")?]),
            )?;
            print_value(result, options);
            Ok(())
        }
        "account-data" => {
            let contract = parse_address(required(options, "--contract")?)?;
            let result = rpc(options)?.call(
                method::SVM_ACCOUNT_DATA,
                json!([hex_lower(contract.as_bytes())]),
            )?;
            print_value(result, options);
            Ok(())
        }
        "receipt" => {
            let result = rpc(options)?.call(
                method::RECEIPT_BY_HASH,
                json!([required(options, "--hash")?]),
            )?;
            print_value(result, options);
            Ok(())
        }
        other => Err(format!("unknown contract action: {other}")),
    }
}

fn submit_signed(
    transaction: Transaction,
    idempotency_key: String,
    args: &[String],
) -> Result<(), String> {
    let request = SubmitTransactionRequest {
        raw_transaction_hex: hex_lower(&transaction.to_bytes()),
        idempotency_key,
    };
    let result = rpc(args)?.call(
        method::SUBMIT_TRANSACTION,
        json!([serde_json::to_value(request).map_err(|error| error.to_string())?]),
    )?;
    print_value(result, args);
    Ok(())
}

fn timestamp_arg(args: &[String]) -> Result<u64, String> {
    optional(args, "--timestamp")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| "--timestamp must be an unsigned integer".to_owned())
        })
        .transpose()
        .map(|value| value.unwrap_or_else(unix_timestamp))
}

fn nonce_arg(args: &[String]) -> Result<u64, String> {
    required(args, "--nonce")?
        .parse::<u64>()
        .map_err(|_| "--nonce must be an unsigned integer".to_owned())
}

fn vm_type(args: &[String]) -> Result<VmType, String> {
    match optional(args, "--vm").unwrap_or("evm") {
        "evm" => Ok(VmType::Evm),
        "wasm" => Ok(VmType::Wasm),
        "move" => Ok(VmType::Move),
        "svm" => Ok(VmType::Svm),
        value => Err(format!("unsupported --vm value: {value}")),
    }
}

fn subscribe_command(args: &[String]) -> Result<(), String> {
    let url = required(args, "--ws")?;
    let topics = required(args, "--topics")?
        .split(',')
        .filter(|topic| !topic.is_empty())
        .collect::<Vec<_>>();
    if topics.is_empty() || topics.len() > 4 {
        return Err("--topics requires one to four comma-separated topics".to_owned());
    }
    let cursor = optional(args, "--cursor")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| "--cursor must be an unsigned integer".to_owned())
        })
        .transpose()?;
    let max_events = optional(args, "--max-events")
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| "--max-events must be a positive integer".to_owned())
        })
        .transpose()?
        .unwrap_or(usize::MAX);
    if max_events == 0 {
        return Err("--max-events must be positive".to_owned());
    }
    let mut request = url
        .into_client_request()
        .map_err(|error| error.to_string())?;
    if let Some(path) = optional(args, "--token-file") {
        let client =
            NativeRpcClient::from_url(DEFAULT_RPC_URL)?.with_token_file(&PathBuf::from(path))?;
        let token = client
            .bearer_value()
            .ok_or_else(|| "token file is empty".to_owned())?;
        request.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| "token contains invalid header bytes".to_owned())?,
        );
    }
    let (mut websocket, _) =
        tungstenite::connect(request).map_err(|error| format!("connect WebSocket: {error}"))?;
    websocket
        .send(Message::Text(
            json!({"action":"subscribe","topics":topics,"cursor":cursor})
                .to_string()
                .into(),
        ))
        .map_err(|error| format!("send subscription: {error}"))?;
    let mut events = 0usize;
    while events < max_events {
        let message = websocket
            .read()
            .map_err(|error| format!("read subscription: {error}"))?;
        match message {
            Message::Text(text) => {
                println!("{text}");
                let value: Value =
                    serde_json::from_str(text.as_str()).map_err(|error| error.to_string())?;
                if value.get("type").and_then(Value::as_str) == Some("error") {
                    return Err(format!(
                        "subscription {}",
                        value.get("code").and_then(Value::as_str).unwrap_or("error")
                    ));
                }
                if value.get("cursor").is_some() && value.get("topic").is_some() {
                    events += 1;
                }
            }
            Message::Ping(payload) => websocket
                .send(Message::Pong(payload))
                .map_err(|error| error.to_string())?,
            Message::Close(_) => break,
            _ => {}
        }
    }
    let _ = websocket.close(None);
    Ok(())
}

fn testnet_command(args: &[String]) -> Result<(), String> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err("testnet requires prepare, start, check, stop, or verify".to_owned());
    };
    let options = &args[1..];
    let root = find_repo_root()?;
    let directory = optional(options, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join(".local-testnet"));
    match action {
        "prepare" => {
            let nodes = testnet_number(options, "--nodes", 3, 1, 9)?.to_string();
            let chain_id =
                testnet_number(options, "--chain-id", 2, 1, u16::MAX as u64)?.to_string();
            run_testnet_script(
                &root,
                "prepare-local-testnet.sh",
                &[],
                &[
                    ("NULS_MARS_TESTNET_DIR", directory.as_os_str()),
                    ("NULS_MARS_TESTNET_NODES", std::ffi::OsStr::new(&nodes)),
                    (
                        "NULS_MARS_TESTNET_CHAIN_ID",
                        std::ffi::OsStr::new(&chain_id),
                    ),
                ],
            )
        }
        "start" => run_testnet_script(&root, "run-local-testnet.sh", &[directory.as_os_str()], &[]),
        "check" => run_testnet_script(
            &root,
            "check-local-testnet.sh",
            &[directory.as_os_str()],
            &[],
        ),
        "stop" => run_testnet_script(
            &root,
            "stop-local-testnet.sh",
            &[directory.as_os_str()],
            &[],
        ),
        "verify" => run_testnet_script(&root, "verify-native-tooling.sh", &[], &[]),
        other => Err(format!("unknown testnet action: {other}")),
    }
}

fn testnet_number(
    args: &[String],
    name: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, String> {
    let value = optional(args, name)
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| format!("{name} must be an integer"))
        })
        .transpose()?
        .unwrap_or(default);
    if !(minimum..=maximum).contains(&value) {
        return Err(format!("{name} must be between {minimum} and {maximum}"));
    }
    Ok(value)
}

fn contract_gas_arg(args: &[String]) -> Result<u64, String> {
    let value = optional(args, "--gas")
        .unwrap_or("1000000")
        .parse::<u64>()
        .map_err(|_| "--gas must be an unsigned integer".to_owned())?;
    if value == 0 || value > nuls_transaction::EVM_BLOCK_GAS_LIMIT {
        return Err(format!(
            "--gas must be between 1 and {}",
            nuls_transaction::EVM_BLOCK_GAS_LIMIT
        ));
    }
    Ok(value)
}

fn find_repo_root() -> Result<PathBuf, String> {
    let current = std::env::current_dir().map_err(|error| error.to_string())?;
    current
        .ancestors()
        .find(|path| path.join("scripts/prepare-local-testnet.sh").is_file())
        .map(Path::to_path_buf)
        .ok_or_else(|| "run nuls-cli testnet from inside the NULS Mars repository".to_owned())
}

fn run_testnet_script(
    root: &Path,
    name: &str,
    arguments: &[&std::ffi::OsStr],
    environment: &[(&str, &std::ffi::OsStr)],
) -> Result<(), String> {
    let script = root.join("scripts").join(name);
    if !script.is_file() {
        return Err(format!("testnet script is missing: {}", script.display()));
    }
    let mut command = Command::new(&script);
    command.current_dir(root).args(arguments);
    for (key, value) in environment {
        command.env(key, value);
    }
    let status = command
        .status()
        .map_err(|error| format!("start {}: {error}", script.display()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{} failed with {status}", script.display()))
    }
}

fn address_arg(args: &[String]) -> Result<String, String> {
    if let Some(address) = optional(args, "--address") {
        let address = parse_address(address)?;
        return Ok(hex_lower(address.as_bytes()));
    }
    let wallet = Wallet::open(&PathBuf::from(required(args, "--wallet")?))?;
    Ok(hex_lower(wallet.address().as_bytes()))
}

fn rpc(args: &[String]) -> Result<NativeRpcClient, String> {
    let client = NativeRpcClient::from_url(optional(args, "--rpc").unwrap_or(DEFAULT_RPC_URL))?;
    match optional(args, "--token-file") {
        Some(path) => client.with_token_file(&PathBuf::from(path)),
        None => Ok(client),
    }
}

fn chain_id(args: &[String]) -> Result<ChainId, String> {
    let value = optional(args, "--chain-id").unwrap_or("1");
    let value = value
        .parse::<u16>()
        .map_err(|_| "--chain-id must be between 1 and 65535".to_owned())?;
    ChainId::new(value).map_err(|error| error.to_string())
}

fn wallet_suite(args: &[String], default: CryptoSuite) -> Result<CryptoSuite, String> {
    optional(args, "--suite")
        .map(CryptoSuite::from_config_str)
        .transpose()
        .map_err(|error| error.to_string())
        .map(|suite| suite.unwrap_or(default))
}

fn required<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    optional(args, name).ok_or_else(|| format!("missing required {name}"))
}

fn optional<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|argument| argument == name)
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|argument| argument == name)
}

fn print_value(value: Value, args: &[String]) {
    if flag(args, "--json") {
        println!(
            "{}",
            serde_json::to_string(&value).expect("JSON value serializes")
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("JSON value serializes")
        );
    }
}

fn print_usage() {
    println!(
        "{}",
        r#"nuls-cli commands:
  wallet create --file PATH [--chain-id ID] [--suite pq-high] [--hex]
  wallet import --file PATH --seed-file OWNER_ONLY_32_BYTE_FILE [--chain-id ID] [--suite pq-high] [--hex]
  wallet address --file PATH [--hex]
  wallet migrate --from-wallet OLD --to-wallet NEW [--amount NA] [--nonce N] [--timestamp UNIX] [--rpc URL] [--token-file PATH]
  chain [--rpc URL] [--token-file PATH] [--json]
  account (--address ADDRESS | --wallet PATH) [--rpc URL] [--token-file PATH] [--json]
  balance (--address ADDRESS | --wallet PATH) [--rpc URL] [--token-file PATH] [--json]
  block --height N [--include-transactions] [--rpc URL] [--token-file PATH] [--json]
  transaction --hash HEX [--rpc URL] [--token-file PATH] [--json]
  receipt --hash HEX [--rpc URL] [--token-file PATH] [--json]
  transfer --wallet PATH --to ADDRESS --amount NA --nonce N [--timestamp UNIX] [--idempotency-key KEY] [--rpc URL] [--token-file PATH] [--json]
  poc register --wallet PATH --packing-address ADDRESS --reward-address ADDRESS --deposit NA --commission-bps N --nonce N [--offline]
  poc delegate --wallet PATH --agent HASH --amount NA --nonce N [--offline]
  poc cancel --wallet PATH --delegation HASH --nonce N [--offline]
  poc stop --wallet PATH --agent HASH --nonce N [--offline]
  poc append|reduce --wallet PATH --agent HASH --amount NA --nonce N [--offline]
  poc agents [--limit 1..200] [--cursor HEIGHT:HASH] [--rpc URL] [--json]
  poc delegations [--agent HASH] [--limit 1..200] [--cursor HEIGHT:HASH] [--rpc URL] [--json]
  poc round [--rpc URL] [--json]
  poc evidence (--proof-file PATH | --evidence-hex HEX) [--rpc URL] [--json]
  contract deploy --wallet PATH --bytecode-file PATH --nonce N [--gas N] [--vm evm|svm|move|wasm]
  contract call --wallet PATH --contract ADDRESS --nonce N [--input-hex HEX] [--gas N] [--vm evm|svm|move|wasm]
  contract delete --wallet PATH --contract ADDRESS --nonce N [--vm evm|svm|move|wasm]
  contract simulate --contract ADDRESS [--caller ADDRESS] [--input-hex HEX] [--gas N] [--value-na NA] [--gas-price-na N | --max-fee-per-gas-na N --max-priority-fee-per-gas-na N]
  contract code --contract ADDRESS
  contract storage --contract ADDRESS --slot 32_BYTE_HEX
  contract account-data --contract ADDRESS
  contract receipt --hash HEX
  subscribe --ws ws://HOST:PORT/v1/ws --topics newHeads,transactions,logs [--cursor N] [--max-events N] [--token-file PATH]
  testnet prepare [--dir PATH] [--nodes N] [--chain-id ID]
  testnet start|check|stop [--dir PATH]
  testnet verify

New wallets use ML-DSA-87 (pq-high). Native EVM/SVM/Move/WASM contract transactions use ML-DSA-87; legacy secp256k1/raw Ethereum transactions remain disabled. Secret seeds are never accepted as command-line values."#
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poc_evidence_input_is_bounded_and_has_no_penalty_authority() {
        assert!(poc_evidence(&[]).is_err());
        assert!(poc_evidence(&["--evidence-hex".into(), "00".into()]).is_err());
        let proof = hex_lower(b"POCF1test");
        assert_eq!(
            poc_evidence(&["--evidence-hex".into(), proof.clone()]).unwrap(),
            proof
        );
        assert!(poc_evidence(&["--evidence-hex".into(), "00".repeat(65537)]).is_err());
        assert!(poc_evidence(&[
            "--evidence-hex".into(),
            proof,
            "--proof-file".into(),
            "unused".into()
        ])
        .is_err());
    }

    #[test]
    fn poc_cli_requires_valid_hashes_bounded_pages_and_explicit_commission_units() {
        let args = [
            "--agent".into(),
            "00".repeat(64),
            "--amount".into(),
            "2000000000000000".into(),
        ];
        assert!(matches!(
            poc_payload("delegate", &args).unwrap(),
            PocTxDataV1::Delegate {
                amount: 2_000_000_000_000_000,
                ..
            }
        ));
        assert!(poc_payload(
            "delegate",
            &["--agent".into(), "00".into(), "--amount".into(), "1".into()]
        )
        .is_err());
        assert!(poc_page(&["--limit".into(), "201".into()]).is_err());
        assert!(poc_page(&["--limit".into(), "0".into()]).is_err());
        assert_eq!(poc_page(&[]).unwrap()["limit"], 50);
        assert!(poc_payload("red-card", &[]).is_err());
        assert!(
            poc_payload("register", &["--commission-bps".into(), "1050".into()])
                .unwrap_err()
                .contains("whole percentage")
        );
    }

    #[test]
    fn testnet_options_are_bounded_and_repository_is_discoverable() {
        assert_eq!(testnet_number(&[], "--nodes", 3, 1, 9).unwrap(), 3);
        assert!(
            testnet_number(&["--nodes".to_owned(), "0".to_owned()], "--nodes", 3, 1, 9).is_err()
        );
        assert!(testnet_number(
            &["--chain-id".to_owned(), "65536".to_owned()],
            "--chain-id",
            2,
            1,
            u16::MAX as u64
        )
        .is_err());
        assert!(find_repo_root()
            .unwrap()
            .join("scripts/run-local-testnet.sh")
            .is_file());
    }
}
