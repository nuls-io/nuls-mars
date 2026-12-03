use std::env;
use std::fmt;
use std::io::{self, Write};

use nuls_compute_pool::{
    estimate_monthly_roi, HardwareTier, RoiEstimateInput, COMPUTE_POOL_NA_PER_NULS,
};

const DEFAULT_CONFIG_PATH: &str = "~/.nuls-compute/config.toml";

fn main() {
    let outcome = run_cli(env::args().skip(1));
    let exit_code = match outcome {
        Ok(output) => {
            print!("{output}");
            0
        }
        Err(CliError::Help(output)) => {
            print!("{output}");
            0
        }
        Err(error) => {
            let _ = writeln!(io::stderr(), "{error}");
            2
        }
    };
    std::process::exit(exit_code);
}

fn run_cli<I, S>(args: I) -> Result<String, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let cli = parse_cli(args)?;
    Ok(render_command(&cli))
}

#[derive(Debug, Clone, PartialEq)]
struct Cli {
    config: String,
    verbose: bool,
    log_file: Option<String>,
    command: Command,
}

impl Default for Cli {
    fn default() -> Self {
        Self {
            config: DEFAULT_CONFIG_PATH.to_string(),
            verbose: false,
            log_file: None,
            command: Command::Help,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Command {
    Join(JoinCommand),
    Status(StatusCommand),
    Benchmark(BenchmarkCommand),
    Withdraw(WithdrawCommand),
    Daemon { action: DaemonAction },
    Config(ConfigCommand),
    Info,
    HardwareInfo,
    Solo,
    PoolCreate(PoolCreateCommand),
    PoolStatus,
    Roi(RoiCommand),
    Help,
}

#[derive(Debug, Clone, PartialEq)]
struct JoinCommand {
    pool: String,
    payout_address: Option<String>,
    daemon: bool,
    backend: Option<String>,
    hardware: String,
    max_memory_ratio_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatusCommand {
    json: bool,
    watch: bool,
    interval_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BenchmarkCommand {
    full: bool,
    backend: Option<String>,
    json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WithdrawCommand {
    history: bool,
    to: Option<String>,
    amount_na: Option<u128>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonAction {
    Start,
    Stop,
    Restart,
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigCommand {
    show: bool,
    set: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PoolCreateCommand {
    name: String,
    bind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoiCommand {
    hardware_tier: HardwareTier,
    provider_tflops_x100: u64,
    pool_tflops_x100: u64,
    epoch_reward_nuls: u64,
    tip_min_nuls: u64,
    tip_max_nuls: u64,
    power_cost_cents: u64,
    nuls_price_cents: u64,
    current_block: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliError {
    Help(String),
    MissingCommand,
    MissingValue(&'static str),
    UnknownFlag(String),
    UnknownCommand(String),
    InvalidValue { flag: &'static str, value: String },
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Help(output) => formatter.write_str(output),
            Self::MissingCommand => formatter.write_str("missing command; run `nuls-compute help`"),
            Self::MissingValue(flag) => write!(formatter, "missing value for {flag}"),
            Self::UnknownFlag(flag) => write!(formatter, "unknown flag: {flag}"),
            Self::UnknownCommand(command) => write!(formatter, "unknown command: {command}"),
            Self::InvalidValue { flag, value } => {
                write!(formatter, "invalid value for {flag}: {value}")
            }
        }
    }
}

fn parse_cli<I, S>(args: I) -> Result<Cli, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args = args.into_iter().map(Into::into).collect::<Vec<_>>();
    if args.is_empty() {
        return Err(CliError::Help(help_text()));
    }

    let mut cli = Cli::default();
    while let Some(arg) = args.first().cloned() {
        match arg.as_str() {
            "help" | "--help" | "-h" => return Err(CliError::Help(help_text())),
            "--config" | "-c" => {
                args.remove(0);
                cli.config = take_value(&mut args, "--config")?;
            }
            "--verbose" | "-v" => {
                args.remove(0);
                cli.verbose = true;
            }
            "--log-file" => {
                args.remove(0);
                cli.log_file = Some(take_value(&mut args, "--log-file")?);
            }
            _ if arg.starts_with('-') => return Err(CliError::UnknownFlag(arg)),
            _ => break,
        }
    }

    if args.is_empty() {
        return Err(CliError::MissingCommand);
    }
    let command = args.remove(0);
    cli.command = match command.as_str() {
        "join" => Command::Join(parse_join(args)?),
        "status" => Command::Status(parse_status(args)?),
        "benchmark" => Command::Benchmark(parse_benchmark(args)?),
        "withdraw" => Command::Withdraw(parse_withdraw(args)?),
        "daemon" => Command::Daemon {
            action: parse_daemon_action(args)?,
        },
        "config" => Command::Config(parse_config(args)?),
        "info" => Command::Info,
        "hardware" => parse_hardware(args)?,
        "solo" => Command::Solo,
        "pool" => parse_pool(args)?,
        "roi" => Command::Roi(parse_roi(args)?),
        "help" => return Err(CliError::Help(help_text())),
        other => return Err(CliError::UnknownCommand(other.to_string())),
    };
    Ok(cli)
}

fn parse_join(mut args: Vec<String>) -> Result<JoinCommand, CliError> {
    let mut pool = None;
    let mut payout_address = None;
    let mut daemon = false;
    let mut backend = None;
    let mut hardware = "auto-detect".to_string();
    let mut max_memory_ratio_bps = 8_000;

    while let Some(arg) = pop_front(&mut args) {
        match arg.as_str() {
            "--pool" | "-p" => pool = Some(take_value(&mut args, "--pool")?),
            "--payout-address" | "-a" => {
                payout_address = Some(take_value(&mut args, "--payout-address")?)
            }
            "--daemon" | "-d" => daemon = true,
            "--backend" => backend = Some(take_value(&mut args, "--backend")?),
            "--hardware" => hardware = take_value(&mut args, "--hardware")?,
            "--max-memory-ratio" => {
                let value = take_value(&mut args, "--max-memory-ratio")?;
                max_memory_ratio_bps = parse_ratio_bps("--max-memory-ratio", &value)?;
            }
            other if other.starts_with('-') => {
                return Err(CliError::UnknownFlag(other.to_string()))
            }
            endpoint => {
                if pool.is_some() {
                    return Err(CliError::InvalidValue {
                        flag: "pool",
                        value: endpoint.to_string(),
                    });
                }
                pool = Some(endpoint.to_string());
            }
        }
    }

    Ok(JoinCommand {
        pool: pool.ok_or(CliError::MissingValue("pool endpoint"))?,
        payout_address,
        daemon,
        backend,
        hardware,
        max_memory_ratio_bps,
    })
}

fn parse_status(mut args: Vec<String>) -> Result<StatusCommand, CliError> {
    let mut command = StatusCommand {
        json: false,
        watch: false,
        interval_secs: 2,
    };
    while let Some(arg) = pop_front(&mut args) {
        match arg.as_str() {
            "--json" => command.json = true,
            "--watch" | "-w" => command.watch = true,
            "--interval" => {
                let value = take_value(&mut args, "--interval")?;
                command.interval_secs = parse_u64("--interval", &value)?;
            }
            other => return Err(CliError::UnknownFlag(other.to_string())),
        }
    }
    Ok(command)
}

fn parse_benchmark(mut args: Vec<String>) -> Result<BenchmarkCommand, CliError> {
    let mut command = BenchmarkCommand {
        full: false,
        backend: None,
        json: false,
    };
    while let Some(arg) = pop_front(&mut args) {
        match arg.as_str() {
            "--full" => command.full = true,
            "--backend" => command.backend = Some(take_value(&mut args, "--backend")?),
            "--json" => command.json = true,
            other => return Err(CliError::UnknownFlag(other.to_string())),
        }
    }
    Ok(command)
}

fn parse_withdraw(mut args: Vec<String>) -> Result<WithdrawCommand, CliError> {
    let mut command = WithdrawCommand {
        history: false,
        to: None,
        amount_na: None,
    };
    while let Some(arg) = pop_front(&mut args) {
        match arg.as_str() {
            "--history" => command.history = true,
            "--to" => command.to = Some(take_value(&mut args, "--to")?),
            "--amount" => {
                let value = take_value(&mut args, "--amount")?;
                command.amount_na = Some(parse_u128("--amount", &value)?);
            }
            other => return Err(CliError::UnknownFlag(other.to_string())),
        }
    }
    Ok(command)
}

fn parse_daemon_action(mut args: Vec<String>) -> Result<DaemonAction, CliError> {
    let action = take_value(&mut args, "daemon action")?;
    if !args.is_empty() {
        return Err(CliError::UnknownFlag(args[0].clone()));
    }
    match action.as_str() {
        "start" => Ok(DaemonAction::Start),
        "stop" => Ok(DaemonAction::Stop),
        "restart" => Ok(DaemonAction::Restart),
        "status" => Ok(DaemonAction::Status),
        _ => Err(CliError::InvalidValue {
            flag: "daemon action",
            value: action,
        }),
    }
}

fn parse_config(mut args: Vec<String>) -> Result<ConfigCommand, CliError> {
    let mut command = ConfigCommand {
        show: false,
        set: None,
    };
    while let Some(arg) = pop_front(&mut args) {
        match arg.as_str() {
            "--show" => command.show = true,
            "--set" => command.set = Some(take_value(&mut args, "--set")?),
            other => return Err(CliError::UnknownFlag(other.to_string())),
        }
    }
    Ok(command)
}

fn parse_hardware(mut args: Vec<String>) -> Result<Command, CliError> {
    let subcommand = take_value(&mut args, "hardware subcommand")?;
    if !args.is_empty() {
        return Err(CliError::UnknownFlag(args[0].clone()));
    }
    match subcommand.as_str() {
        "info" => Ok(Command::HardwareInfo),
        _ => Err(CliError::UnknownCommand(format!("hardware {subcommand}"))),
    }
}

fn parse_pool(mut args: Vec<String>) -> Result<Command, CliError> {
    let subcommand = take_value(&mut args, "pool subcommand")?;
    match subcommand.as_str() {
        "create" => {
            let mut name = None;
            let mut bind = "0.0.0.0:9090".to_string();
            while let Some(arg) = pop_front(&mut args) {
                match arg.as_str() {
                    "--name" => name = Some(take_value(&mut args, "--name")?),
                    "--bind" => bind = take_value(&mut args, "--bind")?,
                    other => return Err(CliError::UnknownFlag(other.to_string())),
                }
            }
            Ok(Command::PoolCreate(PoolCreateCommand {
                name: name.ok_or(CliError::MissingValue("--name"))?,
                bind,
            }))
        }
        "status" => {
            if !args.is_empty() {
                return Err(CliError::UnknownFlag(args[0].clone()));
            }
            Ok(Command::PoolStatus)
        }
        _ => Err(CliError::UnknownCommand(format!("pool {subcommand}"))),
    }
}

fn parse_roi(mut args: Vec<String>) -> Result<RoiCommand, CliError> {
    let mut command = RoiCommand {
        hardware_tier: HardwareTier::Tier1EntryGpu,
        provider_tflops_x100: 260,
        pool_tflops_x100: 50_000,
        epoch_reward_nuls: 10_000,
        tip_min_nuls: 3,
        tip_max_nuls: 10,
        power_cost_cents: 500,
        nuls_price_cents: 100,
        current_block: 0,
    };
    while let Some(arg) = pop_front(&mut args) {
        match arg.as_str() {
            "--hardware-tier" => {
                let value = take_value(&mut args, "--hardware-tier")?;
                command.hardware_tier = parse_hardware_tier(&value)?;
            }
            "--provider-tflops-x100" => {
                let value = take_value(&mut args, "--provider-tflops-x100")?;
                command.provider_tflops_x100 = parse_u64("--provider-tflops-x100", &value)?;
            }
            "--pool-tflops-x100" => {
                let value = take_value(&mut args, "--pool-tflops-x100")?;
                command.pool_tflops_x100 = parse_u64("--pool-tflops-x100", &value)?;
            }
            "--epoch-reward-nuls" => {
                let value = take_value(&mut args, "--epoch-reward-nuls")?;
                command.epoch_reward_nuls = parse_u64("--epoch-reward-nuls", &value)?;
            }
            "--tip-min-nuls" => {
                let value = take_value(&mut args, "--tip-min-nuls")?;
                command.tip_min_nuls = parse_u64("--tip-min-nuls", &value)?;
            }
            "--tip-max-nuls" => {
                let value = take_value(&mut args, "--tip-max-nuls")?;
                command.tip_max_nuls = parse_u64("--tip-max-nuls", &value)?;
            }
            "--power-cost-cents" => {
                let value = take_value(&mut args, "--power-cost-cents")?;
                command.power_cost_cents = parse_u64("--power-cost-cents", &value)?;
            }
            "--nuls-price-cents" => {
                let value = take_value(&mut args, "--nuls-price-cents")?;
                command.nuls_price_cents = parse_u64("--nuls-price-cents", &value)?;
            }
            "--current-block" => {
                let value = take_value(&mut args, "--current-block")?;
                command.current_block = parse_u64("--current-block", &value)?;
            }
            other => return Err(CliError::UnknownFlag(other.to_string())),
        }
    }
    Ok(command)
}

fn render_command(cli: &Cli) -> String {
    match &cli.command {
        Command::Join(command) => format!(
            "joining pool {}\nconfig={}\nhardware={}\nbackend={}\ndaemon={}\nmax_memory_ratio_bps={}\n",
            command.pool,
            cli.config,
            command.hardware,
            command.backend.as_deref().unwrap_or("auto"),
            command.daemon,
            command.max_memory_ratio_bps
        ),
        Command::Status(command) => format!(
            "provider status requested\njson={}\nwatch={}\ninterval_secs={}\n",
            command.json, command.watch, command.interval_secs
        ),
        Command::Benchmark(command) => format!(
            "benchmark requested\nfull={}\nbackend={}\njson={}\n",
            command.full,
            command.backend.as_deref().unwrap_or("auto"),
            command.json
        ),
        Command::Withdraw(command) => format!(
            "withdraw requested\nhistory={}\nto={}\namount_na={}\n",
            command.history,
            command.to.as_deref().unwrap_or("default"),
            command
                .amount_na
                .map_or_else(|| "all".to_string(), |amount| amount.to_string())
        ),
        Command::Daemon { action } => format!("daemon action: {action:?}\n"),
        Command::Config(command) => format!(
            "config requested\npath={}\nshow={}\nset={}\n",
            cli.config,
            command.show,
            command.set.as_deref().unwrap_or("")
        ),
        Command::Info => "nuls-compute: edge compute provider CLI\n".to_string(),
        Command::HardwareInfo => "hardware info requested\nbackend=auto-detect\n".to_string(),
        Command::Solo => format!("solo miner mode\nconfig={}\n", cli.config),
        Command::PoolCreate(command) => {
            format!("pool create\nname={}\nbind={}\n", command.name, command.bind)
        }
        Command::PoolStatus => "pool status requested\n".to_string(),
        Command::Roi(command) => render_roi(command),
        Command::Help => help_text(),
    }
}

fn render_roi(command: &RoiCommand) -> String {
    let estimate = estimate_monthly_roi(RoiEstimateInput {
        hardware_tier: command.hardware_tier,
        provider_tflops_x100: command.provider_tflops_x100,
        pool_tflops_x100: command.pool_tflops_x100,
        epoch_reward_na: u128::from(command.epoch_reward_nuls)
            .saturating_mul(COMPUTE_POOL_NA_PER_NULS),
        monthly_inference_tip_min_na: u128::from(command.tip_min_nuls)
            .saturating_mul(COMPUTE_POOL_NA_PER_NULS),
        monthly_inference_tip_max_na: u128::from(command.tip_max_nuls)
            .saturating_mul(COMPUTE_POOL_NA_PER_NULS),
        monthly_power_cost_cents: command.power_cost_cents,
        nuls_price_cents: command.nuls_price_cents,
        current_block: command.current_block,
    });
    format!(
        "roi estimate\nshare_ppm={}\nbootstrap_multiplier={}\nmonthly_mining_na={}\nmonthly_net_low_na={}\nmonthly_net_high_na={}\n",
        estimate.compute_share_ppm,
        estimate.bootstrap_multiplier,
        estimate.monthly_mining_reward_na,
        estimate.monthly_net_low_na,
        estimate.monthly_net_high_na
    )
}

fn help_text() -> String {
    [
        "nuls-compute - NULS edge compute provider CLI",
        "",
        "USAGE:",
        "  nuls-compute [--config PATH] [--verbose] [--log-file PATH] <COMMAND>",
        "",
        "COMMANDS:",
        "  join <pool_endpoint> [--hardware auto-detect] [--backend metal] [--daemon]",
        "  status [--json] [--watch] [--interval SECS]",
        "  benchmark [--full] [--backend BACKEND] [--json]",
        "  withdraw [--history] [--to ADDRESS] [--amount NA]",
        "  daemon <start|stop|restart|status>",
        "  config [--show] [--set key=value]",
        "  info",
        "  hardware info",
        "  solo",
        "  pool create --name NAME [--bind HOST:PORT]",
        "  pool status",
        "  roi [--hardware-tier tier1] [--provider-tflops-x100 N]",
        "",
    ]
    .join("\n")
}

fn parse_hardware_tier(value: &str) -> Result<HardwareTier, CliError> {
    match value {
        "tier0" | "cpu" => Ok(HardwareTier::Tier0Cpu),
        "tier1" | "entry" => Ok(HardwareTier::Tier1EntryGpu),
        "tier2" | "mid" => Ok(HardwareTier::Tier2MidGpu),
        "tier3" | "high" => Ok(HardwareTier::Tier3HighGpu),
        "tier4" | "multi" => Ok(HardwareTier::Tier4MultiGpu),
        _ => Err(CliError::InvalidValue {
            flag: "--hardware-tier",
            value: value.to_string(),
        }),
    }
}

fn parse_ratio_bps(flag: &'static str, value: &str) -> Result<u16, CliError> {
    let (whole, fractional) = value.split_once('.').unwrap_or((value, ""));
    let whole = parse_u64(flag, whole)?;
    if whole > 1 {
        return Err(CliError::InvalidValue {
            flag,
            value: value.to_string(),
        });
    }
    let mut bps = whole.saturating_mul(10_000);
    let mut scale = 1_000;
    for digit in fractional.chars().take(4) {
        let digit = digit.to_digit(10).ok_or_else(|| CliError::InvalidValue {
            flag,
            value: value.to_string(),
        })?;
        bps = bps.saturating_add(u64::from(digit).saturating_mul(scale));
        scale /= 10;
    }
    if bps > 10_000 {
        return Err(CliError::InvalidValue {
            flag,
            value: value.to_string(),
        });
    }
    Ok(bps as u16)
}

fn parse_u64(flag: &'static str, value: &str) -> Result<u64, CliError> {
    value.parse().map_err(|_| CliError::InvalidValue {
        flag,
        value: value.to_string(),
    })
}

fn parse_u128(flag: &'static str, value: &str) -> Result<u128, CliError> {
    value.parse().map_err(|_| CliError::InvalidValue {
        flag,
        value: value.to_string(),
    })
}

fn take_value(args: &mut Vec<String>, flag: &'static str) -> Result<String, CliError> {
    if args.is_empty() {
        Err(CliError::MissingValue(flag))
    } else {
        Ok(args.remove(0))
    }
}

fn pop_front(args: &mut Vec<String>) -> Option<String> {
    if args.is_empty() {
        None
    } else {
        Some(args.remove(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_join_with_global_config_and_resource_flags() {
        let cli = parse_cli([
            "--config",
            "provider.toml",
            "join",
            "ws://pool.example/ws",
            "--hardware",
            "auto-detect",
            "--backend",
            "metal",
            "--max-memory-ratio",
            "0.75",
            "--daemon",
        ])
        .unwrap();

        assert_eq!(cli.config, "provider.toml");
        assert!(matches!(
            cli.command,
            Command::Join(JoinCommand {
                daemon: true,
                max_memory_ratio_bps: 7_500,
                ..
            })
        ));
        let output = render_command(&cli);
        assert!(output.contains("joining pool ws://pool.example/ws"));
        assert!(output.contains("backend=metal"));
    }

    #[test]
    fn parses_status_and_benchmark_flags() {
        let status = parse_cli(["status", "--json", "--watch", "--interval", "5"]).unwrap();
        assert_eq!(
            status.command,
            Command::Status(StatusCommand {
                json: true,
                watch: true,
                interval_secs: 5
            })
        );

        let benchmark = parse_cli(["benchmark", "--full", "--backend", "cuda", "--json"]).unwrap();
        assert_eq!(
            benchmark.command,
            Command::Benchmark(BenchmarkCommand {
                full: true,
                backend: Some("cuda".to_string()),
                json: true
            })
        );
    }

    #[test]
    fn parses_pool_create_hardware_info_and_roi() {
        let pool = parse_cli([
            "pool",
            "create",
            "--name",
            "MyPool",
            "--bind",
            "0.0.0.0:9090",
        ])
        .unwrap();
        assert_eq!(
            pool.command,
            Command::PoolCreate(PoolCreateCommand {
                name: "MyPool".to_string(),
                bind: "0.0.0.0:9090".to_string()
            })
        );

        assert_eq!(
            parse_cli(["hardware", "info"]).unwrap().command,
            Command::HardwareInfo
        );

        let roi = parse_cli([
            "roi",
            "--hardware-tier",
            "tier2",
            "--provider-tflops-x100",
            "740",
            "--pool-tflops-x100",
            "50000",
        ])
        .unwrap();
        assert!(matches!(
            roi.command,
            Command::Roi(RoiCommand {
                hardware_tier: HardwareTier::Tier2MidGpu,
                provider_tflops_x100: 740,
                ..
            })
        ));
        assert!(render_command(&roi).contains("roi estimate"));
    }

    #[test]
    fn rejects_unknown_command_and_missing_required_values() {
        assert!(matches!(
            parse_cli(["missing"]),
            Err(CliError::UnknownCommand(command)) if command == "missing"
        ));
        assert!(matches!(
            parse_cli(["join"]),
            Err(CliError::MissingValue("pool endpoint"))
        ));
        assert!(matches!(
            parse_cli(["daemon", "pause"]),
            Err(CliError::InvalidValue {
                flag: "daemon action",
                ..
            })
        ));
    }
}
