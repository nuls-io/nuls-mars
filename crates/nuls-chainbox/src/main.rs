use std::path::PathBuf;

use clap::{Parser, Subcommand};
use nuls_chainbox::{init_project, render_project, ChainSpec, Result};

#[derive(Debug, Parser)]
#[command(
    name = "nuls-chainbox",
    version,
    about = "NULS Mars chain specification compiler"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a new ChainBox project scaffold.
    Init {
        project: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        chain_id: Option<u16>,
        #[arg(long, value_name = "128-HEX-CHARS")]
        genesis_commitment: Option<String>,
    },
    /// Validate chainbox.toml without reading secrets or starting a node.
    Validate {
        #[arg(short, long, default_value = ".")]
        project: PathBuf,
    },
    /// Derive the PoC genesis commitment from public policy/allocations only.
    PocGenesisCommitment {
        #[arg(short, long, default_value = ".")]
        project: PathBuf,
    },
    /// Produce normalized spec, manifest, and a current NodeConfig adapter.
    Render {
        #[arg(short, long, default_value = ".")]
        project: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("nuls-chainbox failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Args::parse().command {
        Command::Init {
            project,
            name,
            chain_id,
            genesis_commitment,
        } => {
            init_project(
                &project,
                name.as_deref(),
                chain_id,
                genesis_commitment.as_deref(),
            )?;
            println!("ChainBox project initialized at {}", project.display());
        }
        Command::Validate { project } => {
            let spec = ChainSpec::from_toml_file(project.join("chainbox.toml"))?;
            spec.validate()?;
            println!("chain specification valid");
            println!("spec_digest={}", spec.digest_hex()?);
        }
        Command::PocGenesisCommitment { project } => {
            let spec = ChainSpec::from_toml_file(project.join("chainbox.toml"))?;
            println!("{}", spec.poc_genesis_commitment()?);
        }
        Command::Render { project, output } => {
            let build = render_project(&project, output.as_deref())?;
            println!("ChainBox artifacts rendered at {}", build.display());
        }
    }
    Ok(())
}
