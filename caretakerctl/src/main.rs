//! `caretakerctl` — operator CLI.
//!
//! ## Phase-1 subcommands
//!
//! - `info` — print daemon metadata.
//! - `inventory list` — list repository records.
//! - `inventory show <repo-id>` — single repository detail.
//! - `inventory plan <repo-id>` — latest plan for a repository.
//! - `policy validate` — validate the embedded policy bundle.
//! - `policy digest` — print the embedded policy bundle digest.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use url::Url;

#[derive(Debug, Parser)]
#[command(name = "caretakerctl", about = "caretaker operator CLI", version)]
struct Args {
    /// Address of the daemon's admin API.
    #[arg(long, env = "CARETAKERCTL_URL", default_value = "http://127.0.0.1:7878")]
    url: Url,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Print daemon metadata.
    Info,
    /// Inventory commands.
    Inventory {
        #[command(subcommand)]
        cmd: InventoryCmd,
    },
    /// Policy commands.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Audit-log evidence commands (offline; no daemon needed).
    Evidence {
        #[command(subcommand)]
        cmd: EvidenceCmd,
    },
}

#[derive(Debug, Subcommand)]
enum InventoryCmd {
    /// List known repositories.
    List,
    /// Show a single repository by id.
    Show { id: String },
    /// Show the latest plan for a repository.
    Plan { id: String },
}

#[derive(Debug, Subcommand)]
enum PolicyCmd {
    /// Validate the embedded policy bundle and print its digest.
    Validate,
    /// Print the embedded policy bundle digest.
    Digest,
}

#[derive(Debug, Subcommand)]
enum EvidenceCmd {
    /// Verify a JSONL audit log against a directory of PEM-encoded
    /// ED25519 public keys. Each PEM file's stem is the expected
    /// `signing_key_id`. Exits non-zero on any defect.
    Verify {
        /// Path to a JSONL audit log.
        log: std::path::PathBuf,
        /// Directory of PEM-encoded public keys.
        #[arg(long, env = "CARETAKERCTL_KEYS_DIR")]
        keys_dir: std::path::PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    let client = reqwest::Client::new();
    match args.cmd {
        Cmd::Info => print_info(),
        Cmd::Inventory { cmd } => inventory(&client, &args.url, cmd).await,
        Cmd::Policy { cmd } => policy(cmd).await,
        Cmd::Evidence { cmd } => evidence(cmd),
    }
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
}

fn print_info() -> Result<()> {
    println!("caretakerctl {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

async fn inventory(client: &reqwest::Client, base: &Url, cmd: InventoryCmd) -> Result<()> {
    match cmd {
        InventoryCmd::List => {
            let url = base.join("/api/v1/inventory")?;
            let resp: serde_json::Value = client.get(url).send().await?.error_for_status()?.json().await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        InventoryCmd::Show { id } => {
            let url = base.join(&format!("/api/v1/repositories/{id}"))?;
            let resp: serde_json::Value = client.get(url).send().await?.error_for_status()?.json().await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        InventoryCmd::Plan { id } => {
            let url = base.join(&format!("/api/v1/repositories/{id}/plan"))?;
            let resp: serde_json::Value = client.get(url).send().await?.error_for_status()?.json().await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct PolicyValidateOutput {
    digest: String,
}

async fn policy(cmd: PolicyCmd) -> Result<()> {
    use caretaker::policy::PolicyLoader;
    let loader = PolicyLoader::with_defaults();
    let bundle = loader.load_embedded().context("loading embedded policy bundle")?;
    match cmd {
        PolicyCmd::Validate => {
            let out = PolicyValidateOutput {
                digest: bundle.digest.to_string(),
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        PolicyCmd::Digest => {
            println!("{}", bundle.digest);
        }
    }
    Ok(())
}

fn evidence(cmd: EvidenceCmd) -> Result<()> {
    use caretaker_evidence::verify::Verifier;
    match cmd {
        EvidenceCmd::Verify { log, keys_dir } => {
            let pubkeys = Verifier::load_pubkeys_from_dir(&keys_dir)
                .with_context(|| format!("loading pubkeys from {}", keys_dir.display()))?;
            if pubkeys.is_empty() {
                anyhow::bail!(
                    "no PEM files found in {} (expected *.pem whose stem matches a signing_key_id)",
                    keys_dir.display()
                );
            }
            let verifier = Verifier::new(pubkeys);
            let report = verifier
                .verify_file(&log)
                .with_context(|| format!("verifying audit log {}", log.display()))?;
            print!("{report}");
            if !report.is_clean() {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}
