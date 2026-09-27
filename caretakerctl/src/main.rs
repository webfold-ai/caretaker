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
//! - `verify` — run a verification profile against a local checkout,
//!   standalone (no daemon, no database, no forge credentials). Meant
//!   to be dropped into a repo's own CI as a step, not a replacement
//!   for it: run it alongside the repo's existing `cargo fmt`/`clippy`/
//!   `test` steps (which still print full compiler output on failure)
//!   to get a caretaker-native, digest-backed evidence record on top.

use std::path::PathBuf;
use std::process::Command as StdCommand;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use url::Url;

use caretaker_domain::{
    digest::Digest,
    evidence::EvidenceStatus,
    identifier::{GitSha, PatchId, RepositoryId},
    evaluation::EvaluationSubject,
};
use caretaker_verification::{Verifier, VerificationProfile};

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
    /// Run a verification profile against a local checkout — standalone,
    /// no daemon required. Exits non-zero if any step fails.
    Verify {
        /// Checkout to verify.
        #[arg(long, default_value = ".")]
        workdir: PathBuf,
        /// Verification profile to run.
        #[arg(long, value_enum, default_value = "standard")]
        profile: ProfileArg,
        /// Write the evidence records as JSON to this path (in addition to stdout).
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    Fast,
    Standard,
    LibraryRelease,
}

impl ProfileArg {
    fn resolve(self) -> VerificationProfile {
        match self {
            Self::Fast => VerificationProfile::rust_fast(),
            Self::Standard => VerificationProfile::rust_standard(),
            Self::LibraryRelease => VerificationProfile::rust_library_release(),
        }
    }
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

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    let client = reqwest::Client::new();
    match args.cmd {
        Cmd::Info => print_info(),
        Cmd::Inventory { cmd } => inventory(&client, &args.url, cmd).await,
        Cmd::Policy { cmd } => policy(cmd).await,
        Cmd::Verify {
            workdir,
            profile,
            json_out,
        } => verify(&workdir, profile, json_out.as_deref()).await,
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

#[derive(Debug, Serialize)]
struct VerifyRecord {
    kind: String,
    status: String,
    summary: String,
}

fn git_head_sha(workdir: &std::path::Path) -> Result<String> {
    let out = StdCommand::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(workdir)
        .output()
        .context("running `git rev-parse HEAD`")?;
    if !out.status.success() {
        bail!(
            "`git rev-parse HEAD` failed in {}: {}",
            workdir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Stub identity for a standalone (no-daemon) run: there is no policy
/// bundle or forge-side repository record here, only "this exact
/// checkout, at this exact commit, ran this exact profile."
async fn verify(
    workdir: &std::path::Path,
    profile: ProfileArg,
    json_out: Option<&std::path::Path>,
) -> Result<()> {
    let workdir = workdir
        .canonicalize()
        .with_context(|| format!("resolving workdir {}", workdir.display()))?;
    let head_sha = git_head_sha(&workdir)?;
    let profile = profile.resolve();

    let subject = EvaluationSubject {
        repository_id: RepositoryId::from_stable_key(&workdir.to_string_lossy()),
        head_sha: GitSha::new(head_sha.clone()),
        base_sha: GitSha::new(head_sha),
        patch_id: PatchId::generate(),
        // No policy bundle in standalone mode -- this is a fixed sentinel,
        // not a real policy digest. Ad-hoc CI use, not fleet governance.
        policy_digest: Digest::sha256_hex("standalone"),
        profile_digest: Digest::sha256_hex(&profile.id.0),
        environment: Some("ci-standalone".to_owned()),
    };

    println!(
        "caretakerctl verify: profile={} workdir={} head={}",
        profile.id.0,
        workdir.display(),
        subject.head_sha.as_str()
    );

    let verifier = Verifier::default();
    let evidence = verifier
        .run_profile(&subject, &profile, &workdir)
        .await
        .context("running verification profile")?;

    let mut failed = false;
    let records: Vec<VerifyRecord> = evidence
        .iter()
        .map(|ev| {
            if ev.status == EvidenceStatus::Failed {
                failed = true;
            }
            println!("  [{:?}] {:?}: {}", ev.kind, ev.status, ev.summary);
            VerifyRecord {
                kind: format!("{:?}", ev.kind),
                status: format!("{:?}", ev.status),
                summary: ev.summary.clone(),
            }
        })
        .collect();

    if let Some(path) = json_out {
        std::fs::write(path, serde_json::to_string_pretty(&records)?)
            .with_context(|| format!("writing {}", path.display()))?;
    }

    if failed {
        bail!("verification profile {} failed", profile.id.0);
    }
    println!("caretakerctl verify: {} passed", profile.id.0);
    Ok(())
}
