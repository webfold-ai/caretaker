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
    /// OpenSSF Scorecard compliance (offline; direct forge access).
    Ossf {
        #[command(subcommand)]
        cmd: OssfCmd,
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

#[derive(Debug, Subcommand)]
enum OssfCmd {
    /// Render the compliance templates to a local directory (no forge
    /// access). Useful to eyeball what would be applied.
    Render {
        /// `owner/repo` path of the target repository.
        #[arg(long)]
        repo_path: String,
        /// Crate/binary name in the target repo.
        #[arg(long)]
        crate_name: String,
        /// Lib entry point the parser fuzzer drives.
        #[arg(long)]
        import_entry: String,
        /// CODEOWNERS owners line, e.g. "@org/team @user".
        #[arg(long)]
        code_owners: String,
        /// Output directory for the rendered tree.
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Print the compliance plan as JSON (files + ruleset).
    Plan {
        #[arg(long)]
        repo_path: String,
        #[arg(long)]
        crate_name: String,
        #[arg(long)]
        import_entry: String,
        #[arg(long)]
        code_owners: String,
    },
    /// Apply the plan to a GitHub repository: ruleset upsert (unless
    /// skipped), compliance branch, file commits, and an open change.
    Apply {
        /// `owner/repo` on GitHub.
        #[arg(long)]
        repo: String,
        /// Crate/binary name in the target repo.
        #[arg(long)]
        crate_name: String,
        /// Lib entry point the parser fuzzer drives.
        #[arg(long)]
        import_entry: String,
        /// CODEOWNERS owners line, e.g. "@org/team @user".
        #[arg(long)]
        code_owners: String,
        /// GitHub API base (override for GHES).
        #[arg(long, default_value = "https://api.github.com")]
        base_url: String,
        /// Environment variable holding the GitHub bearer token. The
        /// token is never read from a file or written to a log.
        #[arg(
            long,
            env = "CARETAKERCTL_TOKEN_VAR",
            default_value = "CARETAKER_GITHUB_TOKEN"
        )]
        token_env: String,
        /// Do not touch the default-branch ruleset (recommended on first
        /// application to an unprotected repo with open changes).
        #[arg(long)]
        skip_ruleset: bool,
        /// Print the plan instead of applying it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Measure compliance posture for a list of repositories (no forge
    /// writes). Optionally enrich with the published OpenSSF Scorecard
    /// score. Output: JSON (default) or markdown.
    Report {
        /// GitHub repositories as `owner/name`, comma-separated.
        #[arg(long, value_delimiter = ',')]
        repos: Vec<String>,
        /// Crate/binary name — defaults to the repo name.
        #[arg(long)]
        crate_name: Option<String>,
        /// Lib entry point the parser fuzzer drives. Only needed for
        /// repos whose fuzz targets are absent (drift check).
        #[arg(long, default_value = "crate::unknown::entry")]
        import_entry: String,
        /// CODEOWNERS owners line used to render the desired state.
        #[arg(long, default_value = "@unassigned")]
        code_owners: String,
        /// GitHub API base (override for GHES).
        #[arg(long, default_value = "https://api.github.com")]
        base_url: String,
        /// Environment variable holding the GitHub bearer token.
        #[arg(
            long,
            env = "CARETAKERCTL_TOKEN_VAR",
            default_value = "CARETAKER_GITHUB_TOKEN"
        )]
        token_env: String,
        /// Enrich with published scorecard scores (public repos only).
        #[arg(long)]
        scorecard: bool,
        /// Render markdown instead of JSON.
        #[arg(long)]
        markdown: bool,
    },
}

fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    // No global #[tokio::main]: the OSSF commands need their own runtime
    // (live forge calls) and a nested runtime panics. Everything async
    // gets a fresh runtime in its own handler.
    let rt = tokio::runtime::Runtime::new()?;
    let client = reqwest::Client::new();
    match args.cmd {
        Cmd::Info => print_info(),
        Cmd::Inventory { cmd } => rt.block_on(inventory(&client, &args.url, cmd)),
        Cmd::Policy { cmd } => rt.block_on(policy(cmd)),
        Cmd::Evidence { cmd } => evidence(cmd),
        Cmd::Ossf { cmd } => ossf(rt, cmd),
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

fn identity_from_args(
    repo_path: &str,
    crate_name: &str,
    import_entry: &str,
    code_owners: &str,
) -> Result<caretaker_ossf::RepoIdentity> {
    Ok(caretaker_ossf::RepoIdentity::new(
        repo_path,
        crate_name,
        import_entry,
        code_owners,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn ossf_report(
    repos: Vec<String>,
    crate_name: Option<String>,
    import_entry: &str,
    code_owners: &str,
    base_url: String,
    token_env: String,
    with_scorecard: bool,
    markdown: bool,
) -> Result<()> {
    let token = std::env::var(&token_env).unwrap_or_default();
    if token.is_empty() {
        anyhow::bail!("token env var {token_env} is empty or unset — refusing to query");
    }
    let adapter = caretaker_forge_github::GitHubAdapter::new(
        caretaker_domain::identifier::TenantId::generate(),
        base_url.clone(),
        token,
        String::new(),
    );
    let mut measured = Vec::new();
    for r in &repos {
        let (owner, name) = r
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("--repos entries must be owner/name, got {r:?}"))?;
        let crate_name = crate_name.clone().unwrap_or_else(|| name.to_owned());
        let identity = caretaker_ossf::RepoIdentity::new(r.clone(), crate_name, import_entry, code_owners);
        let plan = caretaker_ossf::CompliancePlan::rust_service(&identity)?;
        let native = caretaker::forge::NativeRepositoryRef {
            provider: caretaker_domain::ProviderKind::Github,
            instance: r.clone(),
            native_id: String::new(),
            namespace: owner.to_owned(),
            name: name.to_owned(),
            default_branch: caretaker_domain::identifier::BranchName::new("main"),
            web_url: format!("https://github.com/{r}"),
            clone_url: format!("https://github.com/{r}.git"),
        };
        let mut compliance = caretaker_ossf::measure(&adapter, &native, &identity, &plan).await?;
        if with_scorecard {
            compliance.scorecard = caretaker_ossf::fetch_scorecard(&format!("github.com/{r}")).await?;
        }
        measured.push(compliance);
    }
    let report = caretaker_ossf::FleetReport {
        measured_at: chrono::Utc::now().to_rfc3339(),
        repos: measured,
    };
    if markdown {
        println!("{}", report.to_markdown());
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

fn ossf(rt: tokio::runtime::Runtime, cmd: OssfCmd) -> Result<()> {
    use caretaker_ossf::CompliancePlan;
    match cmd {
        OssfCmd::Render {
            repo_path,
            crate_name,
            import_entry,
            code_owners,
            out,
        } => {
            let identity = identity_from_args(&repo_path, &crate_name, &import_entry, &code_owners)?;
            let plan = CompliancePlan::rust_service(&identity)?;
            for file in &plan.files {
                let dest = out.join(&file.path);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }
                std::fs::write(&dest, &file.content)
                    .with_context(|| format!("writing {}", dest.display()))?;
                println!("rendered {}", dest.display());
            }
            println!("ruleset JSON: {}", plan.ruleset_name);
        }
        OssfCmd::Plan {
            repo_path,
            crate_name,
            import_entry,
            code_owners,
        } => {
            let identity = identity_from_args(&repo_path, &crate_name, &import_entry, &code_owners)?;
            let plan = CompliancePlan::rust_service(&identity)?;
            println!("{}", plan.to_json()?);
        }
        OssfCmd::Report {
            repos,
            crate_name,
            import_entry,
            code_owners,
            base_url,
            token_env,
            scorecard,
            markdown,
        } => {
            rt.block_on(ossf_report(
                repos,
                crate_name,
                &import_entry,
                &code_owners,
                base_url,
                token_env,
                scorecard,
                markdown,
            ))?;
        }
        OssfCmd::Apply {
            repo,
            crate_name,
            import_entry,
            code_owners,
            base_url,
            token_env,
            skip_ruleset,
            dry_run,
        } => {
            let identity = identity_from_args(&repo, &crate_name, &import_entry, &code_owners)?;
            let plan = CompliancePlan::rust_service(&identity)?;
            if dry_run {
                println!("{}", plan.to_json()?);
                return Ok(());
            }
            let token = std::env::var(&token_env).unwrap_or_default();
            if token.is_empty() {
                anyhow::bail!("token env var {token_env} is empty or unset — refusing to apply",);
            }
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let (owner, name) = repo
                    .split_once('/')
                    .ok_or_else(|| anyhow::anyhow!("--repo must be owner/name, got {repo:?}"))?;
                let rt_adapter = caretaker_forge_github::GitHubAdapter::new(
                    caretaker_domain::identifier::TenantId::generate(),
                    base_url.clone(),
                    token,
                    String::new(),
                );
                let native = caretaker::forge::NativeRepositoryRef {
                    provider: caretaker_domain::ProviderKind::Github,
                    instance: format!("{owner}/{name}"),
                    native_id: String::new(),
                    namespace: owner.to_owned(),
                    name: name.to_owned(),
                    default_branch: caretaker_domain::identifier::BranchName::new("main"),
                    web_url: format!("https://github.com/{owner}/{name}"),
                    clone_url: format!("https://github.com/{owner}/{name}.git"),
                };
                let summary =
                    caretaker_ossf::apply(&rt_adapter, &native, &identity, &plan, "ossf-full", skip_ruleset)
                        .await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).context("serialising applied summary")?
                );
                anyhow::Ok(())
            })?;
        }
    }
    Ok(())
}
