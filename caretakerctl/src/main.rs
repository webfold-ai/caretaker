//! `caretakerctl` — operator CLI.
//!
//! ## Phase-1 subcommands
//!
//! - `info` — print daemon metadata.
//! - `inventory list` — list repository records.
//! - `inventory show <repo-id>` — single repository detail.
//! - `inventory plan <repo-id>` — latest plan for a repository.
//! - `policy validate` / `policy digest` — the embedded merge-policy bundle.
//! - `policy keygen | check | sign | apply | show | load` — the harness policy artefact's change path
//!   (policy/harness-policy.toml; docs/policy.md): check a pull request's change, sign a reviewed one into
//!   the evidence stream with a stable key, apply it with a receipt, read the chain and the document back.
//! - `qa show|diffs|findings <change-id>` — QA runs, pending visual diffs, findings.
//! - `qa accept|reject <baseline-id>` — human-only baseline decisions (token from env).
//! - `qa check` — run the configured QA checks locally, standalone.
//! - `verify` — run a verification profile against a local checkout,
//!   standalone (no daemon, no database, no forge credentials). Meant
//!   to be dropped into a repo's own CI as a step, not a replacement
//!   for it: run it alongside the repo's existing `cargo fmt`/`clippy`/
//!   `test` steps (which still print full compiler output on failure)
//!   to get a caretaker-native, digest-backed evidence record on top.
//! - `model-check` — the everystate model-check gate over caretaker's own state
//!   machines: emits the TLA+ spec from the same model the diagrams render, checks it with
//!   everystate (one check per child process), writes a receipt; non-zero exit on any violation.
//! - `bump` — conventional-commit semver bump: plan, or apply (Cargo.toml, lockfile, changelog, tag).
//! - `drift` — fleet drift audit with a baseline ratchet.
//! - `plan` — dependency-update plan for a checkout (crates.io, or an offline `--versions-file`).
//! - `merge` — assess a change against merge policy and build its candidate; never merges.
//!
//!   Each of those four takes `--dry-run`: compute and print, write nothing. They call the
//!   `caretaker-bump`, `caretaker-drift`, `caretaker-planner` and `caretaker-merge` libraries; see
//!   `remediate_cmd.rs`.
//! - `self-update` — replace this binary with a newer owner-signed release carried on the
//!   rustpatcher DHT. Compiled only under the `self-update` cargo feature (default OFF): a default
//!   build offers no such verb. Design record `.item-785/design-record.md`.

mod ml_cmd;
mod model_check_cmd;
mod policy_cmd;
mod qa_cmd;
mod remediate_cmd;
mod scout_cmd;
#[cfg(feature = "self-update")]
mod selfupdate;
mod token_cmd;
// The version law is testable in the default build (cfg(test)); its rustpatcher glue above is
// what ships under the feature. The default non-test binary compiles neither. The vendored
// verify path (rustpatcher 0.2.1, checksum-pinned) backs the law's signature tests.
#[cfg(any(test, feature = "self-update"))]
mod rustpatcher_0_2_1_vendored;
#[cfg(any(test, feature = "self-update"))]
mod selfupdate_law;
#[cfg(any(test, feature = "self-update"))]
mod selfupdate_manifest;

use std::path::PathBuf;
use std::process::Command as StdCommand;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use url::Url;

use caretaker_domain::{
    digest::Digest,
    evaluation::EvaluationSubject,
    evidence::{EvidenceKind, EvidenceStatus},
    identifier::{GitSha, PatchId, RepositoryId},
};
use caretaker_verification::report;
use caretaker_verification::{RunnerOptions, VerificationProfile, Verifier};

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
    /// Inspect one reviewed ordinary public repository (local, read-only; no daemon).
    IssueScout(scout_cmd::ScoutArgs),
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
    /// QA checks: pending visual diffs, findings, human-only baseline
    /// accept/reject, and a standalone local check run.
    Qa {
        #[command(subcommand)]
        cmd: qa_cmd::QaCmd,
    },
    /// The managed GitHub App installation-token slot: mint, refresh on a
    /// schedule, or check the 0400 slot a console reads (no credential on
    /// the command line; the App credential comes from the environment).
    Token {
        #[command(subcommand)]
        cmd: token_cmd::TokenCmd,
    },
    /// Plan or apply a conventional-commit semver bump (Cargo.toml, Cargo.lock, CHANGELOG.md, tag).
    ///
    /// Reads the conventional commits since the latest tag (or --range), decides the next semver,
    /// and, unless --dry-run, rewrites Cargo.toml, Cargo.lock and CHANGELOG.md, commits, and tags
    /// (GPG-signed unless --no-sign). Calls the caretaker-bump library, which the caretakers-bump
    /// binary also uses.
    Bump(remediate_cmd::BumpArgs),
    /// Fleet drift audit: retired names, README identity, vendored crates, scratch files.
    ///
    /// Runs the offline drift checks (DRIFT001-DRIFT007) against a checkout. Exits non-zero on any
    /// NEW error-severity finding; findings listed in --baseline are known debt. --write-baseline
    /// records the current findings as the baseline (name it drift-baseline.json so the audit does
    /// not scan it); with --dry-run it only says how many it would record.
    Drift(remediate_cmd::DriftArgs),
    /// Plan dependency updates for a checkout (versions from crates.io, or --versions-file).
    ///
    /// Reads Cargo.toml and Cargo.lock, asks crates.io (or reads --versions-file, a JSON object of
    /// crate name to version set, for offline use) which version each registry dependency should
    /// move to under the default policy, and prints the update plan (docs/plan-format.md). Git and
    /// path dependencies are not planned: git pins belong to caretaker-pins. The plan is written
    /// only with --out, and --dry-run suppresses even that.
    Plan(remediate_cmd::PlanArgs),
    /// Assess a change against merge policy and build its candidate (never merges).
    ///
    /// Asks the authorizer whether --principal may build a candidate, approve for merge
    /// and merge this change, and lists its Depends-On trailers. With --dry-run that is all:
    /// nothing is built, nothing is emitted. Without it, if the principal may build a candidate,
    /// the candidate engine builds the synthetic merge in an isolated git worktree outside every
    /// checkout (under --candidates-dir, default $XDG_STATE_HOME/caretaker/candidates) and prints
    /// it; it refuses, naming why, if --repo-root is not the top level of a checkout or the
    /// candidates directory is inside one, and it never runs a merge command in --repo-root.
    /// THIS COMMAND NEVER MERGES: the forge merge call belongs to the daemon, behind a
    /// human approval, and is not reachable from here. The authorizer is CedarStubAuthorizer: a
    /// hard-coded allowlist per principal, not Cedar and not read from a policy bundle, so a verdict
    /// here says what the stub allows, not what a deployed policy would.
    Merge(remediate_cmd::MergeArgs),
    /// The `webfold-ml` gate: profile every changed data face of a PR at base and head, run
    /// iotadb's validation suite over the pair, and exit 1 on a regression past tolerance.
    ///
    /// The faces are `index`, `corpus`, `manifest` and `model-data`; the tolerances are the
    /// pre-registered drift threshold (0.25), the profile's recorded history and the 2 % default.
    /// Findings are caretaker review findings.
    WebfoldMl(ml_cmd::WebfoldMlArgs),
    /// The everystate model-check gate over caretaker's own state machines (Orca item 129).
    ///
    /// Emits the TLA+ module and TLC config for every machine in
    /// `caretaker_verification::model_diagram` (verify-gate evidence lifecycle, merge-candidate
    /// lifecycle, the shared remediation lifecycle) from the same model the Mermaid/dot diagrams
    /// render — ONE source of truth — then checks it with the everystate model checker (one
    /// check per child process) and writes a receipt naming what was checked and the verdict.
    /// A violation or a check error is a non-zero exit, never a prose warning. `--spec` checks
    /// an external module instead (mutation testing, third-party specs).
    ModelCheck(model_check_cmd::ModelCheckArgs),
    /// Hidden child of `model-check`: run ONE everystate check in this process (everystate
    /// allows one check per process) and exit with its exit code.
    #[command(hide = true, name = "__model-check-run")]
    ModelCheckRun {
        /// The TLA+ module to check.
        spec: std::path::PathBuf,
        /// Explicit config when the module's `<Name>.cfg` is not beside it.
        #[arg(long = "config")]
        config: Option<std::path::PathBuf>,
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
        /// Longest any single cargo/test run may take, in seconds. The regression gate builds and
        /// runs the whole suite twice (base and HEAD), so this is generous by default.
        #[arg(long, default_value_t = 3600)]
        timeout_secs: u64,
        /// Exit zero even when a gate was skipped. The report still says NOT VERIFIED: a skip is
        /// never a pass, this only decides the exit code.
        #[arg(long)]
        allow_skip: bool,
    },
    /// Replace this caretakerctl with a newer owner-signed release carried on the rustpatcher
    /// DHT (feature `self-update`, default off; design record `.item-785/design-record.md`).
    #[cfg(feature = "self-update")]
    SelfUpdate(selfupdate::SelfUpdateArgs),
    /// Redact secrets from a text or JSON artefact (SBOM, release note, log
    /// line) through the same function every emission seam uses.
    Redact {
        /// File to read; stdin when absent.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Pretty-print when the input is JSON.
        #[arg(long)]
        pretty: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    Fast,
    Standard,
    LibraryRelease,
    /// Only the compiler-consistency gate (`caretaker-toolchain check`).
    Toolchain,
    /// Only the goldfish review-loop record gate (`.caretaker/review-loop.json`).
    ReviewLoop,
    /// The security-audit findings and coverage-ledger gates (`.caretaker/findings.json`,
    /// `.caretaker/coverage-ledger.json`).
    SecurityAudit,
    /// Only the build-box sccache gate.
    BuildBox,
    /// The release gates (`ReleaseConfig`, `DocClaim`, `InstalledBinary`).
    Release,
    /// The pre-publish tarball/manifest gate (`PublishTarball`).
    Publish,
    /// The research-claim gate (`ResearchClaims`).
    Research,
}

impl ProfileArg {
    fn resolve(self) -> VerificationProfile {
        match self {
            Self::Fast => VerificationProfile::rust_fast(),
            Self::Standard => VerificationProfile::rust_standard(),
            Self::LibraryRelease => VerificationProfile::rust_library_release(),
            Self::Toolchain => VerificationProfile::rust_toolchain(),
            Self::ReviewLoop => VerificationProfile::review_loop(),
            Self::SecurityAudit => VerificationProfile::security_audit(),
            Self::BuildBox => VerificationProfile::build_box(),
            Self::Release => VerificationProfile::rust_release(),
            Self::Publish => VerificationProfile::rust_publish(),
            Self::Research => VerificationProfile::rust_research(),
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

/// `caretakerctl policy`: the embedded merge-policy bundle (`validate`, `digest`) and the harness policy
/// artefact's change path (`keygen`, `check`, `sign`, `apply`, `show`, `load`; docs/policy.md).
#[derive(Debug, Subcommand)]
enum PolicyCmd {
    /// Validate the embedded policy bundle and print its digest.
    Validate,
    /// Print the embedded policy bundle digest.
    Digest,
    /// The harness policy artefact (policy/harness-policy.toml): check, sign, apply, show, load.
    #[command(flatten)]
    Harness(policy_cmd::HarnessPolicyCmd),
}

#[derive(Debug, Subcommand)]
enum EvidenceCmd {
    /// Verify a JSONL audit log against a directory of PEM-encoded
    /// ML-DSA-87 public keys. Each PEM file's stem is the expected
    /// `signing_key_id`. Exits non-zero on any defect.
    Verify {
        /// Path to a JSONL audit log.
        log: std::path::PathBuf,
        /// Directory of PEM-encoded public keys.
        #[arg(long, env = "CARETAKERCTL_KEYS_DIR")]
        keys_dir: std::path::PathBuf,
    },
    /// Print the public half of a signing seed file as PEM, or write it as `<key id>.pem` into
    /// `--keys-dir`, which is the form `evidence verify` trusts. Prints only public material.
    Pubkey {
        /// File holding the ML-DSA-87 signing seed (64 hex characters, mode 0400 or 0600).
        #[arg(long, env = "CARETAKERS_BUMP_SIGNING_KEY_FILE")]
        signing_key_file: std::path::PathBuf,
        /// Write `<key id>.pem` here instead of printing the PEM.
        #[arg(long)]
        keys_dir: Option<std::path::PathBuf>,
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
        Cmd::IssueScout(a) => rt.block_on(scout_cmd::run(a)),
        Cmd::Inventory { cmd } => rt.block_on(inventory(&client, &args.url, cmd)),
        Cmd::Qa { cmd } => rt.block_on(qa_cmd::run(&client, &args.url, cmd)),
        Cmd::Token { cmd } => rt.block_on(token_cmd::run(cmd)),
        Cmd::Policy { cmd } => policy_cmd::run(cmd),
        Cmd::Evidence { cmd } => evidence(cmd),
        Cmd::Ossf { cmd } => ossf(rt, cmd),
        Cmd::Bump(a) => remediate_cmd::bump(a),
        Cmd::Drift(a) => remediate_cmd::drift(a),
        Cmd::Plan(a) => {
            let base = git_head_sha(&a.workdir)?;
            rt.block_on(remediate_cmd::plan(a, base))
        }
        Cmd::Merge(a) => rt.block_on(remediate_cmd::merge(a)),
        Cmd::WebfoldMl(a) => {
            let code = ml_cmd::run(a)?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Cmd::ModelCheck(a) => model_check_cmd::run(a),
        #[cfg(feature = "self-update")]
        Cmd::SelfUpdate(a) => rt.block_on(selfupdate::run_verb(a)),
        Cmd::ModelCheckRun { spec, config } => model_check_cmd::run_child(&spec, config.as_deref()),
        Cmd::Verify {
            workdir,
            profile,
            json_out,
            timeout_secs,
            allow_skip,
        } => rt.block_on(verify(
            &workdir,
            profile,
            json_out.as_deref(),
            timeout_secs,
            allow_skip,
        )),
        Cmd::Redact { file, pretty } => redact(file.as_deref(), pretty),
    }
}

/// The SBOM / release-note emission seam in the release driver: read an
/// artefact, pass it through the ONE redaction function, write it back.
fn redact(file: Option<&std::path::Path>, pretty: bool) -> Result<()> {
    use std::io::Read as _;
    let input = match file {
        Some(path) => std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
        None => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            text
        }
    };
    let out = if pretty {
        caretaker_domain::redact::redact_json_pretty(&input)
    } else {
        caretaker_domain::redact::redact_json_text(&input)
    };
    print!("{out}");
    Ok(())
}

fn init_tracing() {
    // Logs go to stderr: stdout is the command's output (often JSON), and a warning on it corrupts it.
    // Every line passes the ONE redaction function before it is written.
    let _ = tracing_subscriber::fmt()
        .with_writer(|| caretaker_domain::redact::RedactingWriter::new(std::io::stderr()))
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

/// `caretakerctl verify` records, one per gate.
///
/// `status` keeps the `Debug` spelling (`Passed`, `Skipped`, ...) the report always printed;
/// `skip_reason` is always a key (`null` when the row is not a skip) so a consumer can tell a
/// missing reason from a non-skip.
#[derive(Debug, Serialize)]
struct VerifyRecord {
    kind: String,
    #[serde(serialize_with = "status_as_debug")]
    status: EvidenceStatus,
    summary: String,
    proves: String,
    does_not_prove: String,
    next_safe_step: String,
    skip_reason: Option<String>,
}

/// The JSON keeps the `Debug` spelling (`Passed`, `Skipped`, ...) the report always printed.
fn status_as_debug<S: serde::Serializer>(status: &EvidenceStatus, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{status:?}"))
}

/// The counts a verify run reports. `passed + failed + skipped` is the gate count; `vacuous` is
/// the subset of `passed` whose summary says it checked nothing.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
struct VerifySummary {
    passed: usize,
    failed: usize,
    skipped: usize,
    vacuous: usize,
}

/// `--json-out`: one object, not the bare array it used to be (no in-repo consumer parsed it).
#[derive(Debug, Serialize)]
struct VerifyReport {
    profile: String,
    head: String,
    summary: VerifySummary,
    gates: Vec<VerifyRecord>,
}

/// One gate row with its four evidence fields (Orca item 365). A reasonless skip is normalised
/// to `Failed` here, so the record a report renders can never read a skip as green.
fn record_for(kind: EvidenceKind, status: EvidenceStatus, summary: &str, profile: &str) -> VerifyRecord {
    let f = report::fields(kind, status, summary, profile);
    VerifyRecord {
        kind: format!("{kind:?}"),
        status: f.status,
        summary: f.summary,
        proves: f.proves,
        does_not_prove: f.does_not_prove,
        next_safe_step: f.next_safe_step,
        skip_reason: f.skip_reason,
    }
}

fn tally(records: &[VerifyRecord]) -> VerifySummary {
    let mut summary = VerifySummary::default();
    for r in records {
        match r.status {
            EvidenceStatus::Passed => {
                summary.passed += 1;
                if r.summary.contains("VACUOUS") {
                    summary.vacuous += 1;
                }
            }
            // A skip is its own bucket: it is never counted as passed.
            EvidenceStatus::Skipped => summary.skipped += 1,
            // Anything else (failed, timed out, infrastructure error, neutral, cancelled) fails
            // the run.
            _ => summary.failed += 1,
        }
    }
    summary
}

/// Why the run exits non-zero, or `None`. A skip fails the run unless `--allow-skip` was given;
/// a failed row always fails it.
fn exit_reason(summary: &VerifySummary, allow_skip: bool) -> Option<String> {
    if summary.failed > 0 {
        return Some(format!("{} gate(s) did not pass", summary.failed));
    }
    if summary.skipped > 0 && !allow_skip {
        return Some(format!(
            "{} gate(s) skipped: a skipped gate is not a pass (pass --allow-skip to exit zero anyway)",
            summary.skipped
        ));
    }
    None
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
    timeout_secs: u64,
    allow_skip: bool,
) -> Result<()> {
    let workdir = workdir
        .canonicalize()
        .with_context(|| format!("resolving workdir {}", workdir.display()))?;
    let head_sha = git_head_sha(&workdir)?;
    let profile = profile.resolve();

    let subject = EvaluationSubject {
        repository_id: RepositoryId::from_stable_key(&workdir.to_string_lossy()),
        head_sha: GitSha::new(head_sha.clone()),
        base_sha: GitSha::new(head_sha.clone()),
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

    let verifier = Verifier::new(RunnerOptions {
        timeout: std::time::Duration::from_secs(timeout_secs),
        ..RunnerOptions::default()
    });
    // Opt-in only: CARETAKER_RUNNER=roadrunner. Unset keeps every command local. Set but misconfigured
    // is an error here, never a silent fallback to the local runner.
    let verifier = match caretaker_runner::RemoteRunner::from_env().context("remote runner configuration")? {
        Some(remote) => {
            println!("caretakerctl verify: cargo commands run on roadrunner (CARETAKER_RUNNER)");
            verifier.with_remote(remote.with_wait(std::time::Duration::from_secs(timeout_secs)))
        }
        None => verifier,
    };
    let evidence = verifier
        .run_profile(&subject, &profile, &workdir)
        .await
        .context("running verification profile")?;

    let records: Vec<VerifyRecord> = evidence
        .iter()
        .map(|ev| {
            let record = record_for(ev.kind, ev.status, &ev.summary, &profile.id.0);
            println!("  [{}] {:?}: {}", record.kind, record.status, record.summary);
            println!("    proves: {}", record.proves);
            println!("    does not prove: {}", record.does_not_prove);
            println!("    next safe step: {}", record.next_safe_step);
            if let Some(reason) = &record.skip_reason {
                println!("    skip reason: {reason}");
            }
            record
        })
        .collect();
    let summary = tally(&records);
    // A failed run keeps today's shape: the error, no final line. A skip is not a failed gate,
    // so its run gets the NOT VERIFIED line before the non-zero exit.
    let line = (summary.failed == 0).then(|| final_line(&profile.id.0, &records));

    if let Some(path) = json_out {
        let report = VerifyReport {
            profile: profile.id.0.clone(),
            head: head_sha,
            summary: VerifySummary {
                passed: summary.passed,
                failed: summary.failed,
                skipped: summary.skipped,
                vacuous: summary.vacuous,
            },
            gates: records,
        };
        std::fs::write(path, serde_json::to_string_pretty(&report)?)
            .with_context(|| format!("writing {}", path.display()))?;
    }

    if let Some(line) = line {
        println!("{line}");
    }
    if let Some(reason) = exit_reason(&summary, allow_skip) {
        bail!("verification profile {} failed: {reason}", profile.id.0);
    }
    Ok(())
}

/// The last line of a run. Precedence: `VACUOUS` (every row checked nothing) > `NOT VERIFIED`
/// (any gate skipped) > `passed`. A skip never reads as passed.
fn final_line(profile: &str, records: &[VerifyRecord]) -> String {
    let vacuous: Vec<&str> = records
        .iter()
        .filter(|r| r.status == EvidenceStatus::Passed && r.summary.contains("VACUOUS"))
        .map(|r| r.kind.as_str())
        .collect();
    // A skip is a row marked `Skipped` that the domain does not count as a pass. The second
    // clause is the control for the counting rule: if `counts_as_passed` ever admits `Skipped`
    // again, this line would quietly go back to saying `passed`, and
    // `a_skipped_gate_is_named_and_never_reads_as_passed` turns red first.
    let skipped: Vec<&str> = records
        .iter()
        .filter(|r| r.status == EvidenceStatus::Skipped && !r.status.counts_as_passed())
        .map(|r| r.kind.as_str())
        .collect();
    let passed = records.iter().filter(|r| r.status.counts_as_passed()).count();
    if !records.is_empty() && vacuous.len() == records.len() {
        format!(
            "caretakerctl verify: {profile} VACUOUS: nothing was checked ({})",
            vacuous.join(", ")
        )
    } else if !skipped.is_empty() {
        let noun = if skipped.len() == 1 { "gate" } else { "gates" };
        format!(
            "caretakerctl verify: {profile} NOT VERIFIED: {} {noun} skipped ({}); {passed} passed",
            skipped.len(),
            skipped.join(", ")
        )
    } else if vacuous.is_empty() {
        format!("caretakerctl verify: {profile} passed")
    } else {
        format!(
            "caretakerctl verify: {profile} passed; VACUOUS (nothing checked): {}",
            vacuous.join(", ")
        )
    }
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
        EvidenceCmd::Pubkey {
            signing_key_file,
            keys_dir,
        } => {
            let signer = caretaker_evidence::Signer::from_seed_file(&signing_key_file)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let pem = caretaker_evidence::verify::public_key_to_pem(&signer.public_key());
            match keys_dir {
                Some(dir) => {
                    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
                    let path = dir.join(format!("{}.pem", signer.signing_key_id()));
                    std::fs::write(&path, &pem).with_context(|| format!("writing {}", path.display()))?;
                    println!("wrote {} for key {}", path.display(), signer.signing_key_id());
                }
                None => {
                    eprintln!("key id: {}", signer.signing_key_id());
                    print!("{}", String::from_utf8_lossy(&pem));
                }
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

#[cfg(test)]
mod final_line_tests {
    use super::{final_line, VerifyRecord};
    use caretaker_domain::evidence::EvidenceStatus;

    fn rec_status(kind: &str, status: EvidenceStatus, summary: &str) -> VerifyRecord {
        VerifyRecord {
            kind: kind.to_owned(),
            status,
            summary: summary.to_owned(),
            proves: "proves".to_owned(),
            does_not_prove: "does not prove".to_owned(),
            next_safe_step: "next safe step".to_owned(),
            skip_reason: (status == EvidenceStatus::Skipped).then(|| "a reason".to_owned()),
        }
    }

    fn rec(kind: &str, summary: &str) -> VerifyRecord {
        rec_status(kind, EvidenceStatus::Passed, summary)
    }

    #[test]
    fn a_run_where_every_gate_was_vacuous_says_vacuous_not_passed() {
        let l = final_line(
            "publish",
            &[rec("PublishTarball", "VACUOUS: no publishable package")],
        );
        assert!(l.contains("VACUOUS") && !l.contains(" passed"), "{l}");
    }

    #[test]
    fn a_mixed_run_names_the_vacuous_gate() {
        let l = final_line("p", &[rec("Pins", "ok"), rec("PublishTarball", "VACUOUS: x")]);
        assert!(
            l.contains("passed") && l.contains("VACUOUS") && l.contains("PublishTarball"),
            "{l}"
        );
    }

    #[test]
    fn a_fully_checked_run_says_passed_only() {
        let l = final_line("p", &[rec("Pins", "ok")]);
        assert_eq!(l, "caretakerctl verify: p passed");
    }

    #[test]
    fn a_skipped_gate_is_named_and_never_reads_as_passed() {
        let l = final_line(
            "p",
            &[
                rec_status("DocClaim", EvidenceStatus::Skipped, "SKIPPED: no gh"),
                rec("Pins", "ok"),
            ],
        );
        assert!(l.contains("NOT VERIFIED") && l.contains("DocClaim"), "{l}");
        // Never the verdict form `caretakerctl verify: <profile> passed`. The count of passes may
        // still follow the skip list (the design page's own example ends `; 4 passed`).
        assert!(!l.contains("p passed"), "{l}");
    }
}

#[cfg(test)]
mod verify_record_tests {
    use super::{exit_reason, record_for, tally, VerifySummary};
    use caretaker_domain::evidence::{EvidenceKind, EvidenceStatus};

    const ROWS: &[(EvidenceKind, EvidenceStatus, &str)] = &[
        (EvidenceKind::PinFreshness, EvidenceStatus::Passed, "pins ok"),
        (
            EvidenceKind::BaseFreshness,
            EvidenceStatus::Failed,
            "fetch failed",
        ),
        (
            EvidenceKind::ReleaseConsistency,
            EvidenceStatus::Passed,
            "VACUOUS: nothing to check",
        ),
        (
            EvidenceKind::DocClaim,
            EvidenceStatus::Skipped,
            "SKIPPED: gh is not authenticated",
        ),
        (EvidenceKind::UnitTest, EvidenceStatus::TimedOut, "timed out"),
        (EvidenceKind::Format, EvidenceStatus::Passed, "fmt clean"),
    ];

    #[test]
    fn every_row_renders_all_four_fields() {
        for (kind, status, summary) in ROWS {
            let r = record_for(*kind, *status, summary, "p");
            assert!(!r.proves.trim().is_empty(), "{kind:?}");
            assert!(!r.does_not_prove.trim().is_empty(), "{kind:?}");
            assert!(!r.next_safe_step.trim().is_empty(), "{kind:?}");
            assert_eq!(
                r.skip_reason.is_some(),
                *status == EvidenceStatus::Skipped,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn json_record_carries_the_four_keys_and_a_null_skip_reason() {
        let r = record_for(EvidenceKind::PinFreshness, EvidenceStatus::Passed, "ok", "p");
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["status"], "Passed");
        let obj = v.as_object().unwrap();
        for key in ["proves", "does_not_prove", "next_safe_step", "skip_reason"] {
            assert!(obj.contains_key(key), "{key} missing from {v}");
        }
        assert!(obj["skip_reason"].is_null());
    }

    #[test]
    fn a_skipped_gate_counts_as_skipped_not_passed() {
        let records: Vec<_> = ROWS.iter().map(|(k, s, t)| record_for(*k, *s, t, "p")).collect();
        let summary = tally(&records);
        assert_eq!(
            summary,
            VerifySummary {
                passed: 3,
                failed: 2,
                skipped: 1,
                vacuous: 1,
            }
        );
        assert_eq!(summary.passed + summary.failed + summary.skipped, records.len());
    }

    #[test]
    fn a_skip_exits_non_zero_unless_allowed() {
        let skipped = VerifySummary {
            skipped: 1,
            passed: 4,
            ..VerifySummary::default()
        };
        assert!(exit_reason(&skipped, false).is_some());
        assert!(exit_reason(&skipped, true).is_none());
        let failed = VerifySummary {
            failed: 1,
            ..VerifySummary::default()
        };
        assert!(exit_reason(&failed, true).is_some());
        assert!(exit_reason(&VerifySummary::default(), false).is_none());
    }

    #[test]
    fn a_skip_without_a_reason_is_a_failure_not_a_pass() {
        let r = record_for(EvidenceKind::DocClaim, EvidenceStatus::Skipped, "SKIPPED:", "p");
        assert_eq!(r.status, EvidenceStatus::Failed);
        assert!(r.skip_reason.is_none());
        assert!(r.summary.contains("skipped without a reason"));
    }
}
