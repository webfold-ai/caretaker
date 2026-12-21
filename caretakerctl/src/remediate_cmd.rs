//! `bump`, `drift`, `plan`, `merge`: the dependency-remediation libraries as `caretakerctl`
//! subcommands. Each is a thin call into its library crate; no logic lives here.
//!
//! | subcommand | library entry | `--dry-run` |
//! |---|---|---|
//! | `bump`  | `caretaker_bump::{history::commits_for_plan, plan::plan_bump, apply::apply}` | plans, never applies |
//! | `drift` | `caretaker_drift::{audit, baseline}` | audits, never writes the baseline |
//! | `plan`  | `caretaker_planner::checkout::plan_checkout` | prints, never writes `--out` |
//! | `merge` | `caretaker_merge::{assess::assess_merge, candidate::CandidateEngine}` | assesses, never builds a candidate |
//!
//! Every failure is an `Err`, so the process exits non-zero. `merge` stops at "propose": there is no
//! code path here that performs the forge merge.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};

use caretaker_bump::{
    apply::{apply, ApplyRequest, RegistryGuardOptions},
    crates::CrateReleaseOptions,
    history::commits_for_plan,
    image::ImageReleaseOptions,
    plan::{forced_bump_note, plan_bump},
    registry::{check_repo_registry, validate_unverified_allowance, HttpRegistrySource, RegistryStatus},
    version::BumpKind,
};
use caretaker_datasource::VersionSet;
use caretaker_domain::{
    authorize::{Action, Principal},
    identifier::{ChangeId, GitSha, RepositoryId, TenantId},
    queue::MergeMethod,
    ProviderKind,
};
use caretaker_drift::{
    audit,
    baseline::{ratchet, read_baseline, render_line, write_baseline},
    load_allow, DriftConfig,
};
use caretaker_merge::{
    assess::{assess_merge, AssessRequest},
    candidate::{CandidateEngine, CandidateRequest},
    RepositoryQueue,
};
use caretaker_planner::{
    checkout::{plan_checkout, registry_dependencies, CheckoutRequest},
    policy::InMemoryPolicy,
    Planner,
};
use caretaker_policy::CedarStubAuthorizer;

// ---------------------------------------------------------------- bump

#[derive(Debug, Args)]
pub struct BumpArgs {
    /// Repository root.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Workspace `Cargo.toml`, relative to --repo.
    #[arg(long, default_value = "Cargo.toml")]
    cargo_toml: PathBuf,
    /// `CHANGELOG.md`, relative to --repo.
    #[arg(long, default_value = "CHANGELOG.md")]
    changelog: PathBuf,
    /// Package name the bump is tagged on (must match `[package] name`).
    #[arg(long)]
    package: String,
    /// Git revision range to consider; default is everything since the latest tag.
    #[arg(long)]
    range: Option<String>,
    /// Force a bump kind (none, patch, minor, major) instead of reading it off the commits.
    #[arg(long, value_parser = ["none", "patch", "minor", "major"], requires = "reason")]
    force: Option<String>,
    /// Why the bump is forced. Required with --force, refused without it, and recorded in the
    /// commit body: overriding what the commits say is a decision someone should be able to read.
    #[arg(long, requires = "force")]
    reason: Option<String>,
    /// Compute and print the plan; write nothing (no files, no commit, no tag).
    #[arg(long)]
    dry_run: bool,
    /// Create an unsigned annotated tag. Signing is the default and is never fallen back from.
    #[arg(long)]
    no_sign: bool,
    /// File holding the evidence signing seed (64 hex characters). Without it the bump's evidence is
    /// signed by a key generated for that bump and thrown away, and the receipt says it cannot be
    /// verified.
    #[arg(long, env = "CARETAKERS_BUMP_SIGNING_KEY_FILE")]
    signing_key_file: Option<PathBuf>,
    /// Also push the commit and the tag.
    #[arg(long)]
    auto_push: bool,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Path to `.caretaker/release-targets.toml` (defaults to `<repo>/.caretaker/release-targets.toml`
    /// if present).
    #[arg(long)]
    release_targets: Option<PathBuf>,
    /// Git remote queried via `git ls-remote --tags` when verifying published registry tags.
    #[arg(long, default_value = "origin")]
    remote: String,
    /// Allow applying a bump when a configured registry cannot be read (`registry-unverified`).
    /// Requires a non-blank reason, recorded in the release commit and signed evidence receipt.
    /// Never waives `registry-ahead-of-history` or `registry-tag-history-never-earned`.
    #[arg(long = "allow-unverified-registry", value_name = "REASON")]
    allow_unverified_registry: Option<String>,
    /// A prebuilt OCI image layout directory for `kind = "image"` targets.
    #[arg(long)]
    image_layout: Option<PathBuf>,
    /// A command that builds the OCI image layout for `kind = "image"` targets.
    #[arg(long)]
    image_build_command: Option<String>,
    /// Do not publish crate targets: record the deferral in the release commit and still tag.
    #[arg(long)]
    no_publish: bool,
}

pub fn bump(a: BumpArgs) -> Result<()> {
    let cargo = anchored(&a.repo, &a.cargo_toml);
    let changelog = anchored(&a.repo, &a.changelog);
    let note = forced_bump_note(a.force.as_deref(), a.reason.as_deref())?;
    validate_unverified_allowance(a.allow_unverified_registry.as_deref())?;
    let (from, commits) = commits_for_plan(&a.repo, a.range.clone()).context("reading release history")?;
    let mut plan = plan_bump(&cargo, from, commits).context("planning the bump")?;
    let history_earned = plan.next;
    if let Some(s) = &a.force {
        let kind = BumpKind::parse_forced(s).context("--force must be none, patch, minor or major")?;
        plan = plan.with_forced_bump(kind);
    }
    let bump_word = format!("{:?}", plan.bump).to_lowercase();
    if a.dry_run {
        let source = HttpRegistrySource::from_env();
        let registry_report = check_repo_registry(
            &a.repo,
            a.release_targets.as_deref(),
            &a.remote,
            history_earned,
            &source,
            None,
        )
        .context("checking configured release registries")?;
        if registry_report.status == RegistryStatus::Refused {
            registry_report.enforce_for_plan()?;
        }
        if a.json {
            let out = serde_json::json!({
                "current": plan.current,
                "next": plan.next,
                "bump": bump_word,
                "commits": plan.commits.len(),
                "changelog": plan.changelog,
                "dry_run": a.dry_run,
                "note": note,
                "registry": registry_report,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else {
            println!("current version: {}", plan.current);
            println!("next version:    {}", plan.next);
            println!("bump:            {bump_word}");
            println!("commits:         {}", plan.commits.len());
            match registry_report.status {
                RegistryStatus::NotConfigured => {}
                RegistryStatus::Verified => {
                    println!(
                        "registry:        verified ({} target(s))",
                        registry_report.targets.len()
                    );
                }
                RegistryStatus::Unverified => {
                    println!("registry:        registry-unverified");
                    for finding in &registry_report.findings {
                        println!("  {finding}");
                    }
                }
                RegistryStatus::Refused => {}
            }
        }
        registry_report.enforce_for_plan()?;
        let refusal = if plan.bump == BumpKind::None {
            " (a real run would refuse: nothing to bump)"
        } else {
            ""
        };
        if a.json {
            eprintln!("dry-run: nothing written{refusal}");
        } else {
            println!("dry-run: nothing written{refusal}");
        }
        return Ok(());
    }
    let commits = plan.commits.clone();
    let outcome = apply(ApplyRequest {
        repo_root: &a.repo,
        cargo_toml: &cargo,
        changelog: &changelog,
        package_name: &a.package,
        plan,
        commits: &commits,
        auto_push: a.auto_push,
        sign: !a.no_sign,
        note: note.as_deref(),
        signing_key_file: a.signing_key_file.as_deref(),
        registry: RegistryGuardOptions {
            targets_file: a.release_targets.as_deref(),
            git_remote: &a.remote,
            allow_unverified_reason: a.allow_unverified_registry.as_deref(),
            history_earned: Some(history_earned),
            source: None,
            remote_tags_override: None,
        },
        images: ImageReleaseOptions {
            publisher: None,
            layout_dir: a.image_layout.as_deref(),
            build_command: a.image_build_command.as_deref(),
            slot_dir: None,
        },
        crates: CrateReleaseOptions {
            no_publish: a.no_publish,
            ..Default::default()
        },
    })
    .context("applying the bump")?;
    if a.json {
        let out = serde_json::json!({
            "current": outcome.from,
            "next": outcome.to,
            "bump": bump_word,
            "commits": commits.len(),
            "dry_run": false,
            "note": note,
            "tag": outcome.tag,
            "registry": outcome.registry,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "bumped {} {} → {} (tag {})",
            a.package, outcome.from, outcome.to, outcome.tag
        );
        if let Some(reg_line) = outcome.registry.describe() {
            println!("{reg_line}");
        }
        for image in &outcome.images {
            println!("image:           {image}");
        }
        for krate in &outcome.crates {
            println!("crate:           {krate}");
        }
        if let Some(note) = &outcome.crate_deferral {
            println!("{note}");
        }
        println!("{}", outcome.evidence.describe());
    }
    if !outcome.evidence.is_verifiable() {
        eprintln!("warning: {}", outcome.evidence.describe());
    }
    Ok(())
}

fn anchored(root: &Path, p: &Path) -> PathBuf {
    if p.is_relative() {
        root.join(p)
    } else {
        p.to_path_buf()
    }
}

// ---------------------------------------------------------------- drift

#[derive(Debug, Args)]
pub struct DriftArgs {
    /// Checkout to audit.
    #[arg(long, default_value = ".")]
    root: PathBuf,
    /// The repository's own name, e.g. `statfold`.
    #[arg(long)]
    repo: String,
    /// The owning organisation, e.g. `webfold-ai`.
    #[arg(long)]
    org: String,
    /// Known-findings file; findings it lists do not fail the audit.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Record the current findings into --baseline.
    #[arg(long)]
    write_baseline: bool,
    /// Audit and print; never write the baseline.
    #[arg(long)]
    dry_run: bool,
    /// Print findings as JSON.
    #[arg(long)]
    json: bool,
}

pub fn drift(a: DriftArgs) -> Result<()> {
    let mut cfg = DriftConfig::new(a.repo, a.org);
    cfg.allow = load_allow(&a.root).context("reading drift-allow.txt")?;
    let findings = audit(&a.root, &cfg).context("running the drift audit")?;

    if a.write_baseline {
        let path = a
            .baseline
            .as_deref()
            .context("--write-baseline needs --baseline <file>")?;
        if a.dry_run {
            println!(
                "dry-run: would write {} finding(s) to {}",
                findings.len(),
                path.display()
            );
        } else {
            write_baseline(path, &findings)?;
            println!("wrote {} finding(s) to {}", findings.len(), path.display());
        }
        return Ok(());
    }

    let prior = match &a.baseline {
        Some(p) => read_baseline(p)?,
        None => Vec::new(),
    };
    let split = ratchet(&findings, &prior);
    if a.json {
        println!("{}", serde_json::to_string_pretty(&split.new)?);
    } else if split.new.is_empty() {
        println!(
            "drift: {}",
            if split.known > 0 { "no new drift" } else { "clean" }
        );
    } else {
        for f in &split.new {
            println!("{}", render_line(f));
        }
    }
    eprintln!(
        "{} new error(s), {} new warning(s), {} known{}",
        split.new_errors(),
        split.new_warnings(),
        split.known,
        if a.dry_run {
            " (dry-run: nothing written)"
        } else {
            ""
        }
    );
    if split.new_errors() > 0 {
        bail!("{} new drift error(s)", split.new_errors());
    }
    Ok(())
}

// ---------------------------------------------------------------- plan

#[derive(Debug, Args)]
pub struct PlanArgs {
    /// Checkout to plan.
    #[arg(long, default_value = ".")]
    pub(crate) workdir: PathBuf,
    /// Stable repository key, e.g. `webfold-ai/caretaker`; default is the checkout's directory name.
    #[arg(long)]
    repository: Option<String>,
    /// JSON file of crate name -> version set, used instead of crates.io.
    #[arg(long)]
    versions_file: Option<PathBuf>,
    /// Treat the repository as Tier-0/1: raise risk and block automerge.
    #[arg(long)]
    high_risk: bool,
    /// Write the plan JSON here.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Compute and print; write nothing, not even --out.
    #[arg(long)]
    dry_run: bool,
}

pub async fn plan(a: PlanArgs, base_commit: String) -> Result<()> {
    let manifest = std::fs::read_to_string(a.workdir.join("Cargo.toml")).context("reading Cargo.toml")?;
    let lock = match std::fs::read_to_string(a.workdir.join("Cargo.lock")) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).context("reading Cargo.lock"),
    };
    let sets: BTreeMap<String, VersionSet> = match &a.versions_file {
        Some(p) => serde_json::from_str(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        )
        .with_context(|| {
            format!(
                "{} is not a JSON object of crate name -> version set",
                p.display()
            )
        })?,
        None => {
            let names: Vec<String> = registry_dependencies(&manifest)?.into_keys().collect();
            Planner::new().fetch_version_sets(&names).await?
        }
    };
    let key = match &a.repository {
        Some(k) => k.clone(),
        None => a
            .workdir
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "checkout".to_owned()),
    };
    let policy = InMemoryPolicy::default();
    let req = CheckoutRequest {
        tenant_id: policy.tenant_id(),
        repository_id: RepositoryId::from_stable_key(&key),
        provider: ProviderKind::Github,
        base_commit: GitSha::new(base_commit),
        manifest_text: &manifest,
        lock_text: lock.as_deref(),
        policy: &policy,
        high_risk: a.high_risk,
    };
    let plan = plan_checkout(&req, &sets).context("building the plan")?;
    let text = serde_json::to_string_pretty(&plan)?;
    println!("{text}");
    match (&a.out, a.dry_run) {
        (Some(p), false) => {
            std::fs::write(p, &text).with_context(|| format!("writing {}", p.display()))?;
            eprintln!("wrote plan to {}", p.display());
        }
        (Some(p), true) => eprintln!("dry-run: would write plan to {}", p.display()),
        (None, _) => {}
    }
    Ok(())
}

// ---------------------------------------------------------------- merge

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PrincipalArg {
    ForgeStatusWriter,
    MergeQueueController,
    PolicyEvaluator,
    SecurityResponseController,
    AgentProposer,
}

impl PrincipalArg {
    fn resolve(self) -> Principal {
        match self {
            Self::ForgeStatusWriter => Principal::ForgeStatusWriter,
            Self::MergeQueueController => Principal::MergeQueueController,
            Self::PolicyEvaluator => Principal::PolicyEvaluator,
            Self::SecurityResponseController => Principal::SecurityResponseController,
            Self::AgentProposer => Principal::AgentProposer,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MethodArg {
    Merge,
    Squash,
    Rebase,
    FastForward,
}

impl MethodArg {
    fn resolve(self) -> MergeMethod {
        match self {
            Self::Merge => MergeMethod::Merge,
            Self::Squash => MergeMethod::Squash,
            Self::Rebase => MergeMethod::Rebase,
            Self::FastForward => MergeMethod::FastForward,
        }
    }
}

#[derive(Debug, Args)]
pub struct MergeArgs {
    /// Change id, `chg_...`.
    #[arg(long)]
    change_id: String,
    /// Repository id, `repo_...`.
    #[arg(long)]
    repository_id: String,
    /// Tenant id, `tenant_...`; default is a fresh one.
    #[arg(long)]
    tenant_id: Option<String>,
    /// Service principal the question is asked as.
    #[arg(long, value_enum, default_value = "merge-queue-controller")]
    principal: PrincipalArg,
    /// File holding the change description, read for `Depends-On:` trailers.
    #[arg(long)]
    body_file: Option<PathBuf>,
    /// Treat the repository as Tier-0: the Merge action is refused for every principal.
    #[arg(long)]
    tier0: bool,
    /// Top level of the checkout the change is merged against. Read, never modified: the candidate
    /// is built in a separate worktree.
    #[arg(long, default_value = ".")]
    repo_root: PathBuf,
    /// Directory candidate worktrees are made under; must be outside every checkout. Default:
    /// $XDG_STATE_HOME/caretaker/candidates.
    #[arg(long)]
    candidates_dir: Option<PathBuf>,
    /// Protected target SHA (needed to build a candidate).
    #[arg(long)]
    target_sha: Option<String>,
    /// Change head SHA (needed to build a candidate).
    #[arg(long)]
    head_sha: Option<String>,
    #[arg(long, value_enum, default_value = "squash")]
    method: MethodArg,
    /// Verification profile recorded on the candidate.
    #[arg(long, default_value = "rust-standard")]
    profile: String,
    /// Assess only: build nothing, write nothing, emit nothing.
    #[arg(long)]
    dry_run: bool,
}

pub async fn merge(a: MergeArgs) -> Result<()> {
    let change_id: ChangeId = a.change_id.parse().context("--change-id")?;
    let repository_id: RepositoryId = a.repository_id.parse().context("--repository-id")?;
    let tenant_id: TenantId = match &a.tenant_id {
        Some(t) => t.parse().context("--tenant-id")?,
        None => TenantId::generate(),
    };
    let body = match &a.body_file {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        None => String::new(),
    };
    let authorizer = CedarStubAuthorizer::new();
    if a.tier0 {
        authorizer.deny_tier0_merge(repository_id.clone());
    }
    let principal = a.principal.resolve();
    let assessment = assess_merge(
        &authorizer,
        &AssessRequest {
            tenant_id,
            repository_id: repository_id.clone(),
            change_id: change_id.clone(),
            body: &body,
            principal,
        },
    )?;
    println!("{}", serde_json::to_string_pretty(&assessment)?);
    if a.dry_run {
        eprintln!("dry-run: nothing built, nothing written");
        return Ok(());
    }
    if !assessment.allowed(Action::BuildCandidate) {
        bail!("{} may not build a candidate for {change_id}", principal.as_str());
    }
    let target_sha = a
        .target_sha
        .context("--target-sha is required to build a candidate")?;
    let head_sha = a
        .head_sha
        .context("--head-sha is required to build a candidate")?;
    let mut engine = CandidateEngine::with_authorizer(Arc::new(RepositoryQueue::new()), Arc::new(authorizer));
    if let Some(dir) = a.candidates_dir {
        engine = engine.with_candidates_root(dir);
    }
    let policy_digest = engine.authorizer().policy_digest().to_string();
    let outcome = engine
        .prepare_candidate(CandidateRequest {
            repository_id,
            repository_root: a.repo_root,
            target_sha,
            change_id,
            change_head_sha: head_sha,
            method: a.method.resolve(),
            evaluation_profile: a.profile,
            policy_digest,
        })
        .await
        .context("building the merge candidate")?;
    println!("{}", serde_json::to_string_pretty(&outcome)?);
    if outcome.candidate.state == caretaker_merge::candidate::CandidateState::Failed {
        bail!("candidate build failed: {}", outcome.stderr.trim());
    }
    eprintln!("candidate built; not merged — merging is the daemon's, after human approval");
    Ok(())
}
