//! Verification profile drivers.
//!
//! Phase 1 ships:
//! - `cargo fmt --all -- --check`
//! - `cargo check --workspace --all-targets --all-features`
//! - `cargo test --workspace --all-features`
//! - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
//! - `cargo audit` (RustSec)
//! - `cargo deny check advisories bans licenses sources`
//!
//! Three gates that cannot be waived live in [`gates`]: `Pins` (stale git pins, duplicate git
//! sources), `BaseFresh` (built on the current base tip) and `NoRegression` (no test that passed
//! at the base fails at HEAD). A command with no driver is a failure, never a silent skip.
//!
//! Each driver wraps `caretaker_cargo::runner` and produces an
//! `Evidence` row keyed to an `EvaluationSubject`. Drivers are stateless
//! and run inside the worker process.
//!
//! ## Phase 2
//!
//! - `cargo vet` (audit coverage)
//! - `cargo semver-checks` (library release gate)
//! - `cargo hack` (feature / MSRV matrix)
//! - `cargo geiger` (unsafe-code signal)
//! - SBOM (CycloneDX / SPDX)

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

pub mod gates;
/// Caretaker's own state machines as data: Mermaid/dot diagrams and the TLA+ spec everystate
/// checks, all from one model (Orca item 129). `caretakerctl model_check` drives it.
pub mod model_diagram;
pub mod qa;
/// What each gate row proved, did not prove and the next safe step (Orca item 365).
pub mod report;

use std::path::Path;

use async_trait::async_trait;
use chrono::Utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;
use tracing::instrument;

pub use caretaker_cargo::runner::RunnerOptions;
use caretaker_cargo::runner::{CargoRunner, CommandOutput};
use caretaker_cargo::CargoError;
use caretaker_domain::{
    digest::Digest,
    evaluation::EvaluationSubject,
    evidence::{ArtifactRef, Conclusion, Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity},
    identifier::EvidenceId,
    ProfileId,
};

#[derive(Debug, Error)]
pub enum VerificationError {
    #[error("cargo: {0}")]
    Cargo(#[from] CargoError),

    #[error("invalid profile digest: {0}")]
    InvalidDigest(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("qa: {0}")]
    Qa(#[from] qa::QaError),

    #[error("cis: {0}")]
    Cis(#[from] gates::cis::CisError),
}

pub type VerificationResult<T> = std::result::Result<T, VerificationError>;

/// A verification profile. Built-in profiles have stable ids; ad-hoc
/// profiles ship under a content-addressed digest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct VerificationProfile {
    pub id: ProfileId,
    pub description: String,
    pub commands: Vec<ProfileCommand>,
}

impl VerificationProfile {
    pub fn rust_fast() -> Self {
        Self {
            id: ProfileId::new("rust-fast".to_owned()),
            description: "fast iteration".to_owned(),
            commands: vec![
                // The gates that stop outdated pins / bases come first: there is no point
                // building on either.
                ProfileCommand::Pins,
                ProfileCommand::BaseFresh,
                ProfileCommand::Cargo("fmt --all -- --check".to_owned()),
                ProfileCommand::Cargo("check --workspace --all-targets --all-features".to_owned()),
                ProfileCommand::CargoDeny("advisories bans licenses sources".to_owned()),
            ],
        }
    }

    pub fn rust_standard() -> Self {
        let mut p = Self::rust_fast();
        p.id = ProfileId::new("rust-standard".to_owned());
        p.description = "standard release".to_owned();
        p.commands.push(ProfileCommand::Cargo(
            "clippy --workspace --all-targets --all-features -- -D warnings".to_owned(),
        ));
        p.commands.push(ProfileCommand::Cargo(
            "test --workspace --all-features".to_owned(),
        ));
        // Last: it builds and runs the suite twice (base and HEAD).
        p.commands.push(ProfileCommand::NoRegression { command: None });
        p
    }

    /// The three QA checks (visual regression, accessibility, web security).
    /// Executed through [`Verifier::run_qa`], not `run_profile`.
    pub fn qa_checks() -> Self {
        Self {
            id: ProfileId::new("qa-checks".to_owned()),
            description: "visual regression + accessibility + passive web security".to_owned(),
            commands: caretaker_domain::QaKind::ALL
                .into_iter()
                .map(|check| ProfileCommand::Qa { check })
                .collect(),
        }
    }

    /// Just the compiler-consistency gate.
    pub fn rust_toolchain() -> Self {
        Self {
            id: ProfileId::new("rust-toolchain".to_owned()),
            description: "compiler pins agree and cover the locked graph".to_owned(),
            commands: vec![ProfileCommand::Toolchain],
        }
    }

    /// The goldfish review-loop record validates.
    pub fn review_loop() -> Self {
        Self {
            id: ProfileId::new("review-loop".to_owned()),
            description: "a goldfish review loop: fresh read-only reviewers that saw only the draft"
                .to_owned(),
            commands: vec![ProfileCommand::ReviewLoop { input: None }],
        }
    }

    /// A source-first security audit: findings and coverage ledger both validate.
    pub fn security_audit() -> Self {
        Self {
            id: ProfileId::new("security-audit".to_owned()),
            description: "findings.json and coverage-ledger.json both validate".to_owned(),
            commands: vec![
                ProfileCommand::SecurityFindings { input: None },
                ProfileCommand::CoverageLedger { input: None },
            ],
        }
    }

    /// The release gates: the release config, the install docs and the installed binary agree with
    /// the repository. Opt-in; run it where a release or an install is being claimed.
    pub fn rust_release() -> Self {
        Self {
            id: ProfileId::new("rust-release".to_owned()),
            description: "release config, install docs and installed binary agree with the repository"
                .to_owned(),
            commands: vec![
                ProfileCommand::ReleaseConfig,
                ProfileCommand::DocClaim,
                ProfileCommand::InstalledBinary { bins: Vec::new() },
            ],
        }
    }

    /// The pre-publish gate: the built tarball of every publishable package matches its manifest.
    pub fn rust_publish() -> Self {
        Self {
            id: ProfileId::new("rust-publish".to_owned()),
            description: "built package tarballs match their manifests before anything is published"
                .to_owned(),
            commands: vec![ProfileCommand::PublishTarball],
        }
    }

    /// The research-claim gate: a published claim carries the fields WF-RD-001 requires. Opt-in; run it
    /// where a paper or a public claim is being released.
    pub fn rust_research() -> Self {
        Self {
            id: ProfileId::new("rust-research".to_owned()),
            description: "published claims carry confidence, recheck triggers and approved wording"
                .to_owned(),
            commands: vec![ProfileCommand::ResearchClaims],
        }
    }

    /// The build box compiles through sccache with a capped local disk cache.
    pub fn build_box() -> Self {
        Self {
            id: ProfileId::new("build-box".to_owned()),
            description: "sccache RUSTC_WRAPPER with a capped local disk cache".to_owned(),
            commands: vec![ProfileCommand::BuildBox],
        }
    }

    pub fn rust_library_release() -> Self {
        let mut p = Self::rust_standard();
        p.id = ProfileId::new("rust-library-release".to_owned());
        p.description = "library release gate".to_owned();
        p.commands
            .push(ProfileCommand::CargoSemverChecks("check-release".to_owned()));
        p.commands
            .push(ProfileCommand::Cargo("package --allow-dirty".to_owned()));
        p.commands.push(ProfileCommand::PublishTarball);
        p
    }
}

/// A single command in a profile. The variants map cleanly to the
/// real `cargo …` invocations and surface the output type to the
/// planner/dashboard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProfileCommand {
    Cargo(String),
    CargoAudit,
    CargoDeny(String),
    CargoSemverChecks(String),
    /// Gate: every git pin is current and every git source has one copy (`caretaker-pins check`).
    Pins,
    /// Gate: the base branch's tip (`CARETAKER_BASE`, else `origin/HEAD`, `origin/main`,
    /// `origin/master`) is an ancestor of `HEAD`.
    BaseFresh,
    /// Gate: no test that passed at the base commit fails, is ignored or disappears at `HEAD`.
    /// `command` is the test command (default `cargo test --workspace --all-features
    /// --no-fail-fast`). There is deliberately no waiver, allow-list or skip.
    NoRegression {
        #[serde(default)]
        command: Option<String>,
    },
    /// Gate: the release config agrees with `Cargo.toml` and the tags (no version below the highest
    /// tag, a release body that names the package, versioned archive names, `SHA256SUMS`). A repo with
    /// nothing to check passes and says `VACUOUS`. See [`gates::release`].
    ReleaseConfig,
    /// Gate: install and release docs do not say a release or tag is absent while a semver tag exists.
    DocClaim,
    /// Gate: every published row of `paper/CLAIMS.yaml` carries a valid confidence, recheck triggers and
    /// approved wording, and no wording states a confidence level and a likelihood in one sentence
    /// (WF-RD-001). No register passes and says `VACUOUS`. See [`gates::research`].
    ResearchClaims,
    /// Gate: before a publish, each publishable package's built `.crate` tarball matches its manifest
    /// (file list, hashes, version, licence files) and holds no unsafe member. A missing tarball fails;
    /// a workspace with nothing publishable passes and says `VACUOUS`. See [`gates::tarball`].
    PublishTarball,
    /// Gate: each binary (`bins`, default the checkout's own) is on `PATH`, reports the version
    /// `Cargo.toml` builds, and no older copy shadows it.
    InstalledBinary {
        #[serde(default)]
        bins: Vec<String>,
    },
    /// Rust compiler pins (toolchain file, Dockerfile/compose image tags, flake, workflows, MSRV)
    /// are consistent and not below what the locked graph needs. Fails on any pending change;
    /// `caretaker-toolchain apply` fixes it. See [`caretaker_datasource::toolchain`].
    Toolchain,
    /// Gate: the record of a goldfish review loop validates (`caretaker-gate review-loop`).
    /// `input` defaults to `.caretaker/review-loop.json` in the checkout; a missing file fails.
    ReviewLoop {
        #[serde(default)]
        input: Option<String>,
    },
    /// Gate: the security-audit `findings.json` validates (`caretaker-gate findings`).
    /// `input` defaults to `.caretaker/findings.json`.
    SecurityFindings {
        #[serde(default)]
        input: Option<String>,
    },
    /// Gate: the security-audit `coverage-ledger.json` validates (`caretaker-gate ledger`).
    /// `input` defaults to `.caretaker/coverage-ledger.json`.
    CoverageLedger {
        #[serde(default)]
        input: Option<String>,
    },
    /// Gate: this build box compiles through an sccache `RUSTC_WRAPPER` with a capped local disk
    /// cache (`caretaker-gate build-box`).
    BuildBox,
    /// Gate: `corpusforge scan` over `paths` (default the checkout root) reports no secret or PII.
    /// The program is `program`, else `CARETAKER_CORPUSFORGE`, else `corpusforge` on `PATH`; a
    /// missing binary fails the gate. See [`gates::corpusforge`].
    CorpusforgeScan {
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        program: Option<String>,
    },
    /// Gate: `corpusforge aibom -o <file>` writes the AI bill of materials as a JSON object.
    CorpusforgeAibom {
        #[serde(default)]
        program: Option<String>,
    },
    /// Gate: a CIS-style control table (kube-bench / linux-bench / docker-bench shape) is executed
    /// by one read-only runner, one `Evidence` row per control. `controls` is a table path (default:
    /// the embedded table for `target`), and `inventory` names the host root and docker socket
    /// (default: `/` and `/var/run/docker.sock`). A control that cannot be evaluated is skipped with
    /// its reason, never passed. See [`gates::cis`].
    CisBench {
        #[serde(default)]
        controls: Option<String>,
        target: gates::cis::CisTarget,
        #[serde(default)]
        inventory: Option<String>,
    },
    /// Gate: an advisory finding on a dependency is cleared only by a VEX statement from the
    /// local VEX store (`vexhub`, default `.vex/`) whose product PURL matches the dependency at
    /// the exact version and whose status is `not_affected` or `fixed`. `affected`,
    /// `under_investigation` or no statement leaves the advisory standing. `advisories` is the
    /// JSON report (default `.caretaker/advisories.json`). See [`gates::advisory`].
    DependencyAdvisories {
        #[serde(default)]
        advisories: Option<String>,
        #[serde(default)]
        vexhub: Option<String>,
        /// The pinned feed origins (an origin allow-list). An empty list trusts no statement, so
        /// no advisory can be cleared; a document or statement from any other origin is refused.
        #[serde(default)]
        feeds: Vec<String>,
    },
    /// A QA check (visual regression, accessibility, web security). Run by
    /// [`Verifier::run_qa`], which needs a [`qa::check::QaCheckContext`];
    /// `run_profile` reports it as an infrastructure error rather than
    /// silently skipping a required gate.
    Qa {
        check: caretaker_domain::QaKind,
    },
    /// A command this build has no driver for. `run_profile` reports it as a failure.
    #[serde(other)]
    Other,
}

/// The contract every driver satisfies. A driver executes one
/// `ProfileCommand` and returns an `Evidence` row.
#[async_trait]
pub trait Driver: Send + Sync {
    fn kind(&self) -> EvidenceKind;
    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence>;

    /// Every row this driver produces. Most drivers produce one; a control-table runner produces
    /// one per control. The default keeps the single-row contract.
    async fn execute_all(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Vec<Evidence>> {
        Ok(vec![self.execute(subject, runner, workdir).await?])
    }
}

#[derive(Debug, Default, Clone)]
pub struct CargoFmtDriver;

#[async_trait]
impl Driver for CargoFmtDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Format
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let out = runner.fmt_check(workdir).await?;
        wrap_to_evidence(subject, self.kind(), out)
    }
}

#[derive(Debug, Default, Clone)]
pub struct CargoCheckDriver;

#[async_trait]
impl Driver for CargoCheckDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Build
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let out = runner.check_all(workdir).await?;
        wrap_to_evidence(subject, self.kind(), out)
    }
}

#[derive(Debug, Default, Clone)]
pub struct CargoTestDriver;

#[async_trait]
impl Driver for CargoTestDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::IntegrationTest
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let out = runner.test_all(workdir).await?;
        wrap_to_evidence(subject, self.kind(), out)
    }
}

#[derive(Debug, Default, Clone)]
pub struct CargoClippyDriver;

#[async_trait]
impl Driver for CargoClippyDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Lint
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let out = runner.clippy_strict(workdir).await?;
        wrap_to_evidence(subject, self.kind(), out)
    }
}

#[derive(Debug, Default, Clone)]
pub struct CargoAuditDriver;

#[async_trait]
impl Driver for CargoAuditDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::CargoAudit
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let out = runner.audit(workdir).await?;
        wrap_to_evidence(subject, self.kind(), out)
    }
}

#[derive(Debug, Default, Clone)]
pub struct CargoDenyDriver;

#[async_trait]
impl Driver for CargoDenyDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::CargoDeny
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let out = runner.deny_check(workdir).await?;
        wrap_to_evidence(subject, self.kind(), out)
    }
}

/// Runs a `cargo` subcommand exactly as the profile spelled it (`package --allow-dirty`), so a
/// command is never quietly replaced by a different one.
#[derive(Debug, Clone)]
pub struct CargoArgsDriver {
    args: String,
    kind: EvidenceKind,
}

impl CargoArgsDriver {
    pub fn new(args: impl Into<String>, kind: EvidenceKind) -> Self {
        Self {
            args: args.into(),
            kind,
        }
    }
}

#[async_trait]
impl Driver for CargoArgsDriver {
    fn kind(&self) -> EvidenceKind {
        self.kind
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let args: Vec<&str> = self.args.split_whitespace().collect();
        let out = runner.cmd(workdir, &args).await?;
        wrap_to_evidence(subject, self.kind(), out)
    }
}

fn is_remote_cargo(executor: caretaker_runner::RemoteExecutor, args: &str) -> bool {
    executor.supports_cargo(args)
}

/// Runs one cargo profile command on a roadrunner runner, at the subject's head commit. A runner
/// error, a timeout or an aborted job is a failed evidence row, never a pass.
#[derive(Debug, Clone)]
pub struct RemoteCargoDriver {
    args: String,
    remote: Option<caretaker_runner::RemoteRunner>,
}

impl RemoteCargoDriver {
    pub fn new(args: impl Into<String>, remote: Option<caretaker_runner::RemoteRunner>) -> Self {
        Self {
            args: args.into(),
            remote,
        }
    }
}

#[async_trait]
impl Driver for RemoteCargoDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Build
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        _workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = std::time::Instant::now();
        let (exit_code, report) = match &self.remote {
            None => (-1, "remote runner not configured".to_owned()),
            Some(r) => match r.run_cargo(&self.args, &subject.head_sha).await {
                Ok(o) if o.passed => (0, String::new()),
                Ok(o) => (if o.exit_code == 0 { -1 } else { o.exit_code }, o.detail),
                Err(e) => (-1, e.to_string()),
            },
        };
        let out = CommandOutput {
            exit_code,
            stdout: String::new(),
            stderr: report,
            elapsed: started.elapsed(),
            command: vec!["roadrunner".to_owned(), "cargo".to_owned(), self.args.clone()],
        };
        let mut ev = wrap_to_evidence(subject, self.kind(), out)?;
        ev.producer.name = "roadrunner".to_owned();
        Ok(ev)
    }
}

/// Evidence for a profile command this build has no driver for: a failure, never a silent skip.
fn unsupported_command_evidence(subject: &EvaluationSubject, kind: EvidenceKind, what: &str) -> Evidence {
    gates::failed(
        subject,
        kind,
        "unsupported-command",
        format!("not run: {what} has no driver in this build; a gate that did not run is not a passing gate"),
        Utc::now(),
    )
}

/// The compiler-consistency gate: every place the repository names a Rust compiler agrees and is not
/// below the locked graph's need. Fails closed: an unreadable graph is a failure, not a pass.
#[derive(Debug, Default, Clone)]
pub struct ToolchainDriver;

#[async_trait]
impl Driver for ToolchainDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::DependencyScan
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        use caretaker_datasource::toolchain as tc;
        let started = std::time::Instant::now();
        let mut findings: Vec<String> = Vec::new();
        let mut needed = None;
        if workdir.join("Cargo.toml").is_file() {
            let md = runner.metadata(workdir).await?;
            if md.ok() {
                needed = tc::needed_from_metadata(&md.stdout);
            } else {
                findings.push(format!(
                    "could not read the locked dependency graph (cargo metadata --locked exit {}): {}",
                    md.exit_code,
                    md.stderr.lines().next().unwrap_or("")
                ));
            }
        }
        let plan = tc::decide(&tc::scan_tree(workdir), needed, None);
        let summary = match &plan {
            Some(p) => {
                let pending = p.changes() + p.unresolved();
                findings.extend(
                    p.report(workdir)
                        .into_iter()
                        .filter(|l| !l.contains(" is floating;")),
                );
                format!("toolchain target {}: {pending} site(s) out of step", p.target)
            }
            None => "no exact compiler pin; nothing to keep consistent".to_owned(),
        };
        let failed = !findings.is_empty();
        let report = findings.join("\n");
        let out = CommandOutput {
            exit_code: i32::from(failed),
            stdout: String::new(),
            stderr: report.clone(),
            elapsed: started.elapsed(),
            command: vec!["caretaker-toolchain".to_owned(), "check".to_owned()],
        };
        let mut ev = wrap_to_evidence(subject, self.kind(), out)?;
        ev.producer.name = "caretaker-toolchain".to_owned();
        ev.summary = if failed {
            format!("{summary}\n{report}")
        } else {
            summary
        };
        Ok(ev)
    }
}

/// Evidence recorded when a profile asks for a QA check but the caller used
/// `run_profile` (which has no QA context). Never a silent skip.
fn qa_requires_runtime_evidence(subject: &EvaluationSubject, check: caretaker_domain::QaKind) -> Evidence {
    let kind = match check {
        caretaker_domain::QaKind::VisualRegression => EvidenceKind::VisualRegression,
        caretaker_domain::QaKind::AccessibilityAudit => EvidenceKind::AccessibilityAudit,
        caretaker_domain::QaKind::WebSecurityScan => EvidenceKind::WebSecurityScan,
    };
    Evidence {
        id: EvidenceId::generate(),
        subject: subject.clone(),
        producer: ProducerIdentity {
            name: kind_name(kind).to_owned(),
            version: None,
            config_digest: None,
        },
        profile_id: ProfileId::new("caretaker-default".to_owned()),
        kind,
        status: EvidenceStatus::InfrastructureError,
        conclusion: None,
        started_at: Utc::now(),
        completed_at: Some(Utc::now()),
        artifacts: Vec::new(),
        summary: format!("{check} requires a QA context; run it with Verifier::run_qa"),
        details_url: None,
        attestation: None,
        labels: Default::default(),
    }
}

/// Wrap a `CommandOutput` into an `Evidence` row.
fn wrap_to_evidence(
    subject: &EvaluationSubject,
    kind: EvidenceKind,
    out: CommandOutput,
) -> VerificationResult<Evidence> {
    let status = if out.exit_code == 0 {
        EvidenceStatus::Passed
    } else {
        EvidenceStatus::Failed
    };
    let conclusion = match (status, &out.stderr.is_empty()) {
        (EvidenceStatus::Passed, _) => Some(Conclusion::Success),
        _ => Some(Conclusion::Failure),
    };
    let summary = if status == EvidenceStatus::Passed {
        format!("{kind:?} passed in {:?}", out.elapsed)
    } else {
        format!("{kind:?} failed (exit={}) in {:?}", out.exit_code, out.elapsed)
    };
    let artifact = ArtifactRef {
        kind: "log".to_owned(),
        digest: Digest::sha256_hex(&hex::encode(sha2::Sha256::digest(out.stderr.as_bytes()))),
        storage_uri: None,
        content_type: Some("text/plain".to_owned()),
    };
    Ok(Evidence {
        id: EvidenceId::generate(),
        subject: subject.clone(),
        producer: ProducerIdentity {
            name: kind_name(kind).to_owned(),
            version: None,
            config_digest: None,
        },
        profile_id: ProfileId::new("caretaker-default".to_owned()),
        kind,
        status,
        conclusion,
        started_at: Utc::now(),
        completed_at: Some(Utc::now()),
        artifacts: vec![artifact],
        summary,
        details_url: None,
        attestation: None,
        labels: Default::default(),
    })
}

fn kind_name(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::Format => "cargo-fmt",
        EvidenceKind::Build => "cargo-check",
        EvidenceKind::IntegrationTest => "cargo-test",
        EvidenceKind::UnitTest => "cargo-test-unit",
        EvidenceKind::Lint => "cargo-clippy",
        EvidenceKind::CargoDeny => "cargo-deny",
        EvidenceKind::CargoAudit => "cargo-audit",
        EvidenceKind::CargoVet => "cargo-vet",
        EvidenceKind::SemverCheck => "cargo-semver-checks",
        EvidenceKind::Sast => "sast",
        EvidenceKind::SecretScan => "secret-scan",
        EvidenceKind::DependencyScan => "dependency-scan",
        EvidenceKind::LicenseScan => "license-scan",
        EvidenceKind::Sbom => "sbom",
        EvidenceKind::Provenance => "provenance",
        EvidenceKind::PolicyEvaluation => "policy-evaluation",
        EvidenceKind::ManualApproval => "manual-approval",
        EvidenceKind::DeploymentVerification => "deployment-verification",
        EvidenceKind::VisualRegression => "qa-visual-regression",
        EvidenceKind::AccessibilityAudit => "qa-accessibility-audit",
        EvidenceKind::WebSecurityScan => "qa-web-security-scan",
        EvidenceKind::PinFreshness => "caretaker-pins",
        EvidenceKind::BaseFreshness => "caretaker-base-fresh",
        EvidenceKind::RegressionCheck => "caretaker-no-regression",
        EvidenceKind::ReleaseConsistency => "caretaker-release-config",
        EvidenceKind::DocClaim => "caretaker-doc-claim",
        EvidenceKind::InstalledBinary => "caretaker-installed-binary",
        EvidenceKind::PublishTarball => "caretaker-publish-tarball",
        EvidenceKind::ResearchClaims => "caretaker-research-claims",
        EvidenceKind::ReviewStamp => "review-stamp",
    }
}

/// The runner — picks a driver for each profile command and runs it.
#[derive(Debug, Clone)]
pub struct Verifier {
    runner: CargoRunner,
    /// Opt-in remote backend for `fmt`/`check`/`test`/`clippy`. `None` (the default) runs everything
    /// locally; no environment variable turns it on.
    remote: Option<caretaker_runner::RemoteRunner>,
}

impl Default for Verifier {
    fn default() -> Self {
        Self::new(RunnerOptions::default())
    }
}

impl Verifier {
    pub fn new(opts: RunnerOptions) -> Self {
        Self {
            runner: CargoRunner::new(opts),
            remote: None,
        }
    }

    /// Run the cargo profile commands on a roadrunner runner instead of this machine. The gates
    /// (`Pins`, `BaseFresh`, `NoRegression`, ...) still run locally: they need the local git.
    #[must_use]
    pub fn with_remote(mut self, remote: caretaker_runner::RemoteRunner) -> Self {
        self.remote = Some(remote);
        self
    }

    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    pub fn runner(&self) -> &CargoRunner {
        &self.runner
    }

    /// Run the configured QA checks. Each check fails closed: a producer
    /// that cannot run, a missing or unsupported report, or a timeout yields
    /// an `Errored` outcome (published as an `error` status), never a pass.
    #[instrument(skip(self, checks, ctx), fields(checks = checks.len()))]
    pub async fn run_qa(
        &self,
        checks: &[qa::QaCheckConfig],
        ctx: &qa::QaCheckContext<'_>,
    ) -> Vec<qa::QaCheckOutcome> {
        let mut outcomes = Vec::with_capacity(checks.len());
        for cfg in checks {
            outcomes.push(qa::run_qa_check_failing_closed(cfg, ctx).await);
        }
        outcomes
    }

    /// Run a profile against an `EvaluationSubject` in `workdir`. The
    /// resulting evidence rows are returned in profile order.
    #[instrument(skip(self, profile), fields(profile_id = %profile.id.0))]
    pub async fn run_profile(
        &self,
        subject: &EvaluationSubject,
        profile: &VerificationProfile,
        workdir: &Path,
    ) -> VerificationResult<Vec<Evidence>> {
        let mut out = Vec::new();
        for cmd in &profile.commands {
            let driver: Box<dyn Driver> = match cmd {
                ProfileCommand::Cargo(args)
                    if self
                        .remote
                        .as_ref()
                        .is_some_and(|r| is_remote_cargo(r.executor(), args)) =>
                {
                    Box::new(RemoteCargoDriver::new(args.clone(), self.remote.clone()))
                }
                ProfileCommand::Cargo(args) if args.starts_with("fmt ") => Box::new(CargoFmtDriver),
                ProfileCommand::Cargo(args) if args.starts_with("check ") => Box::new(CargoCheckDriver),
                ProfileCommand::Cargo(args) if args.starts_with("test ") => Box::new(CargoTestDriver),
                ProfileCommand::Cargo(args) if args.starts_with("clippy ") => Box::new(CargoClippyDriver),
                ProfileCommand::CargoAudit => Box::new(CargoAuditDriver),
                ProfileCommand::CargoDeny(_) => Box::new(CargoDenyDriver),
                ProfileCommand::Pins => Box::new(gates::pins_gate::PinsDriver::default()),
                ProfileCommand::BaseFresh => Box::new(gates::base_fresh::BaseFreshDriver::from_env()),
                ProfileCommand::ReleaseConfig => Box::new(gates::release::ReleaseConfigDriver),
                ProfileCommand::DocClaim => Box::new(gates::release::DocClaimDriver),
                ProfileCommand::PublishTarball => Box::new(gates::tarball::PublishTarballDriver),
                ProfileCommand::ResearchClaims => Box::new(gates::research::ResearchClaimsDriver),
                ProfileCommand::InstalledBinary { bins } => {
                    Box::new(gates::release::InstalledBinaryDriver::new(bins.clone(), None))
                }
                ProfileCommand::Toolchain => Box::new(ToolchainDriver),
                ProfileCommand::ReviewLoop { input } => Box::new(gates::gate_set::GateSetDriver::new(
                    gates::gate_set::GateSet::ReviewLoop,
                    input.clone(),
                )),
                ProfileCommand::SecurityFindings { input } => Box::new(gates::gate_set::GateSetDriver::new(
                    gates::gate_set::GateSet::SecurityFindings,
                    input.clone(),
                )),
                ProfileCommand::CoverageLedger { input } => Box::new(gates::gate_set::GateSetDriver::new(
                    gates::gate_set::GateSet::CoverageLedger,
                    input.clone(),
                )),
                ProfileCommand::BuildBox => Box::new(gates::gate_set::GateSetDriver::new(
                    gates::gate_set::GateSet::BuildBox,
                    None,
                )),
                ProfileCommand::CorpusforgeScan { paths, program } => Box::new(
                    gates::corpusforge::ScanDriver::new(paths.clone(), program.clone()),
                ),
                ProfileCommand::CorpusforgeAibom { program } => {
                    Box::new(gates::corpusforge::AibomDriver::new(program.clone()))
                }
                ProfileCommand::CisBench {
                    controls,
                    target,
                    inventory,
                } => Box::new(gates::cis::CisBenchDriver::new(
                    controls.clone(),
                    *target,
                    inventory.clone(),
                )),
                ProfileCommand::DependencyAdvisories {
                    advisories,
                    vexhub,
                    feeds,
                } => Box::new(gates::advisory::DependencyAdvisoryDriver::new(
                    advisories.clone(),
                    vexhub.clone(),
                    feeds.clone(),
                )),
                ProfileCommand::NoRegression { command } => {
                    Box::new(gates::regression::NoRegressionDriver::new(command.clone()))
                }
                ProfileCommand::CargoSemverChecks(args) => Box::new(CargoArgsDriver::new(
                    format!("semver-checks {args}"),
                    EvidenceKind::SemverCheck,
                )),
                // Run what the profile says, not a different cargo command.
                ProfileCommand::Cargo(args) => {
                    Box::new(CargoArgsDriver::new(args.clone(), EvidenceKind::Build))
                }
                ProfileCommand::Qa { check } => {
                    out.push(qa_requires_runtime_evidence(subject, *check));
                    break;
                }
                ProfileCommand::Other => {
                    out.push(unsupported_command_evidence(
                        subject,
                        EvidenceKind::PolicyEvaluation,
                        "an unrecognised profile command",
                    ));
                    break;
                }
            };
            let rows = driver.execute_all(subject, &self.runner, workdir).await?;
            // Fail fast: anything that is not a pass (failed, timed out, infrastructure error)
            // stops the profile; the rest would be built on a state already known to be bad.
            // A skip is not a known-bad state: stopping on it would only manufacture more skips.
            // A control table returns every row first, so the whole table is reported, not the
            // first failing control.
            let stop = rows.iter().any(|ev| stops_on(ev.status));
            out.extend(rows);
            if stop {
                break;
            }
        }
        // The evidence-record seam: every row a profile returns has passed the
        // ONE redaction function before it can be printed or written.
        for evidence in &mut out {
            caretaker_domain::redact::redact_evidence(evidence);
        }
        Ok(out)
    }
}

/// Does this row's status stop the profile?
///
/// Failed, timed out, infrastructure error, neutral, cancelled and the non-terminal states stop
/// it. A `Skipped` row does not: the gate did not run, and the gates after it still can.
pub fn stops_on(status: EvidenceStatus) -> bool {
    !matches!(status, EvidenceStatus::Passed | EvidenceStatus::Skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::{
        digest::Digest,
        evaluation::EvaluationSubject,
        identifier::{GitSha, PatchId, RepositoryId},
    };

    fn make_subject() -> EvaluationSubject {
        EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("4fe2b0c"),
            base_sha: GitSha::new("3c5e8ca"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("policy"),
            profile_digest: Digest::sha256_hex("profile"),
            environment: None,
        }
    }

    use caretaker_domain::ProfileId;

    #[test]
    fn a_profile_does_not_stop_after_a_skip() {
        // No driver emits `Skipped` today (the design page records this), so the rule is tested
        // where it lives: the fail-fast decision.
        assert!(!stops_on(EvidenceStatus::Skipped));
        assert!(!stops_on(EvidenceStatus::Passed));
        for status in [
            EvidenceStatus::Failed,
            EvidenceStatus::TimedOut,
            EvidenceStatus::InfrastructureError,
            EvidenceStatus::Neutral,
            EvidenceStatus::Cancelled,
            EvidenceStatus::Pending,
            EvidenceStatus::Running,
        ] {
            assert!(stops_on(status), "{status:?}");
        }
    }

    #[test]
    fn gate_profiles_run_the_gates_and_round_trip() {
        assert_eq!(
            VerificationProfile::security_audit().commands,
            vec![
                ProfileCommand::SecurityFindings { input: None },
                ProfileCommand::CoverageLedger { input: None }
            ]
        );
        for (c, j) in [
            (ProfileCommand::BuildBox, r#"{"kind":"build_box"}"#),
            (
                ProfileCommand::ReviewLoop { input: None },
                r#"{"kind":"review_loop"}"#,
            ),
        ] {
            assert_eq!(serde_json::from_str::<ProfileCommand>(j).unwrap(), c);
        }
    }

    #[test]
    fn qa_profile_lists_the_three_checks_and_run_profile_never_skips_them() {
        let p = VerificationProfile::qa_checks();
        assert_eq!(p.commands.len(), 3);
        let verifier = Verifier::default();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let ev = rt
            .block_on(verifier.run_profile(&make_subject(), &p, Path::new(".")))
            .unwrap();
        // Fail fast with an explicit infrastructure error, not an empty (passing) result.
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].status, EvidenceStatus::InfrastructureError);
        assert_eq!(ev[0].kind, EvidenceKind::VisualRegression);
    }

    #[test]
    fn qa_profile_command_serde_round_trips() {
        let c = ProfileCommand::Qa {
            check: caretaker_domain::QaKind::WebSecurityScan,
        };
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(j, r#"{"kind":"qa","check":"web_security_scan"}"#);
        assert_eq!(serde_json::from_str::<ProfileCommand>(&j).unwrap(), c);
    }

    #[test]
    fn rust_fast_profile_starts_with_the_pin_and_base_gates() {
        let p = VerificationProfile::rust_fast();
        assert_eq!(p.commands.len(), 5);
        assert_eq!(p.commands[0], ProfileCommand::Pins);
        assert_eq!(p.commands[1], ProfileCommand::BaseFresh);
    }

    #[test]
    fn rust_standard_ends_with_the_regression_gate() {
        let p = VerificationProfile::rust_standard();
        assert_eq!(
            p.commands.last(),
            Some(&ProfileCommand::NoRegression { command: None })
        );
        // It extends rust-fast, so it carries the gates that come first.
        assert_eq!(p.commands[0], ProfileCommand::Pins);
        assert_eq!(p.commands[1], ProfileCommand::BaseFresh);
    }

    #[test]
    fn gate_commands_serde_round_trip() {
        for (c, j) in [
            (ProfileCommand::Pins, r#"{"kind":"pins"}"#),
            (ProfileCommand::BaseFresh, r#"{"kind":"base_fresh"}"#),
            (
                ProfileCommand::NoRegression { command: None },
                r#"{"kind":"no_regression","command":null}"#,
            ),
            (
                ProfileCommand::NoRegression {
                    command: Some("cargo test -p x".into()),
                },
                r#"{"kind":"no_regression","command":"cargo test -p x"}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&c).unwrap(), j);
            assert_eq!(serde_json::from_str::<ProfileCommand>(j).unwrap(), c);
        }
        // A bare `no_regression` still means the default command.
        assert_eq!(
            serde_json::from_str::<ProfileCommand>(r#"{"kind":"no_regression"}"#).unwrap(),
            ProfileCommand::NoRegression { command: None }
        );
    }

    #[test]
    fn an_unknown_command_is_failed_evidence_not_a_silent_skip() {
        let unknown: ProfileCommand = serde_json::from_str(r#"{"kind":"from_the_future"}"#).unwrap();
        assert_eq!(unknown, ProfileCommand::Other);
        let p = VerificationProfile {
            id: ProfileId::new("x".to_owned()),
            description: String::new(),
            commands: vec![unknown, ProfileCommand::Cargo("fmt --all -- --check".to_owned())],
        };
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let ev = rt
            .block_on(Verifier::default().run_profile(&make_subject(), &p, Path::new(".")))
            .unwrap();
        // Failed, and the profile stopped there: the fmt step after it never ran.
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].status, EvidenceStatus::Failed);
        assert!(ev[0].summary.starts_with("not run"), "{}", ev[0].summary);
    }

    #[test]
    fn rust_standard_extends_rust_fast() {
        let s = VerificationProfile::rust_standard();
        let f = VerificationProfile::rust_fast();
        assert!(s.commands.len() > f.commands.len());
        assert!(s.commands.contains(&ProfileCommand::Cargo(
            "clippy --workspace --all-targets --all-features -- -D warnings".to_owned()
        )));
    }

    #[test]
    fn evidence_subject_round_trip_via_digest() {
        let s = make_subject();
        let _ = s.digest(); // Exercise the digest function.
        let _ = ProfileId::new("rust-fast".to_owned());
    }

    mod remote {
        use super::*;
        use caretaker_runner::runner_protocol::{JobId, JobOutcome, JobResult, JobSpec, LeaseId};
        use caretaker_runner::{JobPort, RemoteRunner, RunnerError};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        struct Fake {
            outcome: JobOutcome,
            sent: Mutex<Vec<JobSpec>>,
        }

        #[async_trait]
        impl JobPort for Fake {
            async fn submit(&self, spec: &JobSpec) -> Result<(), RunnerError> {
                self.sent.lock().unwrap().push(spec.clone());
                Ok(())
            }
            async fn await_result(&self, job: JobId, _t: Duration) -> Result<JobResult, RunnerError> {
                let now = chrono::Utc::now();
                Ok(JobResult {
                    job_id: job,
                    lease_id: LeaseId::new(),
                    outcome: self.outcome.clone(),
                    started_at: now,
                    finished_at: now,
                    output: None,
                })
            }
        }

        fn subject_at(sha: &str) -> EvaluationSubject {
            EvaluationSubject {
                head_sha: GitSha::new(sha),
                ..make_subject()
            }
        }

        fn remote(outcome: JobOutcome) -> (RemoteRunner, Arc<Fake>) {
            let fake = Arc::new(Fake {
                outcome,
                sent: Mutex::new(Vec::new()),
            });
            (
                RemoteRunner::new(
                    fake.clone(),
                    "rust:1.89",
                    "https://github.com/webfold-ai/caretaker",
                ),
                fake,
            )
        }

        const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

        #[test]
        fn the_remote_backend_is_off_by_default() {
            assert!(!Verifier::default().is_remote());
            assert!(!Verifier::new(RunnerOptions::default()).is_remote());
            let (r, _) = remote(JobOutcome::Succeeded);
            assert!(Verifier::default().with_remote(r).is_remote());
        }

        #[test]
        fn only_runner_safe_cargo_commands_route_remote() {
            use caretaker_runner::RemoteExecutor;
            assert!(is_remote_cargo(RemoteExecutor::Oci, "fmt --all -- --check"));
            assert!(is_remote_cargo(RemoteExecutor::Oci, "clippy --workspace"));
            assert!(!is_remote_cargo(RemoteExecutor::Oci, "build"));
            assert!(is_remote_cargo(RemoteExecutor::Microvm, "check --locked"));
            assert!(is_remote_cargo(RemoteExecutor::Microvm, "test --workspace"));
            assert!(is_remote_cargo(RemoteExecutor::Microvm, "build --release"));
            assert!(!is_remote_cargo(RemoteExecutor::Microvm, "fmt --all"));
            assert!(!is_remote_cargo(RemoteExecutor::Microvm, "clippy --workspace"));
            assert!(!is_remote_cargo(RemoteExecutor::Oci, "package --allow-dirty"));
            assert!(!is_remote_cargo(RemoteExecutor::Oci, ""));
        }

        #[tokio::test]
        async fn a_remote_pass_is_a_passed_row_from_roadrunner() {
            let (r, fake) = remote(JobOutcome::Succeeded);
            let d = RemoteCargoDriver::new("check --workspace", Some(r));
            let ev = d
                .execute(&subject_at(SHA), &CargoRunner::default(), Path::new("."))
                .await
                .unwrap();
            assert_eq!(ev.status, EvidenceStatus::Passed);
            assert_eq!(ev.producer.name, "roadrunner");
            assert_eq!(fake.sent.lock().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn a_timeout_a_failure_and_a_short_sha_are_not_passes() {
            for outcome in [JobOutcome::TimedOut, JobOutcome::Failed { exit_code: 101 }] {
                let (r, _) = remote(outcome);
                let ev = RemoteCargoDriver::new("test --workspace", Some(r))
                    .execute(&subject_at(SHA), &CargoRunner::default(), Path::new("."))
                    .await
                    .unwrap();
                assert_eq!(ev.status, EvidenceStatus::Failed);
            }
            // The default test subject has a 7-character sha: the runner refuses it, so the row fails.
            let (r, fake) = remote(JobOutcome::Succeeded);
            let ev = RemoteCargoDriver::new("test", Some(r))
                .execute(&make_subject(), &CargoRunner::default(), Path::new("."))
                .await
                .unwrap();
            assert_eq!(ev.status, EvidenceStatus::Failed);
            assert!(fake.sent.lock().unwrap().is_empty());
        }
    }
}
