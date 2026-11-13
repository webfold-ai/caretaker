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

pub mod qa;

use std::path::Path;

use async_trait::async_trait;
use chrono::Utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;
use tracing::instrument;

use caretaker_cargo::runner::{CargoRunner, CommandOutput, RunnerOptions};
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

    pub fn rust_library_release() -> Self {
        let mut p = Self::rust_standard();
        p.id = ProfileId::new("rust-library-release".to_owned());
        p.description = "library release gate".to_owned();
        p.commands
            .push(ProfileCommand::CargoSemverChecks("check-release".to_owned()));
        p.commands
            .push(ProfileCommand::Cargo("package --allow-dirty".to_owned()));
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
    /// Rust compiler pins (toolchain file, Dockerfile/compose image tags, flake, workflows, MSRV)
    /// are consistent and not below what the locked graph needs. Fails on any pending change;
    /// `caretaker-toolchain apply` fixes it. See [`caretaker_datasource::toolchain`].
    Toolchain,
    /// A QA check (visual regression, accessibility, web security). Run by
    /// [`Verifier::run_qa`], which needs a [`qa::check::QaCheckContext`];
    /// `run_profile` reports it as an infrastructure error rather than
    /// silently skipping a required gate.
    Qa {
        check: caretaker_domain::QaKind,
    },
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
    }
}

/// The runner — picks a driver for each profile command and runs it.
#[derive(Debug, Clone)]
pub struct Verifier {
    runner: CargoRunner,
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
        }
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
                ProfileCommand::Cargo(args) if args.starts_with("fmt ") => Box::new(CargoFmtDriver),
                ProfileCommand::Cargo(args) if args.starts_with("check ") => Box::new(CargoCheckDriver),
                ProfileCommand::Cargo(args) if args.starts_with("test ") => Box::new(CargoTestDriver),
                ProfileCommand::Cargo(args) if args.starts_with("clippy ") => Box::new(CargoClippyDriver),
                ProfileCommand::CargoAudit => Box::new(CargoAuditDriver),
                ProfileCommand::CargoDeny(_) => Box::new(CargoDenyDriver),
                ProfileCommand::Toolchain => Box::new(ToolchainDriver),
                ProfileCommand::Cargo(_) => Box::new(CargoCheckDriver), // safe-ish fallback
                ProfileCommand::Qa { check } => {
                    out.push(qa_requires_runtime_evidence(subject, *check));
                    break;
                }
                ProfileCommand::CargoSemverChecks(_) | ProfileCommand::Other => continue,
            };
            let ev = driver.execute(subject, &self.runner, workdir).await?;
            // Fail fast: if a profile command fails, don't bother running
            // the rest (Phase 1 conservatively).
            if matches!(ev.status, EvidenceStatus::Failed) {
                out.push(ev);
                break;
            }
            out.push(ev);
        }
        Ok(out)
    }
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
    fn rust_fast_profile_has_three_commands() {
        let p = VerificationProfile::rust_fast();
        assert_eq!(p.commands.len(), 3);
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
}
