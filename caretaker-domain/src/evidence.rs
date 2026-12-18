//! Normalised evidence — the unit of work the daemon produces against
//! an `EvaluationSubject`.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::digest::Digest;
use crate::evaluation::ProfileId;

/// The producer of an `Evidence` — who measured it. Bot identities are
/// service principals, never human; human approvals are captured as a
/// distinct evidence kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerIdentity {
    pub name: String,
    pub version: Option<String>,
    pub config_digest: Option<Digest>,
}

/// A pointer to an artifact that accompanies an `Evidence` (SARIF, JUnit,
/// SBOM, `cargo audit` JSON, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub kind: String,
    pub digest: Digest,
    pub storage_uri: Option<String>,
    pub content_type: Option<String>,
}

/// A pointer to a signed attestation (Sigstore bundle, in-toto layout).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRef {
    pub kind: String,
    pub digest: Digest,
    pub signature_uri: Option<String>,
}

/// The kind of work that produced this evidence. The set is fixed — adding
/// a new kind is a Rust change here; the database column is plain TEXT, so it is not a migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Plain build.
    Build,
    /// Unit tests.
    UnitTest,
    /// Integration tests.
    IntegrationTest,
    /// Static lint / format check.
    Lint,
    /// `cargo fmt --check`.
    Format,
    /// `cargo deny check …`.
    CargoDeny,
    /// `cargo audit` (RustSec / OSV).
    CargoAudit,
    /// `cargo vet` audit coverage check.
    CargoVet,
    /// `cargo semver-checks` library release compatibility.
    SemverCheck,
    /// Static analysis / SAST.
    Sast,
    /// Secret scanning.
    SecretScan,
    /// Dependency graph scan (e.g., `cargo machete`, unused-deps).
    DependencyScan,
    /// License report (e.g., `cargo deny licenses`).
    LicenseScan,
    /// SBOM (CycloneDX or SPDX).
    Sbom,
    /// in-toto/SLSA provenance.
    Provenance,
    /// Generic policy-evaluation result.
    PolicyEvaluation,
    /// Human approval captured by a code-owner / release manager.
    ManualApproval,
    /// A deployment / post-merge verification.
    DeploymentVerification,
    /// Visual-regression comparison against reviewed baselines
    /// (`QaKind::VisualRegression`).
    VisualRegression,
    /// WCAG accessibility audit (`QaKind::AccessibilityAudit`).
    AccessibilityAudit,
    /// Passive web-security scan (`QaKind::WebSecurityScan`).
    WebSecurityScan,
    /// Git dependency pins: none stale, none unreachable, one copy of every git source
    /// (`caretaker-pins check`).
    PinFreshness,
    /// The work is built on the current tip of the base branch (`git fetch` + ancestry).
    BaseFreshness,
    /// No test that passed at the base commit fails, is ignored or disappears at HEAD.
    RegressionCheck,
    /// The release configuration (version, release body, archive names, checksums) agrees with the
    /// repository and its tags.
    ReleaseConsistency,
    /// Install and release docs do not deny a release that a tag proves exists.
    DocClaim,
    /// The binary on `PATH` is the version the checkout builds, with no older copy shadowing it.
    InstalledBinary,
    /// The built package tarball matches its manifest: file list, hashes, version, licence files
    /// (`PublishTarball`). Stored as text (`kind TEXT`), so it needs no migration.
    PublishTarball,
    /// `paper/CLAIMS.yaml`: every published claim row carries confidence, recheck triggers and approved
    /// wording (WF-RD-001). Stored as text (`kind TEXT`), so it needs no migration.
    ResearchClaims,
    /// A review stamp: an approval signal from the forge or a chat reaction (`stamp::ReviewStamp`).
    /// Advisory only: always recorded as `Neutral`, so it never counts as passed and never satisfies
    /// a required review. Stored as text (`kind TEXT`), so it needs no migration.
    ReviewStamp,
}

/// The status of an evidence run. `Failed` ≠ `InfrastructureError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    #[default]
    Pending,
    Running,
    Passed,
    Failed,
    Neutral,
    Skipped,
    Cancelled,
    TimedOut,
    InfrastructureError,
}

impl EvidenceStatus {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending | Self::Running)
    }

    /// A skip is its own verdict, never a pass: a gate that did not run established nothing
    /// (Orca item 365). Callers that want to keep going after a skip test for `Skipped` itself.
    pub fn counts_as_passed(self) -> bool {
        matches!(self, Self::Passed)
    }
}

/// The conclusion of an evidence run. Optional because `InfrastructureError`
/// does not imply "code is wrong."
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Conclusion {
    Success,
    Failure,
    Neutral,
    /// GitHub-compatible "action_required" — the run succeeded but a human
    /// action is needed.
    ActionRequired,
    /// GitHub-compatible "stale" — the evidence is no longer current.
    Stale,
}

/// The evidence record itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: crate::identifier::EvidenceId,
    pub subject: crate::evaluation::EvaluationSubject,
    pub producer: ProducerIdentity,
    pub profile_id: ProfileId,
    pub kind: EvidenceKind,
    pub status: EvidenceStatus,
    pub conclusion: Option<Conclusion>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub artifacts: Vec<ArtifactRef>,
    pub summary: String,
    pub details_url: Option<Url>,
    pub attestation: Option<AttestationRef>,
    pub labels: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passed_is_terminal() {
        assert!(EvidenceStatus::Passed.is_terminal());
        assert!(EvidenceStatus::Failed.is_terminal());
        assert!(EvidenceStatus::InfrastructureError.is_terminal());
        assert!(!EvidenceStatus::Running.is_terminal());
        assert!(!EvidenceStatus::Pending.is_terminal());
    }

    #[test]
    fn skipped_is_not_a_pass() {
        assert!(!EvidenceStatus::Skipped.counts_as_passed());
        assert!(EvidenceStatus::Passed.counts_as_passed());
        assert!(!EvidenceStatus::Neutral.counts_as_passed());
        assert!(!EvidenceStatus::Failed.counts_as_passed());
        assert!(!EvidenceStatus::InfrastructureError.counts_as_passed());
    }
}
