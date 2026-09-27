//! Review and approval model.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::digest::Digest;
use crate::evidence::ProducerIdentity;
use crate::identifier::{ChangeId, GitSha, RepositoryId, ReviewFindingId, ReviewRunId};

/// A repository-relative path accepted at the review API boundary.
/// Absolute paths, parent traversal, and empty paths are rejected so a
/// finding cannot escape the checked-out repository.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReviewPath(String);

impl ReviewPath {
    pub fn new(path: impl Into<String>) -> Result<Self, ReviewPathError> {
        let path = path.into();
        if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains('\0') {
            return Err(ReviewPathError);
        }
        if path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(ReviewPathError);
        }
        Ok(Self(path))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReviewPath {
    type Error = ReviewPathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ReviewPath> for String {
    fn from(value: ReviewPath) -> Self {
        value.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("review path must be a normalized repository-relative path")]
pub struct ReviewPathError;

/// One immutable review attempt, pinned to both sides of the exact diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewRun {
    pub id: ReviewRunId,
    pub change_id: ChangeId,
    pub repository_id: RepositoryId,
    pub base_sha: GitSha,
    pub head_sha: GitSha,
    pub policy_digest: Digest,
    pub state: ReviewRunState,
    /// Formal-verification subagent outcome. Missing on legacy snapshots.
    #[serde(default)]
    pub formal_verification: Option<FormalVerificationReport>,
    pub findings: Vec<ReviewFinding>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalVerificationReport {
    pub status: FormalVerificationStatus,
    pub head_sha: GitSha,
    pub obligations: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalVerificationStatus {
    NotApplicable,
    PlanRejected,
    Unavailable,
    Unproven,
    ProvenByLeanKernel,
    CounterexampleCandidate,
    ConflictingEvidence,
}

/// Review processing status. Infrastructure failure is kept separate from
/// a completed review with no findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewRunState {
    Queued,
    Running,
    Completed,
    Inconclusive,
    InfrastructureError,
    Superseded,
}

/// A line-grounded review observation from a deterministic analyzer, graph
/// query, dependency tool, or model specialist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFinding {
    pub id: ReviewFindingId,
    pub fingerprint: String,
    pub path: ReviewPath,
    pub start_line: u32,
    pub end_line: u32,
    pub severity: FindingSeverity,
    pub category: String,
    pub title: String,
    pub explanation: String,
    pub origin: FindingOrigin,
    pub producer: ProducerIdentity,
    pub disposition: FindingDisposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingOrigin {
    DeterministicRule,
    CodeGraph,
    DependencyScanner,
    SecurityAgent,
    ModelSpecialist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingDisposition {
    #[default]
    Open,
    Accepted,
    Rejected,
    Fixed,
    Duplicate,
    Deferred,
}

/// The required-review state of a `Change`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    #[default]
    NotRequired,
    Pending,
    Satisfied,
    ChangesRequested,
    Dismissed,
}

/// The kind of approval, matched at the policy level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    /// A code-owner approval.
    CodeOwner,
    /// A team-required approval.
    Team,
    /// An individual named reviewer.
    Individual,
    /// A security / release-manager approval.
    Security,
    /// An external approver (supplier audit, regulatory, etc.).
    External,
}

/// An approval grant event. `valid_until` is the point past which the
/// grant is invalidated — typically the next head SHA change + policy TTL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGrant {
    pub id: String,
    pub change_id: ChangeId,
    pub principal: String,
    pub kind: ApprovalKind,
    pub head_sha_at_grant: GitSha,
    pub granted_at: DateTime<Utc>,
    pub valid_until: Option<DateTime<Utc>>,
    pub state: ApprovalGrantState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantState {
    Active,
    Invalidated,
    Dismissed,
    Stale,
}

/// The verdict a reviewer submitted on a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    Approved,
    ChangesRequested,
    Commented,
    Dismissed,
}
