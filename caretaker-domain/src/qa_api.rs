//! Typed request/response bodies of the QA endpoints served by
//! `caretaker-dashboard` and consumed by `caretakerctl`. They live here so
//! the server and the CLI share one definition; responses carry hashes and
//! links to images, never image bytes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identifier::{BaselineId, BranchName, ChangeId, GitSha, HumanId, QaRunId, SnapshotId};
use crate::qa::{
    A11yFinding, BaselineStatus, Blake3Hash, ChangedRegionSummary, ImageSize, QaKind, QaSummary, QaVerdict,
    SecurityFinding, TargetKey, VisualStatus,
};

/// One QA run of a change, as shown in lists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QaRunView {
    pub id: QaRunId,
    pub kind: QaKind,
    pub verdict: QaVerdict,
    /// The forge status text that was (or would be) published.
    pub description: String,
    pub summary: QaSummary,
    pub head_sha: GitSha,
    pub branch: BranchName,
    pub producer: String,
    pub producer_version: String,
    pub report_url: Option<String>,
    pub completed_at: DateTime<Utc>,
}

/// An image referenced by a report: a link (when one can be built from the
/// report URL) and the producer-manifest BLAKE3 when known.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImageRef {
    pub link: Option<String>,
    pub blake3: Option<Blake3Hash>,
}

/// Side-by-side metadata for one pending baseline candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualDiffView {
    pub baseline_id: BaselineId,
    pub snapshot_id: SnapshotId,
    pub target: TargetKey,
    pub target_label: String,
    /// `pending` or `proposed` (an agent suggested accepting it).
    pub status: BaselineStatus,
    pub proposed_by: Option<String>,
    pub proposal_reason: Option<String>,
    /// What the producer saw for this target.
    pub result: Option<VisualStatus>,
    /// BLAKE3 of the baseline in effect that the candidate would replace.
    pub baseline_blake3: Option<Blake3Hash>,
    /// BLAKE3 of the candidate screenshot.
    pub candidate_blake3: Blake3Hash,
    pub candidate_size: ImageSize,
    pub baseline_image: ImageRef,
    pub candidate_image: ImageRef,
    pub diff_image: ImageRef,
    pub changed: Option<ChangedRegionSummary>,
    pub source_run: Option<QaRunId>,
}

/// `GET /api/v1/qa/changes/{change_id}`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeQaView {
    pub change_id: ChangeId,
    /// Latest run per check kind.
    pub runs: Vec<QaRunView>,
    pub pending_diffs: Vec<VisualDiffView>,
}

/// `GET /api/v1/qa/changes/{change_id}/diffs`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingDiffsView {
    pub change_id: ChangeId,
    pub count: usize,
    pub diffs: Vec<VisualDiffView>,
}

/// `GET /api/v1/qa/changes/{change_id}/findings`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingsView {
    pub change_id: ChangeId,
    pub a11y: Vec<A11yFinding>,
    pub security: Vec<SecurityFinding>,
}

/// Body of `POST /api/v1/qa/baselines/{id}/accept|reject`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// A baseline after a decision (or lookup).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineView {
    pub id: BaselineId,
    pub target_label: String,
    pub branch: BranchName,
    pub content: Blake3Hash,
    pub status: BaselineStatus,
    pub proposed_by: Option<String>,
    pub decided_by: Option<HumanId>,
    pub decided_at: Option<DateTime<Utc>>,
    pub reason: Option<String>,
}

/// Error body for every non-2xx QA response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    /// Stable machine-readable code (`unauthenticated`, `forbidden`,
    /// `not_found`, `conflict`, `bad_request`, `internal`).
    pub error: String,
    pub detail: String,
}
