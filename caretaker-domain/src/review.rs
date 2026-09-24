//! Review and approval model.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identifier::{ChangeId, GitSha};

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
