//! `QueueState` and `MergeState`: the merge-candidate engine's truth.

use serde::{Deserialize, Serialize};

/// The merge-candidate queue state. Multiple changes per repo can be
/// `Eligible` simultaneously — only one is `CandidateBuilding` at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QueueState {
    #[default]
    NotQueued,
    Blocked,
    Eligible,
    Queued,
    CandidateBuilding,
    CandidatePassed,
    MergeAuthorized,
    Merging,
    MergeFailed,
}

/// The chosen merge method. Pinned per-repo; never re-decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMethod {
    Merge,
    Squash,
    Rebase,
    FastForward,
}

impl MergeMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
            Self::Rebase => "rebase",
            Self::FastForward => "fast_forward",
        }
    }
}
