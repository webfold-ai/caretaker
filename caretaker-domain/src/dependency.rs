//! Stacked changes — the DAG that ties PRs/MRs to other PRs/MRs.

use serde::{Deserialize, Serialize};

use crate::identifier::ChangeId;

/// The semantic nature of a `Change → Change` edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    /// The upstream change's head branch is the downstream change's base branch.
    BranchBase,
    /// A semantic link: "I depend on this landing first because of API shape".
    Semantic,
    /// A build-order link: "I cannot be tested until this is merged."
    BuildOrder,
    /// A release-order link: "I follow this release in the publish sequence."
    ReleaseOrder,
    /// A migration link: "I am the migration that follows this breaking change."
    Migration,
    /// An explicit `Depends-On:` trailer in the PR/MR body.
    ExplicitTrailer,
}

/// What state the upstream change has to be in for the downstream to be
/// allowed to merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredDependencyState {
    /// The upstream change must be merged first.
    Merged,
    /// The upstream change must be in a passing candidate along with this one.
    CandidateCompatible,
    /// The upstream change must have a green evaluation against the current
    /// target branch (not necessarily merged yet).
    Passed,
}

/// A directed edge in the change graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeDependency {
    pub upstream_change_id: ChangeId,
    pub relationship: DependencyKind,
    pub required_state: RequiredDependencyState,
}
