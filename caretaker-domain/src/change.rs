//! The canonical `Change` aggregate.
//!
//! This is *the* primary object the service owns. Everything else — PRs,
//! MRs, branch protection rules, automerge status — is either a projection
//! of this object or a recorded fact about it.
//!
//! ## Mutable vs immutable
//!
//! See `docs/architecture.md#what-a-change-is`. The immutable fields are:
//! canonical repository id, patch id, source policy digest, source profile
//! digest. The mutable-bindings are: native change id (rebound on
//! recreation), labels (additive), and `revision` (monotonic counter).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::dependency::ChangeDependency;
use crate::digest::Digest;
use crate::forge_kind::ProviderKind;
use crate::identifier::{BranchName, ChangeId, GitSha, RepositoryId, TenantId};
use crate::lifecycle::LifecycleState;
use crate::policy::PolicyState;
use crate::queue::{MergeMethod, QueueState};
use crate::review::ReviewState;

/// Why a `Change` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// A maintenance PR created by the service (dependency bump,
    /// toolchain update, security remediation).
    MaintenanceDependencyUpdate,
    /// A `release-plz` / `cargo-release`-style release PR that bumps
    /// versions and tags.
    ReleaseBump,
    /// A bot-authored PR for *standardisation* — adding `rust-toolchain.toml`,
    /// `deny.toml`, `CODEOWNERS`, etc. (Phase 3 capability.)
    Standardisation,
    /// A change submitted by a human but routed through the lifecycle
    /// engine (e.g., a developer workflow PR lifted into the queue).
    HumanAuthored,
    /// Anything we did not anticipate — see `metadata.rationale`.
    AdHoc,
}

/// The originator of a `Change`. Pin it at creation time; it does not
/// change across the lifetime of the aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOrigin {
    MaintenanceBot,
    SecurityBot,
    ReleaseBot,
    StandardisationBot,
    Human,
    AgentProposal,
}

/// A pointer to a forge-side identifier that *binds* to this aggregate.
/// The native id can be replaced (e.g., if a PR is recreated on a fresh
/// branch after a force-push) — see the `HeadChanged` event for the
/// semantic transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeChangeRef {
    pub provider: ProviderKind,
    pub instance: String,
    pub native_id: String,
    pub web_url: String,
}

/// A forge-side repository reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryRef {
    pub id: RepositoryId,
    pub provider: ProviderKind,
    /// Configured forge instance / webhook installation key.
    pub instance: String,
    /// Provider-native repository locator (owner/name or project path).
    /// Adapters treat this as an identifier and encode it before requests.
    pub native_id: String,
    pub canonical_uri: String,
    pub default_branch: BranchName,
}

/// A pointer to the forge instance — which `ProviderKind`, which instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRef {
    pub kind: ProviderKind,
    pub instance: String,
}

/// The source side of a change — branch + head SHA. `is_fork` matters for
/// provenance and CI trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRevision {
    pub branch: BranchName,
    pub head_sha: GitSha,
    pub is_fork: bool,
    pub trusted: bool,
}

/// The target side of a change — base SHA observed *at this evaluation*.
/// The base SHA advances continuously; each move invalidates prior
/// candidate merge results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRevision {
    pub branch: BranchName,
    pub base_sha: GitSha,
}

/// The merge-side state. Combines the choice of merge method with the
/// outcome of the most recent merge attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeState {
    pub state: QueueState,
    pub method: MergeMethod,
    pub candidate_sha: Option<GitSha>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

impl Default for MergeState {
    fn default() -> Self {
        Self {
            state: QueueState::NotQueued,
            method: MergeMethod::Squash,
            candidate_sha: None,
            last_attempt_at: None,
            last_error: None,
        }
    }
}

/// Free-form metadata that does not warrant its own domain enum.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChangeMetadata {
    pub plan_id: Option<crate::identifier::PlanId>,
    pub policy_revision: Option<Digest>,
    pub profile_id: Option<crate::evaluation::ProfileId>,
    pub rationale: Option<String>,
    pub base_sha_at_open: Option<GitSha>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub id: ChangeId,
    pub tenant_id: TenantId,

    pub repository: RepositoryRef,
    pub provider: ProviderRef,

    pub native: NativeChangeRef,
    pub kind: ChangeKind,
    pub origin: ChangeOrigin,

    pub source: SourceRevision,
    pub target: TargetRevision,

    pub author_principal: String,
    pub lifecycle: LifecycleState,

    pub merge: MergeState,
    pub review: ReviewState,
    pub policy: PolicyState,

    pub dependencies: Vec<ChangeDependency>,
    pub labels: BTreeSet<String>,
    pub metadata: ChangeMetadata,

    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub revision: u64,
}

impl Change {
    pub fn is_open(&self) -> bool {
        matches!(self.lifecycle, LifecycleState::Open)
    }

    pub fn is_maintenance(&self) -> bool {
        matches!(
            self.origin,
            ChangeOrigin::MaintenanceBot | ChangeOrigin::SecurityBot
        )
    }

    pub fn is_ready_for_merge(&self) -> bool {
        matches!(self.merge.state, QueueState::MergeAuthorized)
            && matches!(self.review, ReviewState::Satisfied | ReviewState::NotRequired)
            && matches!(
                self.policy.decision,
                crate::policy::PolicyDecision::Allow | crate::policy::PolicyDecision::ExceptionGranted
            )
    }

    pub fn label(&mut self, label: impl Into<String>) {
        self.labels.insert(label.into());
        self.touch();
    }

    pub fn unlabel(&mut self, label: &str) {
        if self.labels.remove(label) {
            self.touch();
        }
    }

    pub fn touch(&mut self) {
        self.updated_at = Utc::now();
        self.revision = self.revision.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identifier::PlanId;

    #[test]
    fn labels_are_idempotent() {
        let mut c = make_fake();
        c.label("dependencies");
        c.label("dependencies");
        c.label("risk-low");
        assert_eq!(c.labels.len(), 2);
    }

    #[test]
    fn touch_increments_revision() {
        let mut c = make_fake();
        let r = c.revision;
        c.touch();
        assert!(c.revision > r);
    }

    fn make_fake() -> Change {
        Change {
            id: ChangeId::generate(),
            tenant_id: TenantId::generate(),
            repository: RepositoryRef {
                id: RepositoryId::generate(),
                provider: ProviderKind::Gitea,
                instance: "https://gitea.example".to_owned(),
                native_id: "platform/telemetry-agent".to_owned(),
                canonical_uri: "git+https://gitea.example/platform/telemetry-agent.git".to_owned(),
                default_branch: BranchName::new("main"),
            },
            provider: ProviderRef {
                kind: ProviderKind::Gitea,
                instance: "https://gitea.example".to_owned(),
            },
            native: NativeChangeRef {
                provider: ProviderKind::Gitea,
                instance: "https://gitea.example".to_owned(),
                native_id: "1842".to_owned(),
                web_url: "https://gitea.example/platform/telemetry-agent/-/merge_requests/1842".to_owned(),
            },
            kind: ChangeKind::MaintenanceDependencyUpdate,
            origin: ChangeOrigin::MaintenanceBot,
            source: SourceRevision {
                branch: BranchName::new("maint/cargo/serde-1.0.220"),
                head_sha: GitSha::new("4fe2b0c"),
                is_fork: false,
                trusted: true,
            },
            target: TargetRevision {
                branch: BranchName::new("main"),
                base_sha: GitSha::new("3c5e8ca"),
            },
            author_principal: "service://maintenance-planner".to_owned(),
            lifecycle: LifecycleState::Open,
            merge: MergeState::default(),
            review: ReviewState::Pending,
            policy: PolicyState::default(),
            dependencies: Vec::new(),
            labels: BTreeSet::new(),
            metadata: ChangeMetadata {
                plan_id: Some(PlanId::generate()),
                ..Default::default()
            },
            created_at: Utc::now(),
            updated_at: Utc::now(),
            revision: 0,
        }
    }
}
