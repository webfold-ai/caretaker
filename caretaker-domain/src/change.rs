//! Compatibility facade over the canonical change aggregate.
pub use workfold::change::{
    Change, ChangeKind, ChangeMetadata, ChangeOrigin, MergeState, NativeChangeRef, ProviderRef,
    RepositoryRef, SourceRevision, TargetRevision,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge_kind::ProviderKind;
    use crate::identifier::{BranchName, ChangeId, GitSha, PlanId, RepositoryId, TenantId};
    use crate::lifecycle::LifecycleState;
    use crate::policy::PolicyState;
    use crate::review::ReviewState;
    use chrono::Utc;
    use std::collections::BTreeSet;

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

    #[test]
    fn shared_change_preserves_profile_metadata_and_wire_round_trip() {
        let mut canonical: workfold::change::Change = make_fake();
        canonical.metadata.profile_id = Some(crate::evaluation::ProfileId::new("rust-standard"));
        let encoded = serde_json::to_value(&canonical).unwrap();
        assert_eq!(encoded["metadata"]["profile_id"], "rust-standard");
        let restored: Change = serde_json::from_value(encoded).unwrap();
        assert_eq!(restored, canonical);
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
