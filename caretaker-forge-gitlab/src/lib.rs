//! GitLab adapter — Phase-1 **skeleton**.
//!
//! Capability disclosure:
//!
//! | Capability                       | GitLab (Phase-1 disclosure) |
//! |----------------------------------|------------------------------|
//! | `supports_draft_changes`         | false (work-in-progress flag exists via WIP:) |
//! | `supports_required_checks`       | true (pipeline + protected-branches) |
//! | `supports_merge_queue`           | true (merge trains) |
//! | `supports_rebase_api`            | true (`/rebase` MR button) |
//! | `supports_auto_merge`            | true (`merge_when_pipeline_succeeds`) |
//! | `supports_codeowners`            | true (CODEOWNERS) |
//! | `supports_approval_rules`        | true (`approval_rules`) |
//! | `supports_check_runs`            | true (pipeline jobs) |
//! | `supports_commit_statuses`       | true (external status API) |
//! | `supports_branch_protection_api` | true |
//! | `supports_oidc_workload_identity`| false |
//! | `supports_stack_metadata`        | false |
//! | `signed_native_webhook`          | true (X-Gitlab-Token + optional signed payload) |

#![forbid(unsafe_code)]

use async_trait::async_trait;
use http::HeaderMap;

use caretaker_domain::{BranchName, GitSha, ProviderKind, TenantId};
use caretaker_forge::{
    BranchRef, ChangeFilter, CommitOrChange, CreateNativeChange, ForgeAdapter, ForgeCapabilities, ForgeError,
    ListingScope, MergeRequest, NativeChangeRef, NativeChangeSnapshot, NativeCommentRef, NativeRepositoryRef,
    NativeReview, NativeStatus, NormalisedEvent, RebaseOutcome, UpdateNativeChange, VerifiedWebhook,
};

#[derive(Debug, Default, Clone)]
pub struct GitLabAdapter;

impl GitLabAdapter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl ForgeAdapter for GitLabAdapter {
    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::Gitlab
    }

    fn capabilities(&self) -> ForgeCapabilities {
        ForgeCapabilities {
            supports_draft_changes: false,
            supports_required_checks: true,
            supports_merge_queue: true,
            supports_rebase_api: true,
            supports_auto_merge: true,
            supports_codeowners: true,
            supports_approval_rules: true,
            supports_check_runs: true,
            supports_commit_statuses: true,
            supports_branch_protection_api: true,
            supports_oidc_workload_identity: false,
            supports_stack_metadata: false,
            signed_native_webhook: true,
        }
    }

    async fn verify_webhook(
        &self,
        _headers: &HeaderMap,
        _body: &[u8],
    ) -> Result<VerifiedWebhook, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-webhook-verification",
        })
    }

    async fn normalise(
        &self,
        _tenant: TenantId,
        _instance: &str,
        _webhook: VerifiedWebhook,
    ) -> Result<Vec<NormalisedEvent>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-normalise",
        })
    }

    async fn list_repositories(&self, _scope: ListingScope) -> Result<Vec<NativeRepositoryRef>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-list-repositories",
        })
    }

    async fn get_repository(&self, _repo: NativeRepositoryRef) -> Result<NativeRepositoryRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-get-repository",
        })
    }

    async fn list_changes(
        &self,
        _repo: NativeRepositoryRef,
        _filter: ChangeFilter,
        _cursor: Option<String>,
    ) -> Result<Vec<NativeChangeSnapshot>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-list-changes",
        })
    }

    async fn get_change(&self, _change: NativeChangeRef) -> Result<NativeChangeSnapshot, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-get-change",
        })
    }

    async fn create_branch(
        &self,
        _repo: NativeRepositoryRef,
        _branch: &BranchName,
        _from: GitSha,
    ) -> Result<BranchRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-create-branch",
        })
    }

    async fn create_change(&self, _input: CreateNativeChange) -> Result<NativeChangeRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-create-change",
        })
    }

    async fn update_change(
        &self,
        _change: NativeChangeRef,
        _patch: UpdateNativeChange,
    ) -> Result<(), ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-update-change",
        })
    }

    async fn get_reviews(&self, _change: NativeChangeRef) -> Result<Vec<NativeReview>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-get-reviews",
        })
    }

    async fn get_checks(
        &self,
        _change: NativeChangeRef,
    ) -> Result<Vec<caretaker_forge::NativeCheck>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-get-checks",
        })
    }

    async fn publish_status(&self, _target: CommitOrChange, _status: NativeStatus) -> Result<(), ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-publish-status",
        })
    }

    async fn comment(&self, _change: NativeChangeRef, _body: String) -> Result<NativeCommentRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-comment",
        })
    }

    async fn rebase(&self, _change: NativeChangeRef) -> Result<RebaseOutcome, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-rebase",
        })
    }

    async fn merge(
        &self,
        _change: NativeChangeRef,
        _request: MergeRequest,
    ) -> Result<caretaker_forge::MergeOutcome, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "gitlab-merge",
        })
    }
}
