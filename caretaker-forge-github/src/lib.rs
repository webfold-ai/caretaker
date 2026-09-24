//! GitHub adapter — Phase-1 **skeleton**.
//!
//! This adapter covers the surface that the `ForgeAdapter` trait
//! requires. The native API specifics (real REST/GraphQL calls, the
//! `X-Hub-Signature-256` HMAC, the `installation` token rotation) ship in
//! Phase 2; the trait here is exercised by Gitea/Forgejo in Phase 1.
//!
//! The skeleton's job is to make sure that "Add GitHub later" is a wire
//! task, not an architecture task — `caretaker-forge-github` will fill in
//! the bodies without changing the trait's shape.
//!
//! Capability disclosure:
//!
//! | Capability             | GitHub (Phase-1 disclosure) |
//! |------------------------|-----------------------------|
//! | `supports_draft_changes`         | true (`draft: true`) |
//! | `supports_required_checks`        | true (rulesets) |
//! | `supports_merge_queue`            | true (merge_queue API) |
//! | `supports_rebase_api`             | true (`/pulls/{id}/update-branch`) |
//! | `supports_auto_merge`             | true (`auto_merge` GraphQL field) |
//! | `supports_codeowners`             | true |
//! | `supports_approval_rules`         | true (rulesets) |
//! | `supports_check_runs`             | true |
//! | `supports_commit_statuses`        | true (legacy) |
//! | `supports_branch_protection_api`  | true |
//! | `supports_oidc_workload_identity` | true |
//! | `supports_stack_metadata`         | false (no native stack UI) |
//! | `signed_native_webhook`           | true (`X-Hub-Signature-256`) |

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
pub struct GitHubAdapter;

/// Phase-2 dispatching; in this slice, every method returns
/// `ForgeError::Unsupported` so we don't accidentally merge against
/// a GitHub PR without reviewing the wiring first.
impl GitHubAdapter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl ForgeAdapter for GitHubAdapter {
    fn provider_kind(&self) -> ProviderKind {
        ProviderKind::Github
    }

    fn capabilities(&self) -> ForgeCapabilities {
        ForgeCapabilities {
            supports_draft_changes: true,
            supports_required_checks: true,
            supports_merge_queue: true,
            supports_rebase_api: true,
            supports_auto_merge: true,
            supports_codeowners: true,
            supports_approval_rules: true,
            supports_check_runs: true,
            supports_commit_statuses: true,
            supports_branch_protection_api: true,
            supports_oidc_workload_identity: true,
            supports_stack_metadata: false,
            signed_native_webhook: true,
        }
    }

    async fn verify_webhook(&self, headers: &HeaderMap, _body: &[u8]) -> Result<VerifiedWebhook, ForgeError> {
        let _ = headers
            .get("X-GitHub-Event")
            .ok_or_else(|| ForgeError::MissingHeader("X-GitHub-Event".to_owned()))?;
        let _ = headers
            .get("X-Hub-Signature-256")
            .ok_or_else(|| ForgeError::MissingHeader("X-Hub-Signature-256".to_owned()))?;
        // Phase-2: HMAC-SHA256 with the shared secret bound to
        // `credential_ref`. Skeleton refuses now to prevent acceptance
        // without verification.
        Err(ForgeError::Unsupported {
            capability: "github-webhook-verification",
        })
    }

    async fn normalise(
        &self,
        _tenant: TenantId,
        _instance: &str,
        _webhook: VerifiedWebhook,
    ) -> Result<Vec<NormalisedEvent>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-normalise",
        })
    }

    async fn list_repositories(&self, _scope: ListingScope) -> Result<Vec<NativeRepositoryRef>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-list-repositories",
        })
    }

    async fn get_repository(&self, _repo: NativeRepositoryRef) -> Result<NativeRepositoryRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-get-repository",
        })
    }

    async fn list_changes(
        &self,
        _repo: NativeRepositoryRef,
        _filter: ChangeFilter,
        _cursor: Option<String>,
    ) -> Result<Vec<NativeChangeSnapshot>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-list-changes",
        })
    }

    async fn get_change(&self, _change: NativeChangeRef) -> Result<NativeChangeSnapshot, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-get-change",
        })
    }

    async fn create_branch(
        &self,
        _repo: NativeRepositoryRef,
        _branch: &BranchName,
        _from: GitSha,
    ) -> Result<BranchRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-create-branch",
        })
    }

    async fn create_change(&self, _input: CreateNativeChange) -> Result<NativeChangeRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-create-change",
        })
    }

    async fn update_change(
        &self,
        _change: NativeChangeRef,
        _patch: UpdateNativeChange,
    ) -> Result<(), ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-update-change",
        })
    }

    async fn get_reviews(&self, _change: NativeChangeRef) -> Result<Vec<NativeReview>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-get-reviews",
        })
    }

    async fn get_checks(
        &self,
        _change: NativeChangeRef,
    ) -> Result<Vec<caretaker_forge::NativeCheck>, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-get-checks",
        })
    }

    async fn publish_status(&self, _target: CommitOrChange, _status: NativeStatus) -> Result<(), ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-publish-status",
        })
    }

    async fn comment(&self, _change: NativeChangeRef, _body: String) -> Result<NativeCommentRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-comment",
        })
    }

    async fn rebase(&self, _change: NativeChangeRef) -> Result<RebaseOutcome, ForgeError> {
        Ok(RebaseOutcome::NotSupported)
    }

    async fn merge(
        &self,
        _change: NativeChangeRef,
        _request: MergeRequest,
    ) -> Result<caretaker_forge::MergeOutcome, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "github-merge",
        })
    }
}
