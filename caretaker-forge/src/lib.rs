//! The `ForgeAdapter` trait + canonical event shapes.
//!
//! Every forge — GitHub, GitLab, Gitea, Forgejo, Bitbucket — is an
//! adapter that implements this trait. The lifecycle engine consumes only
//! the canonical types declared here; it does not know about a GitHub
//! `pull_request.opened` action versus a GitLab `Merge Request Hook`.
//!
//! ## Capability disclosure
//!
//! Adapters expose a `ForgeCapabilities` struct so the lifecycle engine
//! can ask "do you have merge-queue support?" without `if github { ... }`
//! branches in business logic.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::collections::BTreeMap;

use crate::error::ForgeResult;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use caretaker_domain::{BranchName, ChangeId, GitSha, ProviderKind, RepositoryId, RepositoryRef, TenantId};

pub mod error;

pub use error::ForgeError;

/// Maximum compressed source archive size accepted from a forge.
pub const MAX_REPOSITORY_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;

/// Minimum length, in bytes, of a configured webhook secret.
///
/// A webhook secret is the ONLY thing standing between the public internet
/// and the forge's event stream: whoever holds it can forge any delivery.
/// HMAC-SHA256 offers no protection against a low-entropy key, so a secret
/// shorter than this is refused outright rather than verified against.
///
/// 16 bytes is the floor GitHub itself documents for webhook secrets. Note
/// that `caretaker-emit` uses a stricter 32-byte floor for its own signing
/// path; the two are intentionally not equal, because a forge's webhook
/// secret is operator-chosen and an existing deployment must not be broken
/// by a caretaked-side policy bump. Raise this only with a migration note.
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 16;

/// Whether `secret` is long enough to be used as a webhook signing key.
///
/// Callers MUST fail closed when this returns `false` — an unset, empty, or
/// short secret is never "no enforcement", it is a refusal to verify.
pub fn webhook_secret_is_usable(secret: &str) -> bool {
    secret.len() >= MIN_WEBHOOK_SECRET_BYTES
}

/// Read a forge response body with a hard memory bound.
pub async fn read_bounded_archive(mut response: reqwest::Response) -> Result<bytes::Bytes, ForgeError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_REPOSITORY_ARCHIVE_BYTES as u64)
    {
        return Err(ForgeError::Other(
            "repository archive exceeds 128 MiB limit".to_owned(),
        ));
    }
    let mut body = bytes::BytesMut::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > MAX_REPOSITORY_ARCHIVE_BYTES {
            return Err(ForgeError::Other(
                "repository archive exceeds 128 MiB limit".to_owned(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

/// The provider-specific signature is verified by the adapter. The
/// adapter returns a verified payload and a delivery id — the daemon
/// dedupes on `(delivery_id, source.kind)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWebhook {
    pub delivery_id: Option<String>,
    pub source_kind: String,
    pub event_kind: String,
    pub received_at: DateTime<Utc>,
    pub headers: BTreeMap<String, String>,
    pub body: serde_json::Value,
}

/// A canonical, normalised event. Adapters return these; the engine
/// consumes only this surface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalisedEvent {
    pub tenant_id: TenantId,
    pub provider: ProviderKind,
    pub instance: String,
    pub delivery_id: Option<String>,
    pub observed_at: DateTime<Utc>,
    pub payload: NormalisedPayload,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum NormalisedPayload {
    /// A change has appeared on the forge (opened, or just discovered).
    ChangeOpened(ChangeOpenedEvent),
    /// A change's source revision or review-relevant metadata was updated.
    /// Carries the current snapshot needed to schedule a diff-pinned review.
    ChangeRevisionUpdated(ChangeOpenedEvent),
    /// An existing change's head SHA moved (force-push, rebase).
    HeadChanged {
        native_change_id: String,
        previous_head: GitSha,
        new_head: GitSha,
    },
    /// An existing change's base SHA moved.
    BaseChanged {
        native_change_id: String,
        previous_base: GitSha,
        new_base: GitSha,
    },
    /// Review / approval state changed on a change.
    ReviewSubmitted {
        native_change_id: String,
        reviewer: String,
        verdict: ReviewVerdict,
    },
    /// A native check / pipeline status was reported.
    CheckReported {
        native_change_id: String,
        external_id: String,
        kind: String,
        status: String,
        conclusion: Option<String>,
        details_url: Option<String>,
    },
    /// A change was merged on the forge (whether by us, by a human, or
    /// by some other automation).
    ChangeMerged {
        repository_id: RepositoryId,
        native_change_id: String,
        resulting_sha: GitSha,
    },
    /// A change was closed (declined, abandoned).
    ChangeClosed {
        repository_id: RepositoryId,
        native_change_id: String,
        reason: Option<String>,
    },
    /// A branch was deleted (signals staleness for a bot-owned branch).
    BranchDeleted { name: BranchName },
    /// Anything else — surfaced to the daemon as a no-op event but
    /// persisted for audit.
    Unknown { raw_event_kind: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeOpenedEvent {
    pub repository: RepositoryRef,
    pub native_change_id: String,
    pub title: String,
    pub body: String,
    pub source_branch: BranchName,
    pub source_head_sha: GitSha,
    pub target_branch: BranchName,
    pub base_sha: GitSha,
    pub author: String,
    pub is_fork: bool,
    pub is_draft: bool,
    pub web_url: String,
    pub labels: Vec<String>,
}

/// A review verdict in the canonical shape — provider names map to these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    Approved,
    ChangesRequested,
    Commented,
    Dismissed,
}

/// A native repository reference — the adapter owns the *pointer*, the
/// engine owns the *canonical* id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeRepositoryRef {
    pub provider: ProviderKind,
    pub instance: String,
    pub native_id: String,
    pub namespace: String,
    pub name: String,
    pub default_branch: BranchName,
    pub web_url: String,
    pub clone_url: String,
}

/// A native change reference — likewise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeChangeRef {
    pub provider: ProviderKind,
    pub instance: String,
    pub native_id: String,
    pub web_url: String,
}

/// A snapshot of a change at query time. Pulled during reconciliation and
/// during the queue's "is this still mergeable?" probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeChangeSnapshot {
    pub repository: NativeRepositoryRef,
    pub native_change_id: String,
    pub kind: String,
    pub title: String,
    pub state: String,
    pub source_branch: BranchName,
    pub source_head_sha: GitSha,
    pub target_branch: BranchName,
    pub base_sha: GitSha,
    /// Provider diff start SHA when the forge exposes one (GitLab).
    #[serde(default)]
    pub diff_start_sha: Option<GitSha>,
    pub mergeable: bool,
    pub merged: bool,
    pub web_url: String,
    pub labels: Vec<String>,
    pub assignees: Vec<String>,
    pub requested_reviewers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRef {
    pub name: BranchName,
    pub head_sha: GitSha,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateNativeChange {
    pub repository: NativeRepositoryRef,
    pub source_branch: BranchName,
    pub target_branch: BranchName,
    pub title: String,
    pub body: String,
    pub labels: Vec<String>,
    pub assignees: Vec<String>,
    pub requested_reviewers: Vec<String>,
    pub draft: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpdateNativeChange {
    pub title: Option<String>,
    pub body: Option<String>,
    pub labels_add: Vec<String>,
    pub labels_remove: Vec<String>,
    pub assignees_add: Vec<String>,
    pub assignees_remove: Vec<String>,
    pub requested_reviewers_add: Vec<String>,
    pub requested_reviewers_remove: Vec<String>,
    pub state: Option<NativeChangeState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeChangeState {
    Open,
    Closed,
    Draft,
    ReadyForReview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeFilter {
    pub state: Option<Vec<String>>,
    pub updated_since: Option<DateTime<Utc>>,
    pub author: Option<String>,
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeReview {
    pub reviewer: String,
    pub verdict: String,
    pub at_head_sha: Option<GitSha>,
    pub submitted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeCheck {
    pub external_id: String,
    pub name: String,
    pub kind: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub details_url: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeStatus {
    pub state: String,
    pub description: String,
    pub context: String,
    pub target_url: Option<String>,
}

/// Where a status is targeted — a commit SHA or a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommitOrChange {
    Commit {
        repository: NativeRepositoryRef,
        sha: GitSha,
    },
    Change(NativeChangeRef),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeCommentRef {
    pub native_id: String,
    pub web_url: String,
}

/// One finding comment pinned to a concrete diff revision. The path and line
/// are validated at the review boundary; adapters still verify provider
/// requirements before writing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeInlineReviewComment {
    pub path: caretaker_domain::ReviewPath,
    pub line: u32,
    pub base_sha: GitSha,
    pub start_sha: Option<GitSha>,
    pub head_sha: GitSha,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RebaseOutcome {
    Success { new_head_sha: GitSha },
    Conflict { message: String },
    NotSupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeRequest {
    pub method: String,
    pub expected_head_sha: GitSha,
    pub expected_base_sha: GitSha,
    pub commit_message: Option<String>,
    pub delete_source_branch: bool,
    pub squash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum MergeOutcome {
    Success { resulting_sha: GitSha },
    Conflict { message: String },
    RequiredStatusChecksMissing { checks: Vec<String> },
    ReviewsMissing { reviewers: Vec<String> },
    Forbidden { reason: String },
    TransientError { reason: String },
}

/// Disclosed capabilities. Stored as data, not encoded as branches in
/// business logic.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct ForgeCapabilities {
    pub supports_draft_changes: bool,
    pub supports_required_checks: bool,
    pub supports_merge_queue: bool,
    pub supports_rebase_api: bool,
    pub supports_auto_merge: bool,
    pub supports_codeowners: bool,
    pub supports_approval_rules: bool,
    pub supports_check_runs: bool,
    pub supports_commit_statuses: bool,
    pub supports_branch_protection_api: bool,
    pub supports_oidc_workload_identity: bool,
    pub supports_stack_metadata: bool,
    pub supports_inline_review_comments: bool,
    pub signed_native_webhook: bool,
}

/// The configuration a tenant provides for an adapter. The `ProviderKind`
/// determines which adapter is selected; the configuration here is
/// forwarded as-is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForgeAdapterConfig {
    pub tenant_id: TenantId,
    pub provider: ProviderKind,
    pub instance: String,
    pub base_url: url::Url,
    /// Opaque credential reference resolved by the secret store. Never
    /// the token itself.
    pub credential_ref: String,
    /// Optional workload-identity hint (OIDC subject for short-lived
    /// tokens).
    pub workload_identity: Option<String>,
    /// Per-tenant webhook secret reference.
    pub webhook_secret_ref: Option<String>,
    /// Maximum requests/second — adapter enforces.
    pub rate_limit_rps: Option<f32>,
    /// Optional label prefix used by this tenant.
    pub label_prefix: Option<String>,
}

/// The trait every adapter implements. The default trait method
/// `forge_kind` returns `ProviderKind::*` so the daemon can dispatch
/// without downcasting.
#[async_trait]
pub trait ForgeAdapter: Send + Sync {
    fn provider_kind(&self) -> ProviderKind;
    fn capabilities(&self) -> ForgeCapabilities;

    async fn verify_webhook(
        &self,
        headers: &http::HeaderMap,
        body: &[u8],
    ) -> Result<VerifiedWebhook, ForgeError>;

    async fn normalise(
        &self,
        tenant_id: TenantId,
        instance: &str,
        webhook: VerifiedWebhook,
    ) -> Result<Vec<NormalisedEvent>, ForgeError>;

    async fn list_repositories(&self, scope: ListingScope) -> Result<Vec<NativeRepositoryRef>, ForgeError>;

    async fn get_repository(&self, repo: NativeRepositoryRef) -> Result<NativeRepositoryRef, ForgeError>;

    async fn list_changes(
        &self,
        repo: NativeRepositoryRef,
        filter: ChangeFilter,
        cursor: Option<String>,
    ) -> Result<Vec<NativeChangeSnapshot>, ForgeError>;

    async fn get_change(&self, change: NativeChangeRef) -> Result<NativeChangeSnapshot, ForgeError>;

    /// Download an authenticated, commit-pinned source archive. The
    /// repository reference must come from an adapter API response; callers
    /// must not pass webhook clone URLs here.
    async fn repository_archive(
        &self,
        _repo: NativeRepositoryRef,
        _sha: GitSha,
    ) -> Result<bytes::Bytes, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "repository_archive",
        })
    }

    async fn create_branch(
        &self,
        repo: NativeRepositoryRef,
        branch: &BranchName,
        from: GitSha,
    ) -> Result<BranchRef, ForgeError>;

    async fn create_change(&self, input: CreateNativeChange) -> Result<NativeChangeRef, ForgeError>;

    async fn update_change(
        &self,
        change: NativeChangeRef,
        patch: UpdateNativeChange,
    ) -> Result<(), ForgeError>;

    async fn get_reviews(&self, change: NativeChangeRef) -> Result<Vec<NativeReview>, ForgeError>;

    async fn get_checks(&self, change: NativeChangeRef) -> Result<Vec<NativeCheck>, ForgeError>;

    async fn publish_status(&self, target: CommitOrChange, status: NativeStatus) -> Result<(), ForgeError>;

    async fn comment(&self, change: NativeChangeRef, body: String) -> Result<NativeCommentRef, ForgeError>;

    async fn inline_review_comment(
        &self,
        _change: NativeChangeRef,
        _comment: NativeInlineReviewComment,
    ) -> Result<NativeCommentRef, ForgeError> {
        Err(ForgeError::Unsupported {
            capability: "inline_review_comment",
        })
    }

    async fn rebase(&self, change: NativeChangeRef) -> Result<RebaseOutcome, ForgeError>;

    async fn merge(&self, change: NativeChangeRef, request: MergeRequest)
        -> Result<MergeOutcome, ForgeError>;

    /// Resolve the current head SHA of a repository's default branch.
    ///
    /// Default: not implemented by this adapter.
    async fn branch_head_sha(&self, repo: &NativeRepositoryRef) -> ForgeResult<GitSha> {
        let _ = repo;
        Err(ForgeError::Unsupported {
            capability: "branch_head_sha",
        })
    }

    /// Fetch a file at the head of the repository's default branch.
    /// `Ok(None)` when the file does not exist.
    ///
    /// Default: not implemented by this adapter.
    async fn get_file(&self, repo: &NativeRepositoryRef, path: &str) -> ForgeResult<Option<String>> {
        let _ = (repo, path);
        Err(ForgeError::Unsupported {
            capability: "get_file",
        })
    }

    /// Create or update a file on a branch with a single-file commit.
    ///
    /// Default: not implemented by this adapter.
    async fn put_file(
        &self,
        repo: &NativeRepositoryRef,
        branch: &BranchName,
        path: &str,
        message: &str,
        content: &str,
    ) -> ForgeResult<()> {
        let _ = (repo, branch, path, message, content);
        Err(ForgeError::Unsupported {
            capability: "put_file",
        })
    }

    /// Create or update a branch protection ruleset by name. The payload
    /// is provider-shaped (the caller owns the schema).
    ///
    /// Default: not implemented by this adapter.
    async fn upsert_branch_ruleset(
        &self,
        repo: &NativeRepositoryRef,
        ruleset: &BranchRuleset,
    ) -> ForgeResult<RulesetRef> {
        let _ = (repo, ruleset);
        Err(ForgeError::Unsupported {
            capability: "branch_ruleset",
        })
    }

    /// Fetch a branch protection ruleset by name; `Ok(None)` when absent.
    ///
    /// Default: not implemented by this adapter.
    async fn get_branch_ruleset(
        &self,
        repo: &NativeRepositoryRef,
        name: &str,
    ) -> ForgeResult<Option<serde_json::Value>> {
        let _ = (repo, name);
        Err(ForgeError::Unsupported {
            capability: "branch_ruleset",
        })
    }
}

/// A provider-shaped branch ruleset to upsert by name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BranchRuleset {
    pub name: String,
    pub payload: serde_json::Value,
}

/// Result of upserting a branch ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetRef {
    pub native_id: String,
    pub name: String,
    pub created: bool,
}

/// A scope filter for `list_repositories`. The daemon starts wide
/// (organisation / group) and narrows per tenant policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "scope_kind", rename_all = "snake_case")]
pub enum ListingScope {
    Organisation {
        slug: String,
    },
    Group {
        id: String,
    },
    User {
        handle: String,
    },
    Namespace {
        namespace_kind: NamespaceKind,
        slug: String,
    },
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceKind {
    Organisation,
    Group,
    User,
}

/// The registration table that maps `ProviderKind` → concrete adapter.
pub trait ForgeRegistry: Send + Sync {
    fn for_kind(&self, kind: ProviderKind) -> Option<&dyn ForgeAdapter>;
    fn all(&self) -> Vec<&dyn ForgeAdapter>;
}

/// A `Change` flowing through the lifecycle engine carries the canonical
/// id; adapters extend with their own metadata without re-deriving the id.
pub trait NativeBindingExt {
    fn change_id(&self) -> ChangeId;
    fn repository_id(&self) -> RepositoryId;
}
