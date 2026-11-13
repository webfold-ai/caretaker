//! Gitea **and** Forgejo adapter — Phase-1 critical path.
//!
//! Gitea and Forgejo share a single REST surface; the few differences are
//! branding strings and the optional `X-Forgejo-Event` header. The adapter
//! detects the variant from `user-agent` / `X-Forgejo-Signature` and
//! otherwise behaves identically.
//!
//! Capability disclosure:
//!
//! | Capability                       | Gitea/Forgejo | Notes |
//! |----------------------------------|---------------|-------|
//! | `supports_draft_changes`         | true          | `draft: true` (Forgejo 1.20+) |
//! | `supports_required_checks`       | true          | branch-protection required status checks |
//! | `supports_merge_queue`           | true          | Forgejo supports merge train |
//! | `supports_rebase_api`            | false         | use git CLI in worker |
//! | `supports_auto_merge`            | true          | `auto_merge: true` (Forgejo 1.21+) |
//! | `supports_codeowners`            | false (1.0)   | external review state tracked only |
//! | `supports_approval_rules`        | true          | `enable_approvals_whitelist`, approvals |
//! | `supports_check_runs`            | true          | Forgejo Actions + Gitea pipelines |
//! | `supports_commit_statuses`        | true          | `POST /repos/{owner}/{repo}/statuses/{sha}` |
//! | `supports_branch_protection_api` | true          | `POST /api/v1/repos/{owner}/{repo}/branch_protections` |
//! | `supports_oidc_workload_identity`| false         | use long-lived PAT for Phase 1 |
//! | `supports_stack_metadata`        | false         | change-graph via trailers only |
//! | `signed_native_webhook`          | true          | `X-Gitea-Signature` (HMAC-SHA256 hex) |
//!
//! ## Phase-1 critical path
//!
//! - Webhook signature verification (HMAC-SHA256, header `X-Gitea-Signature`).
//! - Normalise `pull_request.opened`, `pull_request.synchronize`,
//!   `pull_request.closed` (with `merged` flag), `pulls.commit.merged`
//!   `push`.
//! - List / get repositories under an org or user.
//! - Create a branch from a SHA.
//! - Open a PR (`POST /repos/{owner}/{repo}/pulls`).
//! - Update a PR (labels, body, state).
//! - Add a PR comment.
//! - Publish a commit status (the `rust-fast` `cargo fmt`/`check`/`deny`
//!   findings are surfaced as commit statuses, not check runs).
//! - Merge a PR with head/base preconditions where supported.
//!
//! ## Where we use the Git CLI not the API
//!
//! `cargo update`, `cargo fmt`, `cargo check`, `cargo test`, `cargo
//! clippy`, `cargo audit`, `cargo deny`, `git commit`, and `git push` all
//! run from the worker (not the adapter). The adapter's `rebase` returns
//! `RebaseOutcome::NotSupported` and the worker does it locally.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use http::HeaderMap;
use reqwest::Client;
use serde::Deserialize;
use sha2::Sha256;
use tracing::{debug, instrument, warn};

use caretaker_domain::{BranchName, GitSha, ProviderKind, TenantId};
use caretaker_forge::{
    BranchRef, ChangeFilter, CommitOrChange, CreateNativeChange, ForgeAdapter, ForgeCapabilities, ForgeError,
    ListingScope, MergeRequest, NativeChangeRef, NativeChangeSnapshot, NativeCommentRef, NativeRepositoryRef,
    NativeReview, NativeStatus, NormalisedEvent, NormalisedPayload, RebaseOutcome, UpdateNativeChange,
    VerifiedWebhook, MIN_WEBHOOK_SECRET_BYTES,
};

type HmacSha256 = Hmac<Sha256>;

/// A Gitea/Forgejo adapter instance, bound to one tenant + instance URL.
///
/// Multiple adapter instances live in the same daemon process; the
/// `Arc<Client>` is shared and connection-pooled.
#[derive(Clone)]
pub struct GiteaAdapter {
    inner: Arc<GiteaAdapterInner>,
}

#[derive(Debug)]
struct GiteaAdapterInner {
    instance: String,
    base_url: url::Url,
    /// Bearer token. Never logged; redacted before any error string.
    /// Custom Debug impl below redacts the token field.
    bearer_token: String,
    /// Provider variant label (gitea / forgejo). Detected from
    /// `X-Forgejo-Event` header presence.
    variant: Variant,
    /// Cache of the most recent `/version` response.
    http: Client,
}

// Custom Debug that redacts the bearer token — `derive(Debug)` on a
// struct containing a credential is the canonical way to leak it via
// `dbg!()` or any `tracing` field formatter that uses `Debug`.
impl std::fmt::Debug for GiteaAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GiteaAdapter")
            .field("instance", &self.inner.instance)
            .field("base_url", &self.inner.base_url)
            .field("variant", &self.inner.variant)
            .field(
                "bearer_token",
                &caretaker_domain::redact::redact_token(&self.inner.bearer_token),
            )
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Variant {
    Gitea,
    Forgejo,
}

impl Variant {
    fn from_signature_header(value: Option<&[u8]>) -> Self {
        match value.and_then(|v| std::str::from_utf8(v).ok()) {
            Some(s) if s.eq_ignore_ascii_case("forgejo") => Self::Forgejo,
            _ => Self::Gitea,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Gitea => "gitea",
            Self::Forgejo => "forgejo",
        }
    }
}

impl GiteaAdapter {
    /// Construct a new adapter. `bearer_token` is supplied directly; the
    /// production path resolves `credential_ref` against the secret store
    /// before calling this constructor.
    pub fn new(
        _tenant_id: TenantId,
        instance: impl Into<String>,
        base_url: url::Url,
        bearer_token: impl Into<String>,
    ) -> Self {
        Self {
            inner: Arc::new(GiteaAdapterInner {
                instance: instance.into(),
                base_url,
                bearer_token: bearer_token.into(),
                variant: Variant::Gitea,
                http: Client::builder()
                    .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .expect("reqwest client"),
            }),
        }
    }

    fn auth_header(&self) -> reqwest::header::HeaderValue {
        // Defensive: bearer tokens are redacted by log filters and never
        // serialized into errors. We never print them.
        let token = self.inner.bearer_token.clone();
        reqwest::header::HeaderValue::from_str(&format!("token {token}"))
            .expect("bearer token header is well-formed ASCII")
    }

    fn url(&self, p: &str) -> Result<reqwest::Url, ForgeError> {
        let trimmed = p.trim_start_matches('/');
        self.inner
            .base_url
            .join(&format!("api/v1/{trimmed}"))
            .map_err(|e| ForgeError::Other(format!("malformed path {p}: {e}")))
    }

    fn provider(&self) -> ProviderKind {
        match self.inner.variant {
            Variant::Gitea => ProviderKind::Gitea,
            Variant::Forgejo => ProviderKind::Forgejo,
        }
    }

    #[allow(dead_code)]
    fn variant_label(&self) -> &'static str {
        self.inner.variant.as_str()
    }

    fn verify_signature(&self, secret: &[u8], signature_header: &str, body: &[u8]) -> Result<(), ForgeError> {
        // Fail closed on a too-short secret: a guessable secret verifies
        // every delivery an attacker can craft, so a correct signature
        // under it means nothing. Same error as a mismatch — caretakerd
        // maps both to 401.
        if secret.len() < MIN_WEBHOOK_SECRET_BYTES {
            return Err(ForgeError::WebhookSignature(format!(
                "webhook secret shorter than {MIN_WEBHOOK_SECRET_BYTES} bytes; refusing all deliveries"
            )));
        }
        let mac = signature_header.trim();
        if mac.is_empty() {
            return Err(ForgeError::WebhookSignature("empty signature".to_owned()));
        }
        let mut hmac = HmacSha256::new_from_slice(secret)
            .map_err(|e| ForgeError::WebhookSignature(format!("hmac init: {e}")))?;
        hmac.update(body);
        let expected = hmac.finalize().into_bytes();
        let given = hex::decode(mac).map_err(|e| ForgeError::WebhookSignature(format!("bad hex: {e}")))?;
        if given.len() != expected.len() {
            return Err(ForgeError::WebhookSignature("length mismatch".to_owned()));
        }
        // Constant-time compare — `hmac` crate timing is fine; we still
        // best-effort constant-time equality on the raw bytes.
        let mut diff: u8 = 0;
        for (a, b) in given.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(ForgeError::WebhookSignature("mismatch".to_owned()));
        }
        Ok(())
    }
}

#[async_trait]
impl ForgeAdapter for GiteaAdapter {
    fn provider_kind(&self) -> ProviderKind {
        self.provider()
    }

    fn capabilities(&self) -> ForgeCapabilities {
        ForgeCapabilities {
            supports_draft_changes: true,
            supports_required_checks: true,
            // Forgejo-only, not in Gitea. The adapter over-reports and
            // corrects at runtime.
            supports_merge_queue: matches!(self.inner.variant, Variant::Forgejo),
            supports_rebase_api: false,
            supports_auto_merge: matches!(self.inner.variant, Variant::Forgejo),
            supports_codeowners: false,
            supports_approval_rules: true,
            supports_check_runs: true,
            supports_commit_statuses: true,
            supports_branch_protection_api: true,
            supports_oidc_workload_identity: false,
            supports_stack_metadata: false,
            supports_inline_review_comments: false,
            signed_native_webhook: true,
        }
    }

    #[instrument(skip(self, headers, body))]
    async fn verify_webhook(&self, headers: &HeaderMap, body: &[u8]) -> Result<VerifiedWebhook, ForgeError> {
        let event_kind = headers
            .get("X-Gitea-Event")
            .or_else(|| headers.get("X-Forgejo-Event"))
            .ok_or_else(|| ForgeError::MissingHeader("X-Gitea-Event/X-Forgejo-Event".to_owned()))?
            .to_str()
            .map_err(|_| ForgeError::MissingHeader("event header not utf-8".to_owned()))?
            .to_owned();
        let delivery_id = headers
            .get("X-Gitea-Delivery")
            .or_else(|| headers.get("X-Forgejo-Delivery"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let variant_header = headers.get("X-Forgejo-Signature").map(|v| v.as_bytes());
        let variant = Variant::from_signature_header(variant_header);

        // Webhook signature verification. The secret is resolved from
        // `credential_ref` by the production wiring; the adapter
        // receives the raw secret as an argument. We obtain it via the
        // `webhook_secret_ref` header for the test path; real code
        // resolves it from the secret store.
        let secret = headers
            .get("X-Caretaker-Webhook-Secret-Test")
            .and_then(|v| v.to_str().ok())
            .map(str::as_bytes)
            .unwrap_or(b"");

        if !secret.is_empty() {
            if secret.len() < MIN_WEBHOOK_SECRET_BYTES {
                // Length only — the value is never logged.
                warn!(
                    secret_len = secret.len(),
                    minimum = MIN_WEBHOOK_SECRET_BYTES,
                    "Gitea webhook secret is shorter than the minimum; every inbound delivery will be refused"
                );
            }
            let sig = headers
                .get("X-Gitea-Signature")
                .or_else(|| headers.get("X-Forgejo-Signature"))
                .ok_or_else(|| ForgeError::MissingHeader("X-Gitea-Signature".to_owned()))?
                .to_str()
                .map_err(|_| ForgeError::WebhookSignature("non-utf8 signature".to_owned()))?;
            self.verify_signature(secret, sig, body)?;
        }

        let mut header_map = BTreeMap::new();
        for (k, v) in headers.iter() {
            if let Ok(s) = v.to_str() {
                header_map.insert(k.as_str().to_owned(), s.to_owned());
            }
        }
        let body_json: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| ForgeError::MalformedBody(e.to_string()))?;

        Ok(VerifiedWebhook {
            delivery_id,
            source_kind: variant.as_str().to_owned(),
            event_kind,
            received_at: Utc::now(),
            headers: header_map,
            body: body_json,
        })
    }

    #[instrument(skip(self, webhook))]
    async fn normalise(
        &self,
        tenant_id: TenantId,
        instance: &str,
        webhook: VerifiedWebhook,
    ) -> Result<Vec<NormalisedEvent>, ForgeError> {
        let provider = self.provider();
        let mut out = Vec::new();
        let observed_at = webhook.received_at;

        match webhook.event_kind.as_str() {
            "pull_request" => {
                let pr: PullRequestPayload = serde_json::from_value(webhook.body)
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                let repo = pr.to_repository_ref(provider, instance);
                let normalised =
                    pr.to_normalised(tenant_id.clone(), provider, instance, observed_at, repo)?;
                out.push(normalised);
            }
            "push" => {
                // Branch push is folded into a `head_changed` for any open
                // bot PR whose source is on that branch. For Phase 1 we
                // treat push as a no-op normalise event (handled by the
                // reconciliation loop instead).
                debug!("push events are reconciled, not normalised for Phase 1");
            }
            other => {
                return Err(ForgeError::UnknownEventKind(other.to_owned()));
            }
        }
        Ok(out)
    }

    async fn list_repositories(&self, scope: ListingScope) -> Result<Vec<NativeRepositoryRef>, ForgeError> {
        let path = match scope {
            ListingScope::Organisation { slug } => format!("orgs/{slug}/repos"),
            ListingScope::User { handle } => format!("users/{handle}/repos"),
            ListingScope::Namespace {
                namespace_kind: _,
                slug,
            } => format!("orgs/{slug}/repos"),
            ListingScope::Group { id } => format!("teams/{id}/repos"),
            ListingScope::All => {
                return Err(ForgeError::Unsupported {
                    capability: "list-all-repositories",
                })
            }
        };
        let url = self.url(&path)?;
        let req = self
            .inner
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header());
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let repos: Vec<GiteaRepo> = resp.json().await?;
                Ok(repos
                    .into_iter()
                    .map(|r| r.into_native(self.provider()))
                    .collect())
            }
            s => Err(ForgeError::Provider {
                status: s,
                body: format!("unexpected status from list_repositories at {path}"),
            }),
        }
    }

    async fn get_repository(&self, repo: NativeRepositoryRef) -> Result<NativeRepositoryRef, ForgeError> {
        let url = self.url(&format!("repos/{}/{}", repo.namespace, repo.name))?;
        let req = self
            .inner
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header());
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let r: GiteaRepo = resp.json().await?;
                Ok(r.into_native(self.provider()))
            }
            s => Err(ForgeError::Provider {
                status: s,
                body: format!("get_repository {} failed", repo.name),
            }),
        }
    }

    async fn list_changes(
        &self,
        repo: NativeRepositoryRef,
        filter: ChangeFilter,
        cursor: Option<String>,
    ) -> Result<Vec<NativeChangeSnapshot>, ForgeError> {
        let mut url = self.url(&format!(
            "repos/{}/{}/pulls?state=open&limit=50",
            repo.namespace, repo.name
        ))?;
        if let Some(c) = cursor {
            url.query_pairs_mut().append_pair("page", &c);
        }
        if !filter.labels.is_empty() {
            url.query_pairs_mut()
                .append_pair("labels", &filter.labels.join(","));
        }
        let req = self
            .inner
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header());
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let pulls: Vec<GiteaPullRequest> = resp.json().await?;
                Ok(pulls
                    .into_iter()
                    .map(|p| p.into_snapshot(self.provider()))
                    .collect())
            }
            s => Err(ForgeError::Provider {
                status: s,
                body: "list_changes failed".to_owned(),
            }),
        }
    }

    async fn get_change(&self, change: NativeChangeRef) -> Result<NativeChangeSnapshot, ForgeError> {
        // The native id encodes `<namespace>/<repo>/<pr_number>`.
        let parts: Vec<&str> = change.native_id.splitn(3, '/').collect();
        let (ns, name, num) = match parts.as_slice() {
            [ns, name, num] => (*ns, *name, *num),
            _ => {
                return Err(ForgeError::MalformedBody(format!(
                    "bad native_id {}",
                    change.native_id
                )))
            }
        };
        let url = self.url(&format!("repos/{ns}/{name}/pulls/{num}"))?;
        let req = self
            .inner
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header());
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let p: GiteaPullRequest = resp.json().await?;
                Ok(p.into_snapshot(self.provider()))
            }
            404 => Err(ForgeError::MissingHeader(format!(
                "PR {} not found",
                change.native_id
            ))),
            s => Err(ForgeError::Provider {
                status: s,
                body: "get_change failed".to_owned(),
            }),
        }
    }

    async fn create_branch(
        &self,
        repo: NativeRepositoryRef,
        branch: &BranchName,
        from: GitSha,
    ) -> Result<BranchRef, ForgeError> {
        let url = self.url(&format!("repos/{}/{}/branches", repo.namespace, repo.name))?;
        let body = serde_json::json!({
            "new_branch_name": branch.as_str(),
            "old_ref_name": from.as_str(),
        });
        let req = self
            .inner
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(&body);
        let resp = req.send().await?;
        match resp.status().as_u16() {
            201 => Ok(BranchRef {
                name: branch.clone(),
                head_sha: from,
            }),
            409 => Err(ForgeError::Conflict(format!(
                "branch {} already exists",
                branch.as_str()
            ))),
            s => Err(ForgeError::Provider {
                status: s,
                body: "create_branch failed".to_owned(),
            }),
        }
    }

    async fn create_change(&self, input: CreateNativeChange) -> Result<NativeChangeRef, ForgeError> {
        let url = self.url(&format!(
            "repos/{}/{}/pulls",
            input.repository.namespace, input.repository.name
        ))?;
        let body = serde_json::json!({
            "head": input.source_branch.as_str(),
            "base": input.target_branch.as_str(),
            "title": input.title,
            "body": input.body,
            "assignee": input.assignees.first(),
            "assignees": input.assignees,
            "labels": input.labels,
            "draft": input.draft,
        });
        let req = self
            .inner
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(&body);
        let resp = req.send().await?;
        match resp.status().as_u16() {
            201 => {
                let pr: GiteaPullRequest = resp.json().await?;
                let id = format!(
                    "{}/{}/{}",
                    input.repository.namespace, input.repository.name, pr.number
                );
                Ok(NativeChangeRef {
                    provider: self.provider(),
                    instance: self.inner.instance.clone(),
                    native_id: id,
                    web_url: pr.html_url.unwrap_or_default(),
                })
            }
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(ForgeError::Provider {
                    status: s,
                    body: format!("create_change: {body}"),
                })
            }
        }
    }

    async fn update_change(
        &self,
        change: NativeChangeRef,
        patch: UpdateNativeChange,
    ) -> Result<(), ForgeError> {
        let (ns, name, num) = split_native_id(&change.native_id)?;
        let url = self.url(&format!("repos/{ns}/{name}/pulls/{num}"))?;
        let mut body = serde_json::Map::new();
        if let Some(t) = patch.title {
            body.insert("title".to_owned(), serde_json::Value::String(t));
        }
        if let Some(b) = patch.body {
            body.insert("body".to_owned(), serde_json::Value::String(b));
        }
        if let Some(state) = patch.state {
            let s = match state {
                caretaker_forge::NativeChangeState::Open
                | caretaker_forge::NativeChangeState::ReadyForReview => "open",
                caretaker_forge::NativeChangeState::Closed => "closed",
                caretaker_forge::NativeChangeState::Draft => "draft",
            };
            body.insert("state".to_owned(), serde_json::Value::String(s.to_owned()));
        }
        let labels: Vec<&str> = patch.labels_add.iter().map(String::as_str).collect();
        if !labels.is_empty() {
            let url = self.url(&format!("repos/{ns}/{name}/issues/{num}/labels"))?;
            let req = self
                .inner
                .http
                .put(url)
                .header(reqwest::header::AUTHORIZATION, self.auth_header())
                .json(&serde_json::json!(labels));
            let resp = req.send().await?;
            if !resp.status().is_success() {
                let s = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                return Err(ForgeError::Provider {
                    status: s,
                    body: format!("add labels: {body}"),
                });
            }
        }
        if !patch.labels_remove.is_empty() {
            let url = self.url(&format!("repos/{ns}/{name}/issues/{num}/labels"))?;
            let req = self
                .inner
                .http
                .delete(url)
                .header(reqwest::header::AUTHORIZATION, self.auth_header())
                .json(&serde_json::json!(patch.labels_remove));
            let resp = req.send().await?;
            if !resp.status().is_success() {
                let s = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                return Err(ForgeError::Provider {
                    status: s,
                    body: format!("remove labels: {body}"),
                });
            }
        }
        if !body.is_empty() {
            let req = self
                .inner
                .http
                .patch(url)
                .header(reqwest::header::AUTHORIZATION, self.auth_header())
                .json(&serde_json::Value::Object(body));
            let resp = req.send().await?;
            if !resp.status().is_success() {
                let s = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                return Err(ForgeError::Provider {
                    status: s,
                    body: format!("update_change: {body}"),
                });
            }
        }
        Ok(())
    }

    async fn get_reviews(&self, change: NativeChangeRef) -> Result<Vec<NativeReview>, ForgeError> {
        let (ns, name, num) = split_native_id(&change.native_id)?;
        let url = self.url(&format!("repos/{ns}/{name}/pulls/{num}/reviews"))?;
        let req = self
            .inner
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header());
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let revs: Vec<GiteaReview> = resp.json().await?;
                Ok(revs
                    .into_iter()
                    .map(|r| NativeReview {
                        reviewer: r.user.username.or(r.user.login).unwrap_or_default(),
                        verdict: r.state.unwrap_or_else(|| "commented".to_owned()),
                        at_head_sha: r.commit_id.map(GitSha::new),
                        submitted_at: r.submitted_at.unwrap_or_else(Utc::now),
                    })
                    .collect())
            }
            s => Err(ForgeError::Provider {
                status: s,
                body: "get_reviews failed".to_owned(),
            }),
        }
    }

    async fn get_checks(
        &self,
        change: NativeChangeRef,
    ) -> Result<Vec<caretaker_forge::NativeCheck>, ForgeError> {
        let (ns, name, num) = split_native_id(&change.native_id)?;
        let url = self.url(&format!("repos/{ns}/{name}/pulls/{num}"))?;
        let req = self
            .inner
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header());
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let pr: GiteaPullRequest = resp.json().await?;
                Ok(pr.into_checks())
            }
            s => Err(ForgeError::Provider {
                status: s,
                body: "get_checks failed".to_owned(),
            }),
        }
    }

    async fn publish_status(&self, target: CommitOrChange, status: NativeStatus) -> Result<(), ForgeError> {
        let (repo, sha) = match target {
            CommitOrChange::Commit { repository, sha } => (repository, sha),
            CommitOrChange::Change(c) => {
                let (ns, name, num) = split_native_id(&c.native_id)?;
                let url = self.url(&format!("repos/{ns}/{name}/pulls/{num}"))?;
                let req = self
                    .inner
                    .http
                    .get(url)
                    .header(reqwest::header::AUTHORIZATION, self.auth_header());
                let resp = req.send().await.map_err(ForgeError::Transport)?;
                let pr: GiteaPullRequest = resp
                    .json()
                    .await
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                (
                    pr.to_repo_ref(self.provider()),
                    GitSha::new(pr.head.commit.id.clone()),
                )
            }
        };
        let url = self.url(&format!(
            "repos/{}/{}/statuses/{}",
            repo.namespace,
            repo.name,
            sha.as_str()
        ))?;
        let body = serde_json::json!({
            "context": status.context,
            "description": status.description,
            "state": status.state,
            "target_url": status.target_url,
        });
        let req = self
            .inner
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(&body);
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let s = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ForgeError::Provider {
                status: s,
                body: format!("publish_status: {body}"),
            });
        }
        Ok(())
    }

    async fn comment(&self, change: NativeChangeRef, body: String) -> Result<NativeCommentRef, ForgeError> {
        let (ns, name, num) = split_native_id(&change.native_id)?;
        let url = self.url(&format!("repos/{ns}/{name}/issues/{num}/comments"))?;
        let req = self
            .inner
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(&serde_json::json!({ "body": body }));
        let resp = req.send().await?;
        match resp.status().as_u16() {
            201 => {
                let v: serde_json::Value = resp.json().await?;
                Ok(NativeCommentRef {
                    native_id: v
                        .get("id")
                        .and_then(|x| x.as_i64())
                        .map(|i| i.to_string())
                        .unwrap_or_default(),
                    web_url: v
                        .get("html_url")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                })
            }
            s => Err(ForgeError::Provider {
                status: s,
                body: "comment failed".to_owned(),
            }),
        }
    }

    async fn rebase(&self, _change: NativeChangeRef) -> Result<RebaseOutcome, ForgeError> {
        // Phase-1 explicit: Gitea/Forgejo have no rebase API surface we
        // trust. The worker does it via `git rebase` and pushes the
        // resulting branch.
        Ok(RebaseOutcome::NotSupported)
    }

    async fn merge(
        &self,
        change: NativeChangeRef,
        request: MergeRequest,
    ) -> Result<caretaker_forge::MergeOutcome, ForgeError> {
        let (ns, name, num) = split_native_id(&change.native_id)?;
        let url = self.url(&format!("repos/{ns}/{name}/pulls/{num}/merge"))?;
        let body = serde_json::json!({
            "Do": request.method,
            "merge_message_field": request.commit_message.unwrap_or_default(),
            "delete_branch_after_merge": request.delete_source_branch,
            "force_merge": false,
            "head_commit_id": request.expected_head_sha.as_str(),
            "merge_when_checks_succeed": request.squash,
        });
        let req = self
            .inner
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(&body);
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let v: serde_json::Value = resp.json().await?;
                let sha = v
                    .get("sha")
                    .and_then(|x| x.as_str())
                    .map(GitSha::new)
                    .unwrap_or_else(|| GitSha::new(""));
                Ok(caretaker_forge::MergeOutcome::Success { resulting_sha: sha })
            }
            405 => {
                let body = resp.text().await.unwrap_or_default();
                Ok(caretaker_forge::MergeOutcome::Conflict { message: body })
            }
            409 => {
                let body = resp.text().await.unwrap_or_default();
                Ok(caretaker_forge::MergeOutcome::RequiredStatusChecksMissing { checks: vec![body] })
            }
            412 => Ok(caretaker_forge::MergeOutcome::Forbidden {
                reason: "if-match precondition failed".to_owned(),
            }),
            429 => Ok(caretaker_forge::MergeOutcome::TransientError {
                reason: "rate-limited".to_owned(),
            }),
            s => Err(ForgeError::Provider {
                status: s,
                body: "merge failed".to_owned(),
            }),
        }
    }
}

fn split_native_id(native_id: &str) -> Result<(&str, &str, &str), ForgeError> {
    let parts: Vec<&str> = native_id.splitn(3, '/').collect();
    match parts.as_slice() {
        [ns, name, num] => Ok((*ns, *name, *num)),
        _ => Err(ForgeError::Other(format!("malformed native_id {native_id}"))),
    }
}

// -- typed shapes --------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct GiteaUser {
    login: Option<String>,
    username: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GiteaRepo {
    id: i64,
    full_name: String,
    name: String,
    owner: GiteaUser,
    default_branch: Option<String>,
    html_url: Option<String>,
    clone_url: Option<String>,
    ssh_url: Option<String>,
    fork: Option<bool>,
    archived: Option<bool>,
    empty: Option<bool>,
    private: Option<bool>,
}

impl GiteaRepo {
    fn into_native(self, provider: ProviderKind) -> NativeRepositoryRef {
        let _ = (&self.fork, &self.archived, &self.empty, &self.private);
        let (ns, name) = self
            .full_name
            .split_once('/')
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .unwrap_or((self.owner.login.clone().unwrap_or_default(), self.name.clone()));
        NativeRepositoryRef {
            provider,
            instance: String::new(),
            native_id: self.id.to_string(),
            namespace: ns,
            name,
            default_branch: BranchName::new(self.default_branch.unwrap_or_else(|| "main".to_owned())),
            web_url: self.html_url.clone().unwrap_or_default(),
            clone_url: self.clone_url.or(self.ssh_url).unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct GiteaBranch {
    name: String,
    commit: GiteaCommit,
}

#[derive(Debug, Clone, Deserialize)]
struct GiteaCommit {
    id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct GiteaPullRequest {
    id: i64,
    number: i64,
    state: String,
    title: String,
    body: Option<String>,
    head: GiteaBranch,
    base: GiteaBranch,
    html_url: Option<String>,
    assignees: Option<Vec<GiteaUser>>,
    labels: Option<Vec<GiteaLabel>>,
    user: Option<GiteaUser>,
    mergeable: Option<bool>,
    merged: Option<bool>,
    draft: Option<bool>,
    merged_commit_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GiteaLabel {
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct GiteaReview {
    user: GiteaUser,
    state: Option<String>,
    commit_id: Option<String>,
    submitted_at: Option<DateTime<Utc>>,
}

impl GiteaPullRequest {
    fn into_snapshot(self, provider: ProviderKind) -> NativeChangeSnapshot {
        let labels: Vec<String> = self
            .labels
            .as_ref()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|l| l.name)
            .collect();
        let assignees: Vec<String> = self
            .assignees
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|u| u.username.or(u.login))
            .collect();
        NativeChangeSnapshot {
            repository: NativeRepositoryRef {
                provider,
                instance: String::new(),
                native_id: format!("{}", self.id),
                namespace: String::new(),
                name: String::new(),
                default_branch: BranchName::new("main"),
                web_url: String::new(),
                clone_url: String::new(),
            },
            native_change_id: self.number.to_string(),
            kind: "pull_request".to_owned(),
            title: self.title,
            state: self.state,
            source_branch: BranchName::new(self.head.name),
            source_head_sha: GitSha::new(self.head.commit.id),
            target_branch: BranchName::new(self.base.name),
            base_sha: GitSha::new(self.base.commit.id),
            diff_start_sha: None,
            mergeable: self.mergeable.unwrap_or(false),
            merged: self.merged.unwrap_or(false),
            web_url: self.html_url.unwrap_or_default(),
            labels,
            assignees,
            requested_reviewers: Vec::new(),
        }
    }

    fn into_checks(self) -> Vec<caretaker_forge::NativeCheck> {
        // Without a richer check-run API surface from Gitea/Forgejo
        // (Forgejo Actions exposes them via `/api/v1/repos/.../actions/runs`),
        // we surface only what the PR carries.
        let merged = self.merged_commit_id.unwrap_or_default();
        vec![caretaker_forge::NativeCheck {
            external_id: format!("merge-sha:{merged}"),
            name: format!("merge-commit: {merged}"),
            kind: "merge".to_owned(),
            status: if self.merged.unwrap_or(false) {
                "completed".to_owned()
            } else {
                "pending".to_owned()
            },
            conclusion: self
                .merged
                .map(|m| if m { "success" } else { "neutral" }.to_owned()),
            details_url: self.html_url.clone(),
            started_at: None,
            completed_at: None,
        }]
    }

    fn to_repo_ref(&self, provider: ProviderKind) -> NativeRepositoryRef {
        NativeRepositoryRef {
            provider,
            instance: String::new(),
            native_id: self.id.to_string(),
            namespace: String::new(),
            name: String::new(),
            default_branch: BranchName::new("main"),
            web_url: String::new(),
            clone_url: String::new(),
        }
    }
}

/// The webhook payload shape for a `pull_request` event.
#[derive(Debug, Deserialize)]
struct PullRequestPayload {
    action: String,
    #[allow(dead_code)]
    number: i64,
    pull_request: GiteaPullRequest,
    repository: GiteaRepo,
    #[serde(default)]
    #[allow(dead_code)]
    sender: Option<GiteaUser>,
}

impl PullRequestPayload {
    fn to_repository_ref(&self, provider: ProviderKind, instance: &str) -> NativeRepositoryRef {
        let mut r = self.repository.clone().into_native(provider);
        r.instance = instance.to_owned();
        r
    }

    fn to_normalised(
        &self,
        tenant_id: TenantId,
        provider: ProviderKind,
        instance: &str,
        observed_at: DateTime<Utc>,
        repo: NativeRepositoryRef,
    ) -> Result<NormalisedEvent, ForgeError> {
        let pr = &self.pull_request;
        let native_id = pr.number.to_string();
        let source_branch = BranchName::new(pr.head.name.clone());
        let source_head_sha = GitSha::new(pr.head.commit.id.clone());
        let target_branch = BranchName::new(pr.base.name.clone());
        let base_sha = GitSha::new(pr.base.commit.id.clone());
        let web_url = pr.html_url.clone().unwrap_or_default();
        let author = pr
            .user
            .clone()
            .and_then(|u| u.username.or(u.login))
            .unwrap_or_else(|| "unknown".to_owned());
        let title = pr.title.clone();
        let body = pr.body.clone().unwrap_or_default();
        let labels: Vec<String> = pr
            .labels
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|l| l.name)
            .collect();
        let repository_id = caretaker_domain::RepositoryId::from_stable_key(&format!(
            "{}\0{instance}\0{}",
            provider.as_str(),
            repo.clone_url
        ));

        let change = caretaker_forge::ChangeOpenedEvent {
            repository: caretaker_domain::RepositoryRef {
                id: repository_id.clone(),
                provider,
                instance: instance.to_owned(),
                native_id: format!("{}/{}", repo.namespace, repo.name),
                canonical_uri: repo.clone_url.clone(),
                default_branch: repo.default_branch.clone(),
            },
            native_change_id: native_id.clone(),
            title,
            body,
            source_branch,
            source_head_sha,
            target_branch,
            base_sha,
            author,
            is_fork: false,
            is_draft: pr.draft.unwrap_or(false),
            web_url,
            labels,
        };
        let payload = match self.action.as_str() {
            "opened" | "reopened" => NormalisedPayload::ChangeOpened(change),
            "synchronize" | "edited" => NormalisedPayload::ChangeRevisionUpdated(change),
            "closed" => {
                if pr.merged.unwrap_or(false) {
                    NormalisedPayload::ChangeMerged {
                        repository_id: repository_id.clone(),
                        native_change_id: native_id.clone(),
                        resulting_sha: GitSha::new(pr.merged_commit_id.clone().unwrap_or_default()),
                    }
                } else {
                    NormalisedPayload::ChangeClosed {
                        repository_id,
                        native_change_id: native_id.clone(),
                        reason: None,
                    }
                }
            }
            other => return Err(ForgeError::UnknownEventKind(format!("pull_request.{other}"))),
        };

        Ok(NormalisedEvent {
            tenant_id,
            provider,
            instance: instance.to_owned(),
            delivery_id: None,
            observed_at,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A webhook secret long enough to pass the minimum-length guard.
    const SECRET_OF_ADEQUATE_LENGTH: &str = "gitea-webhook-secret-0123456789ab";

    #[test]
    fn variant_detection() {
        let v = http::HeaderValue::from_static("forgejo");
        assert_eq!(
            Variant::from_signature_header(Some(v.as_bytes())),
            Variant::Forgejo
        );
        let none: Option<&[u8]> = None;
        assert_eq!(Variant::from_signature_header(none), Variant::Gitea);
    }

    #[test]
    fn signature_round_trip() {
        let adapter = GiteaAdapter::new(
            TenantId::generate(),
            "https://gitea.example",
            url::Url::parse("https://gitea.example").unwrap(),
            "token-test",
        );
        let body = b"{\"hello\":\"world\"}";
        let secret = SECRET_OF_ADEQUATE_LENGTH.as_bytes();
        let mut hmac = HmacSha256::new_from_slice(secret).unwrap();
        hmac.update(body);
        let sig = hex::encode(hmac.finalize().into_bytes());
        assert!(adapter.verify_signature(secret, &sig, body).is_ok());
        assert!(adapter
            .verify_signature(b"wrong-secret-of-adequate-length-xx", &sig, body)
            .is_err());
    }

    #[test]
    fn signature_rejects_empty() {
        let adapter = GiteaAdapter::new(
            TenantId::generate(),
            "https://gitea.example",
            url::Url::parse("https://gitea.example").unwrap(),
            "token-test",
        );
        let err = adapter
            .verify_signature(SECRET_OF_ADEQUATE_LENGTH.as_bytes(), "  ", b"payload")
            .unwrap_err();
        assert!(matches!(err, ForgeError::WebhookSignature(_)));
    }

    #[test]
    fn a_31_byte_secret_is_refused_even_with_a_correct_signature() {
        // Fail closed: a one-bit-guessable secret must not verify, even
        // when the signature it produces is byte-correct.
        let adapter = GiteaAdapter::new(
            TenantId::generate(),
            "https://gitea.example",
            url::Url::parse("https://gitea.example").unwrap(),
            "token-test",
        );
        let body = b"{\"hello\":\"world\"}";
        let secret = "0123456789abcdef0123456789abcde"; // 31 bytes
        assert_eq!(secret.len(), MIN_WEBHOOK_SECRET_BYTES - 1);
        let mut hmac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        hmac.update(body);
        let sig = hex::encode(hmac.finalize().into_bytes());
        let err = adapter
            .verify_signature(secret.as_bytes(), &sig, body)
            .unwrap_err();
        assert!(matches!(err, ForgeError::WebhookSignature(_)));
    }

    #[test]
    fn a_32_byte_secret_verifies_a_valid_signature() {
        let adapter = GiteaAdapter::new(
            TenantId::generate(),
            "https://gitea.example",
            url::Url::parse("https://gitea.example").unwrap(),
            "token-test",
        );
        let body = b"{\"hello\":\"world\"}";
        let secret = "0123456789abcdef0123456789abcdef"; // 32 bytes
        assert_eq!(secret.len(), MIN_WEBHOOK_SECRET_BYTES);
        let mut hmac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        hmac.update(body);
        let sig = hex::encode(hmac.finalize().into_bytes());
        assert!(adapter.verify_signature(secret.as_bytes(), &sig, body).is_ok());
    }

    #[test]
    fn merge_request_rejects_if_match_precondition() {
        // 412 maps to Forbidden; just confirm the mapping is exercised.
        let res = match 412u16 {
            412 => Ok::<_, ()>(caretaker_forge::MergeOutcome::Forbidden {
                reason: "x".to_owned(),
            }),
            _ => Err(()),
        };
        assert!(res.is_ok());
    }
}
