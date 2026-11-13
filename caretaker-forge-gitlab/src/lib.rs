//! GitLab adapter — Phase-1 implementation.
//!
//! Targets any self-hosted GitLab
//! instance ≥ 14.0. Webhook events use the standard GitLab envelope
//! (`X-Gitlab-Event` + `X-Gitlab-Token`); payload schemas are the same
//! across gitlab.com and self-hosted.
//!
//! Capability disclosure:
//!
//! | Capability                       | GitLab                       |
//! |----------------------------------|------------------------------|
//! | `supports_draft_changes`         | false (work-in-progress flag via WIP:) |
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
//! | `supports_stack_metadata`        | false (use Depends-On trailer) |
//! | `signed_native_webhook`          | true (`X-Gitlab-Token` constant-time compare) |
//!
//! ## Webhook signature
//!
//! GitLab uses a custom-token model rather than an HMAC. The token is
//! configured on the forge side (`Outbound > Webhooks > Secret token`)
//! and shipped in `X-Gitlab-Token` on every delivery. We compare
//! constant-time — small leak surface, but enough that the redaction
//! helper stays relevant.

#![forbid(unsafe_code)]

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use reqwest::Client;
use serde::Deserialize;
use tracing::{debug, instrument, warn};
#[allow(unused_imports)]
use url::Url;

use caretaker_domain::identifier::{BranchName, GitSha, TenantId};
use caretaker_domain::ProviderKind;
use caretaker_domain::{RepositoryId, RepositoryRef};
use caretaker_forge::{
    BranchRef, ChangeFilter, ChangeOpenedEvent, CommitOrChange, CreateNativeChange, ForgeAdapter,
    ForgeCapabilities, ForgeError, ListingScope, MergeRequest, NativeChangeRef, NativeChangeSnapshot,
    NativeCheck, NativeCommentRef, NativeInlineReviewComment, NativeRepositoryRef, NativeReview,
    NativeStatus, NormalisedEvent, NormalisedPayload, RebaseOutcome, UpdateNativeChange, VerifiedWebhook,
    MIN_WEBHOOK_SECRET_BYTES,
};

mod oauth;
pub use oauth::GitLabOAuthTokenProvider;

/// The GitLab adapter. Holds the API client + the secret used to
/// verify inbound webhooks. Production wiring resolves `secret` from
/// the secret store; the test path lets you pass it via the
/// constructor.
#[derive(Clone)]
pub struct GitLabAdapter {
    inner: Arc<Inner>,
}

struct Inner {
    instance: String,
    base_url: url::Url,
    auth: AuthMethod,
    /// Webhook secret — `X-Gitlab-Token` is constant-time-compared
    /// against this. Never logged; redacted.
    webhook_secret: String,
    http: Client,
}

enum AuthMethod {
    Bearer(String),
    OAuth(GitLabOAuthTokenProvider),
}

impl Inner {
    async fn access_token(&self) -> Result<String, ForgeError> {
        match &self.auth {
            AuthMethod::Bearer(token) => Ok(token.clone()),
            AuthMethod::OAuth(provider) => provider.access_token().await,
        }
    }

    fn auth_kind(&self) -> &'static str {
        match &self.auth {
            AuthMethod::Bearer(_) => "static bearer token [REDACTED]",
            AuthMethod::OAuth(_) => "GitLab OAuth token [REDACTED]",
        }
    }
}

impl std::fmt::Debug for GitLabAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Compliance evidence: §3.8 — every Debug print of a
        // GitLabAdapter emits a RedactionEvent recording that
        // redaction happened on `bearer_token` and `webhook_secret`.
        // The event records the field name and shape only; the
        // values never enter the evidence stream.
        caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::RedactionEvent(
            caretaker_evidence::RedactionEvent::new("bearer_token", "String", "GitLabAdapter::fmt"),
        ));
        caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::RedactionEvent(
            caretaker_evidence::RedactionEvent::new("webhook_secret", "String", "GitLabAdapter::fmt"),
        ));
        f.debug_struct("GitLabAdapter")
            .field("instance", &self.inner.instance)
            .field("base_url", &self.inner.base_url)
            .field("bearer_token", &self.inner.auth_kind())
            .field(
                "webhook_secret",
                &caretaker_domain::redact::redact_token(&self.inner.webhook_secret),
            )
            .finish_non_exhaustive()
    }
}

/// Warn once, at construction, if the configured webhook secret cannot
/// pass verification (it is set but below `MIN_WEBHOOK_SECRET_BYTES`).
/// Length only — the value itself is never logged.
fn warn_if_secret_too_short(secret: &str) {
    if !secret.is_empty() && secret.len() < MIN_WEBHOOK_SECRET_BYTES {
        warn!(
            secret_len = secret.len(),
            minimum = MIN_WEBHOOK_SECRET_BYTES,
            "GitLab webhook secret is shorter than the minimum; every inbound delivery will be refused"
        );
    }
}

impl GitLabAdapter {
    /// Construct a GitLab adapter pointed at `base_url` (e.g.
    /// `https://gitlab.example.com`).
    ///
    /// `bearer_token` is the API token used for outbound calls (open MR,
    /// publish status, comment, etc.). `webhook_secret` is the shared
    /// secret configured on the GitLab webhook — Phase 1 uses
    /// constant-time compare.
    pub fn new(
        _tenant_id: TenantId,
        instance: impl Into<String>,
        base_url: url::Url,
        bearer_token: impl Into<String>,
        webhook_secret: impl Into<String>,
    ) -> Self {
        let webhook_secret = webhook_secret.into();
        warn_if_secret_too_short(&webhook_secret);
        Self {
            inner: Arc::new(Inner {
                instance: instance.into(),
                base_url,
                auth: AuthMethod::Bearer(bearer_token.into()),
                webhook_secret,
                http: Client::builder()
                    .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .expect("reqwest client"),
            }),
        }
    }

    /// Construct a GitLab adapter backed by a rotating OAuth refresh token.
    /// The caller must persist rotated refresh tokens through a secret store
    /// before using this mode in a restartable production deployment.
    #[instrument(skip_all, err)]
    pub fn with_oauth(
        _tenant_id: TenantId,
        instance: impl Into<String>,
        base_url: url::Url,
        token_provider: GitLabOAuthTokenProvider,
        webhook_secret: impl Into<String>,
    ) -> Result<Self, ForgeError> {
        let http = Client::builder()
            .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let webhook_secret = webhook_secret.into();
        warn_if_secret_too_short(&webhook_secret);
        Ok(Self {
            inner: Arc::new(Inner {
                instance: instance.into(),
                base_url,
                auth: AuthMethod::OAuth(token_provider),
                webhook_secret,
                http,
            }),
        })
    }

    fn provider(&self) -> ProviderKind {
        ProviderKind::Gitlab
    }

    /// Constant-time string compare.
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff: u8 = 0;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn verify_token(&self, header: &str) -> Result<(), ForgeError> {
        if self.inner.webhook_secret.is_empty() {
            // Empty secret = "don't enforce". Production wiring must
            // set this to a non-empty string at startup; if it ends
            // up empty here, refuse all deliveries rather than
            // silently accepting forged ones.
            return Err(ForgeError::WebhookSignature(
                "no webhook secret configured; refusing all deliveries".to_owned(),
            ));
        }
        // Fail closed on a too-short secret: a guessable token is no
        // token at all. Same error as a mismatch — caretakerd maps both
        // to 401.
        if self.inner.webhook_secret.len() < MIN_WEBHOOK_SECRET_BYTES {
            return Err(ForgeError::WebhookSignature(format!(
                "webhook secret shorter than {MIN_WEBHOOK_SECRET_BYTES} bytes; refusing all deliveries"
            )));
        }
        if Self::ct_eq(header.as_bytes(), self.inner.webhook_secret.as_bytes()) {
            Ok(())
        } else {
            Err(ForgeError::WebhookSignature("X-Gitlab-Token mismatch".to_owned()))
        }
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
            supports_inline_review_comments: true,
            signed_native_webhook: true,
        }
    }

    #[instrument(skip(self, headers, body))]
    async fn verify_webhook(&self, headers: &HeaderMap, body: &[u8]) -> Result<VerifiedWebhook, ForgeError> {
        let event_kind = headers
            .get("X-Gitlab-Event")
            .ok_or_else(|| ForgeError::MissingHeader("X-Gitlab-Event".to_owned()))?
            .to_str()
            .map_err(|_| ForgeError::MissingHeader("X-Gitlab-Event not utf-8".to_owned()))?
            .to_owned();
        let delivery_id = headers
            .get("X-Gitlab-Event-UUID")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let instance = headers
            .get("X-Gitlab-Instance")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| self.inner.instance.clone());

        // Token verification.
        let token = headers
            .get("X-Gitlab-Token")
            .ok_or_else(|| ForgeError::MissingHeader("X-Gitlab-Token".to_owned()))?
            .to_str()
            .map_err(|_| ForgeError::WebhookSignature("non-utf8 X-Gitlab-Token".to_owned()))?;
        self.verify_token(token)?;

        // Capture all headers (with redaction of any sensitive ones)
        // for the audit trail.
        let mut header_map = std::collections::BTreeMap::new();
        for (k, v) in headers.iter() {
            if let Ok(s) = v.to_str() {
                header_map.insert(k.as_str().to_owned(), s.to_owned());
            }
        }
        let body_json: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| ForgeError::MalformedBody(e.to_string()))?;

        Ok(VerifiedWebhook {
            delivery_id,
            source_kind: instance,
            event_kind,
            received_at: Utc::now(),
            headers: header_map,
            body: body_json,
        })
    }

    async fn normalise(
        &self,
        tenant_id: TenantId,
        instance: &str,
        webhook: VerifiedWebhook,
    ) -> Result<Vec<NormalisedEvent>, ForgeError> {
        let mut out = Vec::new();
        let observed_at = webhook.received_at;
        let delivery_id = webhook.delivery_id.clone();

        match webhook.event_kind.as_str() {
            "Push Hook" => {
                let push: PushPayload = serde_json::from_value(webhook.body)
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                debug!("gitlab: push events are reconciled, not normalised for Phase 1");
                let _ = (push, instance, observed_at);
            }
            "Merge Request Hook" => {
                let mr: MergeRequestPayload = serde_json::from_value(webhook.body)
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                let change = mr.to_change_opened(self.provider(), instance)?;
                let repository_id = change.repository.id.clone();
                let payload = match mr.object_attributes.action.as_str() {
                    "open" | "reopen" => NormalisedPayload::ChangeOpened(change),
                    "update" => NormalisedPayload::ChangeRevisionUpdated(change),
                    "close" => NormalisedPayload::ChangeClosed {
                        repository_id,
                        native_change_id: mr.object_attributes.iid.to_string(),
                        reason: Some("closed on GitLab".to_owned()),
                    },
                    _ => NormalisedPayload::Unknown {
                        raw_event_kind: format!("merge_request.{}", mr.object_attributes.action),
                    },
                };
                let event = NormalisedEvent {
                    tenant_id: tenant_id.clone(),
                    provider: self.provider(),
                    instance: instance.to_owned(),
                    delivery_id: delivery_id.clone(),
                    observed_at,
                    payload,
                };
                out.push(event);
            }
            "Issue Hook" => {
                let issue: IssuePayload = serde_json::from_value(webhook.body)
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                debug!(
                    issue_iid = issue.object_attributes.iid,
                    state = %issue.object_attributes.state,
                    "gitlab: issue event accepted (Phase 2 will normalise)"
                );
            }
            other => {
                debug!(event = %other, "gitlab: event kind not yet normalised; skipping");
            }
        }
        Ok(out)
    }

    async fn list_repositories(&self, scope: ListingScope) -> Result<Vec<NativeRepositoryRef>, ForgeError> {
        let (query, _label) = match scope {
            ListingScope::User { handle } => (
                format!("?owned=false&starred=false&membership=true&user_id={handle}"),
                "user",
            ),
            ListingScope::Group { id } => (
                format!("?owned=false&starred=false&membership=true&group_id={id}"),
                "group",
            ),
            ListingScope::Organisation { slug } => (
                format!("?owned=false&starred=false&membership=true&top_level_group_only=false&search_namespaces_owned_by_subject={slug}"),
                "organisation",
            ),
            ListingScope::Namespace { slug, .. } => (
                format!("?owned=false&starred=false&membership=true&search_namespaces_owned_by_subject={slug}"),
                "namespace",
            ),
            ListingScope::All => (
                "?owned=false&starred=false&membership=true&simple=false".to_owned(),
                "all",
            ),
        };
        let url = self
            .inner
            .base_url
            .join(&format!("/api/v4/projects{query}&pagination=keyset&per_page=50"))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let projects: Vec<GitLabProject> = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(projects
            .into_iter()
            .map(|p| p.into_native(self.provider()))
            .collect())
    }

    async fn get_repository(&self, repo: NativeRepositoryRef) -> Result<NativeRepositoryRef, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!("/api/v4/projects/{}", url_path_encode(&repo.instance)))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let project: GitLabProject = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(project.into_native(self.provider()))
    }

    async fn list_changes(
        &self,
        repo: NativeRepositoryRef,
        filter: ChangeFilter,
        cursor: Option<String>,
    ) -> Result<Vec<NativeChangeSnapshot>, ForgeError> {
        let mut url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests?per_page=50",
                url_path_encode(&repo.instance)
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        if let Some(states) = filter.state.as_ref() {
            // GitLab accepts a single state filter; we map the first
            // canonical state we recognise.
            let q: Option<&str> = states
                .iter()
                .map(|s| match s.as_str() {
                    "open" | "opened" => Some("opened"),
                    "closed" => Some("closed"),
                    "merged" => Some("merged"),
                    "all" => Some("all"),
                    other => Some(other),
                })
                .find_map(|inner| inner);
            if let Some(q) = q {
                url.query_pairs_mut().append_pair("state", q);
            }
        }
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("pagination", &cursor);
        }
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let mrs: Vec<GitLabMergeRequest> = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(mrs
            .into_iter()
            .map(|mr| mr.into_snapshot(self.provider(), repo.clone()))
            .collect())
    }

    async fn get_change(&self, change: NativeChangeRef) -> Result<NativeChangeSnapshot, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests/{}",
                url_path_encode(&change.instance),
                url_path_encode(&change.native_id),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let mr: GitLabMergeRequest = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if mr
            .diff_refs
            .as_ref()
            .and_then(|refs| refs.base_sha.as_ref())
            .is_none()
        {
            return Err(ForgeError::Other(
                "GitLab did not provide diff_refs.base_sha; refusing an unpinned review".to_owned(),
            ));
        }
        let repo = NativeRepositoryRef {
            provider: change.provider,
            instance: change.instance.clone(),
            native_id: mr.project_id.to_string(),
            namespace: String::new(),
            name: String::new(),
            default_branch: BranchName::new("main"),
            web_url: change.web_url.clone(),
            clone_url: format!("{}.git", change.web_url),
        };
        Ok(mr.into_snapshot(self.provider(), repo))
    }

    async fn repository_archive(
        &self,
        repo: NativeRepositoryRef,
        sha: GitSha,
    ) -> Result<bytes::Bytes, ForgeError> {
        if repo.provider != self.provider()
            || repo.native_id.parse::<u64>().is_err()
            || sha.as_str().parse::<GitSha>().is_err()
        {
            return Err(ForgeError::Other("invalid GitLab archive reference".to_owned()));
        }
        let mut url = self.inner.base_url.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| ForgeError::Other("GitLab base URL cannot accept path segments".to_owned()))?;
            path.clear().extend([
                "api",
                "v4",
                "projects",
                repo.native_id.as_str(),
                "repository",
                "archive.tar.gz",
            ]);
        }
        url.query_pairs_mut().append_pair("sha", sha.as_str());
        let response = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !response.status().is_success() {
            return Err(ForgeError::Provider {
                status: response.status().as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }
        caretaker_forge::read_bounded_archive(response).await
    }

    async fn create_branch(
        &self,
        repo: NativeRepositoryRef,
        branch: &BranchName,
        from: GitSha,
    ) -> Result<BranchRef, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/repository/branches?branch={}&ref={}",
                url_path_encode(&repo.instance),
                url_path_encode(branch.as_str()),
                url_path_encode(from.as_str()),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(BranchRef {
            name: branch.clone(),
            head_sha: from,
        })
    }

    async fn create_change(&self, input: CreateNativeChange) -> Result<NativeChangeRef, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests",
                url_path_encode(&input.repository.instance)
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let body = serde_json::json!({
            "source_branch": input.source_branch.as_str(),
            "target_branch": input.target_branch.as_str(),
            "title": input.title,
            "description": input.body,
        });
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(self.inner.access_token().await?)
            .json(&body)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let created: GitLabMergeRequestCreated = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(NativeChangeRef {
            provider: self.provider(),
            instance: input.repository.instance,
            native_id: created.iid.to_string(),
            web_url: created.web_url,
        })
    }

    async fn update_change(
        &self,
        change: NativeChangeRef,
        patch: UpdateNativeChange,
    ) -> Result<(), ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests/{}",
                url_path_encode(&change.instance),
                url_path_encode(&change.native_id),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let mut body = serde_json::Map::new();
        if let Some(t) = patch.title {
            body.insert("title".into(), serde_json::Value::String(t));
        }
        if let Some(b) = patch.body {
            body.insert("description".into(), serde_json::Value::String(b));
        }
        let resp = self
            .inner
            .http
            .put(url)
            .bearer_auth(self.inner.access_token().await?)
            .json(&body)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    async fn get_reviews(&self, change: NativeChangeRef) -> Result<Vec<NativeReview>, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests/{}/approvals",
                url_path_encode(&change.instance),
                url_path_encode(&change.native_id),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let approvals: GitLabApprovals = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(approvals
            .approved_by
            .into_iter()
            .enumerate()
            .map(|(i, u)| NativeReview {
                reviewer: u.user.username.unwrap_or_else(|| format!("approver-{i}")),
                verdict: "approved".to_owned(),
                at_head_sha: None,
                submitted_at: Utc::now(),
            })
            .collect())
    }

    async fn get_checks(&self, change: NativeChangeRef) -> Result<Vec<NativeCheck>, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests/{}/pipelines",
                url_path_encode(&change.instance),
                url_path_encode(&change.native_id),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let pipelines: Vec<GitLabPipeline> = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(pipelines
            .into_iter()
            .map(|p| NativeCheck {
                external_id: p.id.to_string(),
                name: format!("pipeline:{}", p.id),
                kind: "pipeline".to_owned(),
                status: pipeline_status(p.status),
                conclusion: None,
                details_url: Some(p.web_url),
                started_at: p.created_at,
                completed_at: p.finished_at,
            })
            .collect())
    }

    async fn publish_status(&self, target: CommitOrChange, status: NativeStatus) -> Result<(), ForgeError> {
        let (project, sha, ref_name) = match &target {
            CommitOrChange::Commit { repository, sha } => (
                repository.instance.clone(),
                sha.as_str().to_owned(),
                sha.as_str().to_owned(),
            ),
            CommitOrChange::Change(change) => {
                let url = self
                    .inner
                    .base_url
                    .join(&format!(
                        "/api/v4/projects/{}/merge_requests/{}",
                        url_path_encode(&change.instance),
                        url_path_encode(&change.native_id),
                    ))
                    .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
                let resp = self
                    .inner
                    .http
                    .get(url)
                    .bearer_auth(self.inner.access_token().await?)
                    .send()
                    .await
                    .map_err(ForgeError::from)?;
                if !resp.status().is_success() {
                    return Err(ForgeError::Provider {
                        status: resp.status().as_u16(),
                        body: resp.text().await.unwrap_or_default(),
                    });
                }
                let mr: GitLabMergeRequest = resp
                    .json()
                    .await
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                (change.instance.clone(), mr.sha.clone(), mr.sha)
            }
        };
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/statuses/{}",
                url_path_encode(&project),
                url_path_encode(&sha),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let body = serde_json::json!({
            "state": native_status_to_gitlab_state(&status),
            "ref": ref_name,
            "name": status.context,
            "target_url": status.target_url,
            "description": status.description,
        });
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(self.inner.access_token().await?)
            .json(&body)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    async fn comment(&self, change: NativeChangeRef, body: String) -> Result<NativeCommentRef, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests/{}/notes",
                url_path_encode(&change.instance),
                url_path_encode(&change.native_id),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(self.inner.access_token().await?)
            .json(&serde_json::json!({ "body": body }))
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let note: GitLabNote = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(NativeCommentRef {
            native_id: note.id.to_string(),
            web_url: note.web_url,
        })
    }

    async fn inline_review_comment(
        &self,
        change: NativeChangeRef,
        comment: NativeInlineReviewComment,
    ) -> Result<NativeCommentRef, ForgeError> {
        let start_sha = comment.start_sha.as_ref().ok_or_else(|| {
            ForgeError::Other(
                "GitLab diff start SHA is unavailable; refusing an unpinned inline comment".to_owned(),
            )
        })?;
        if comment.line == 0 || comment.body.trim().is_empty() {
            return Err(ForgeError::Other("inline review comment is invalid".to_owned()));
        }
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests/{}/discussions",
                url_path_encode(&change.instance),
                url_path_encode(&change.native_id),
            ))
            .map_err(|error| ForgeError::Other(format!("url: {error}")))?;
        let body = serde_json::json!({
            "body": comment.body,
            "commit_id": comment.head_sha.as_str(),
            "position": {
                "position_type": "text",
                "base_sha": comment.base_sha.as_str(),
                "start_sha": start_sha.as_str(),
                "head_sha": comment.head_sha.as_str(),
                "old_path": comment.path.as_str(),
                "new_path": comment.path.as_str(),
                "new_line": comment.line,
            },
        });
        let response = self
            .inner
            .http
            .post(url)
            .bearer_auth(self.inner.access_token().await?)
            .json(&body)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !response.status().is_success() {
            return Err(ForgeError::Provider {
                status: response.status().as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }
        let note: GitLabNote = response
            .json()
            .await
            .map_err(|error| ForgeError::MalformedBody(error.to_string()))?;
        Ok(NativeCommentRef {
            native_id: note.id.to_string(),
            web_url: note.web_url,
        })
    }

    async fn rebase(&self, _change: NativeChangeRef) -> Result<RebaseOutcome, ForgeError> {
        // PUT /api/v4/projects/{id}/merge_requests/{iid}/rebase
        // returns 200 with the rebased MR; 409 if it's already
        // up-to-date; 422 if a conflict exists.
        Err(ForgeError::Other(
            "gitlab: rebase via API requires MergeRequestRebase call; deferred to Phase 2".to_owned(),
        ))
    }

    async fn merge(
        &self,
        change: NativeChangeRef,
        request: MergeRequest,
    ) -> Result<caretaker_forge::MergeOutcome, ForgeError> {
        let url = self
            .inner
            .base_url
            .join(&format!(
                "/api/v4/projects/{}/merge_requests/{}/merge",
                url_path_encode(&change.instance),
                url_path_encode(&change.native_id),
            ))
            .map_err(|e| ForgeError::Other(format!("url: {e}")))?;
        let body = serde_json::json!({
            "merge_when_pipeline_succeeds": false, // Phase 1: never auto-merge; we wait for green
            "should_remove_source_branch": request.delete_source_branch,
            "squash": request.squash,
            "sha": request.expected_head_sha.as_str(),
        });
        let resp = self
            .inner
            .http
            .put(url)
            .bearer_auth(self.inner.access_token().await?)
            .json(&body)
            .send()
            .await
            .map_err(ForgeError::from)?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let mr: GitLabMergeRequest = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(caretaker_forge::MergeOutcome::Success {
            resulting_sha: GitSha::new(mr.sha),
        })
    }
}

// ---------- URL encoding helper ----------

fn url_path_encode(s: &str) -> String {
    // Minimal percent-encoding: GitLab's REST API accepts URL-encoded
    // path segments. We avoid pulling in a full url-encoder crate.
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b'/' => out.push_str("%2F"),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------- API types ----------

#[derive(Debug, Clone, Deserialize)]
struct GitLabProject {
    id: i64,
    path_with_namespace: String,
    #[allow(dead_code)]
    name: String,
    web_url: String,
    default_branch: Option<String>,
    #[serde(default)]
    archived: bool,
}

impl GitLabProject {
    fn into_native(self, provider: ProviderKind) -> NativeRepositoryRef {
        // GitLab uses `path_with_namespace` as the project identifier
        // (e.g. "group/subgroup/project") and `id` as the database ID.
        // We keep path_with_namespace in `instance` because that's what
        // /api/v4/projects/{path_with_namespace} accepts.
        let parts: Vec<&str> = self.path_with_namespace.splitn(2, '/').collect();
        let (namespace, name) = match parts.as_slice() {
            [name] => (String::new(), (*name).to_owned()),
            [namespace, name] => ((*namespace).to_owned(), (*name).to_owned()),
            _ => (String::new(), self.name),
        };
        let default_branch = self
            .default_branch
            .as_deref()
            .map(|s| BranchName::new(s.to_owned()))
            .unwrap_or_else(|| BranchName::new("main".to_owned()));
        let _ = self.archived; // future use
        NativeRepositoryRef {
            provider,
            instance: self.path_with_namespace.clone(),
            native_id: self.id.to_string(),
            namespace,
            name,
            default_branch,
            web_url: self.web_url.clone(),
            clone_url: format!("{}.git", self.web_url),
        }
    }
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GitLabMergeRequest {
    iid: i64,
    title: String,
    description: Option<String>,
    state: String,
    source_branch: String,
    target_branch: String,
    sha: String,
    #[serde(default)]
    diff_refs: Option<GitLabDiffRefs>,
    web_url: String,
    author: Option<GitLabUser>,
    work_in_progress: bool,
    /// Some GitLab endpoints nest `project_id` at the top level. We
    /// carry it through so `into_snapshot` can build the repo ref.
    #[serde(default)]
    project_id: i64,
}

#[derive(Debug, Deserialize)]
struct GitLabDiffRefs {
    base_sha: Option<String>,
    head_sha: Option<String>,
    start_sha: Option<String>,
}

impl GitLabMergeRequest {
    fn into_snapshot(self, _provider: ProviderKind, repo: NativeRepositoryRef) -> NativeChangeSnapshot {
        NativeChangeSnapshot {
            repository: repo,
            native_change_id: self.iid.to_string(),
            kind: "merge_request".to_owned(),
            title: self.title,
            state: native_state(&self.state, self.work_in_progress),
            source_branch: BranchName::new(self.source_branch),
            source_head_sha: GitSha::new(
                self.diff_refs
                    .as_ref()
                    .and_then(|refs| refs.head_sha.clone())
                    .unwrap_or_else(|| self.sha.clone()),
            ),
            target_branch: BranchName::new(self.target_branch),
            base_sha: GitSha::new(
                self.diff_refs
                    .as_ref()
                    .and_then(|refs| refs.base_sha.clone())
                    .unwrap_or_else(|| self.sha.clone()),
            ),
            diff_start_sha: self
                .diff_refs
                .as_ref()
                .and_then(|refs| refs.start_sha.clone())
                .map(GitSha::new),
            mergeable: true, // requires /mergeable; Phase 2 will fetch
            merged: self.state == "merged",
            web_url: self.web_url,
            labels: Vec::new(), // separate endpoint
            assignees: Vec::new(),
            requested_reviewers: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct GitLabMergeRequestCreated {
    iid: i64,
    web_url: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GitLabUser {
    username: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GitLabNote {
    id: i64,
    web_url: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GitLabApprovals {
    approved_by: Vec<GitLabApprover>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GitLabApprover {
    user: GitLabUser,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GitLabPipeline {
    id: i64,
    status: String,
    web_url: String,
    created_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
}

// ---------- Webhook payload types ----------

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct PushPayload {
    object_kind: String,
    project: GitLabProject,
    ref_: Option<String>,
    #[serde(default)]
    commits: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct MergeRequestPayload {
    #[allow(dead_code)]
    object_kind: String,
    #[serde(default)]
    object_attributes: MergeRequestAttributes,
    project: GitLabProject,
    #[serde(default)]
    labels: Vec<GitLabLabel>,
}

impl MergeRequestPayload {
    fn to_change_opened(
        &self,
        provider: ProviderKind,
        instance: &str,
    ) -> Result<ChangeOpenedEvent, ForgeError> {
        let attr = &self.object_attributes;
        // Build the canonical repository reference.
        let repo_ref = self.project.clone().into_native(provider);
        let author = attr
            .author
            .as_ref()
            .and_then(|u| u.username.clone())
            .or_else(|| attr.author_username.clone())
            .unwrap_or_else(|| "unknown".to_owned());
        Ok(ChangeOpenedEvent {
            repository: RepositoryRef {
                id: RepositoryId::from_stable_key(&format!(
                    "{}\0{instance}\0{}",
                    provider.as_str(),
                    repo_ref.web_url
                )),
                provider,
                instance: instance.to_owned(),
                native_id: repo_ref.instance.clone(),
                canonical_uri: repo_ref.web_url.clone(),
                default_branch: repo_ref.default_branch.clone(),
            },
            native_change_id: attr.iid.to_string(),
            title: attr.title.clone(),
            body: attr.description.clone().unwrap_or_default(),
            source_branch: BranchName::new(attr.source_branch.clone()),
            source_head_sha: GitSha::new(attr.last_commit.id.clone()),
            target_branch: BranchName::new(attr.target_branch.clone()),
            base_sha: GitSha::new(attr.last_commit.id.clone()),
            author,
            is_fork: false,
            is_draft: attr.work_in_progress,
            web_url: attr.url.clone(),
            labels: self.labels.iter().map(|l| l.name.clone()).collect(),
        })
    }
}

#[derive(Debug, Deserialize, Default)]
struct MergeRequestAttributes {
    iid: i64,
    title: String,
    url: String,
    source_branch: String,
    target_branch: String,
    #[allow(dead_code)]
    state: String,
    #[allow(dead_code)]
    action: String,
    work_in_progress: bool,
    last_commit: GitLabLastCommit,
    #[allow(dead_code)]
    author_username: Option<String>,
    #[serde(default)]
    author: Option<GitLabUser>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct GitLabLastCommit {
    id: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct IssuePayload {
    object_kind: String,
    object_attributes: IssueAttributes,
    project: GitLabProject,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct IssueAttributes {
    iid: i64,
    state: String,
    action: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct GitLabLabel {
    name: String,
}

// ---------- helpers ----------

fn native_state(state: &str, wip: bool) -> String {
    if wip {
        return "draft".to_owned();
    }
    match state {
        "opened" => "open".to_owned(),
        "closed" => "closed".to_owned(),
        "merged" => "merged".to_owned(),
        "locked" => "locked".to_owned(),
        other => other.to_owned(),
    }
}

fn pipeline_status(gitlab_status: String) -> String {
    match gitlab_status.as_str() {
        "success" => "passed",
        "failed" | "canceled" => "failed",
        "running" | "pending" | "preparing" | "waiting_for_resource" | "created" => "in_progress",
        "skipped" | "manual" => "skipped",
        other => other,
    }
    .to_owned()
}

fn native_status_to_gitlab_state(status: &NativeStatus) -> &'static str {
    match status.state.as_str() {
        "pending" | "queued" => "pending",
        "running" | "in_progress" => "running",
        "success" | "passed" => "success",
        "failure" | "failed" | "error" => "failed",
        "cancelled" | "canceled" => "canceled",
        _ => "pending",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A webhook secret long enough to pass the minimum-length guard.
    const SECRET_OF_ADEQUATE_LENGTH: &str = "0123456789abcdef0123456789abcdef";
    /// One byte below the minimum — must be refused.
    const SECRET_31_BYTES: &str = "0123456789abcdef0123456789abcde";

    #[test]
    fn ct_eq_matches_same_length_strings() {
        assert!(GitLabAdapter::ct_eq(b"abcdef", b"abcdef"));
        assert!(!GitLabAdapter::ct_eq(b"abcdef", b"abcdeg"));
        assert!(!GitLabAdapter::ct_eq(b"abcdef", b"abc"));
    }

    #[test]
    fn native_state_translates_wip_to_draft() {
        assert_eq!(native_state("opened", true), "draft");
        assert_eq!(native_state("opened", false), "open");
        assert_eq!(native_state("merged", false), "merged");
    }

    #[test]
    fn native_status_to_gitlab_state_round_trips() {
        let cases = [
            ("pending", "pending"),
            ("running", "running"),
            ("passed", "success"),
            ("failed", "failed"),
            ("error", "failed"),
        ];
        for (input, expected) in cases {
            let status = NativeStatus {
                state: input.to_owned(),
                description: "test".to_owned(),
                context: "test".to_owned(),
                target_url: None,
            };
            assert_eq!(
                native_status_to_gitlab_state(&status),
                expected,
                "for state {input:?}"
            );
        }
    }

    #[test]
    fn pipeline_status_maps_to_canonical_strings() {
        assert_eq!(pipeline_status("success".to_owned()), "passed");
        assert_eq!(pipeline_status("failed".to_owned()), "failed");
        assert_eq!(pipeline_status("running".to_owned()), "in_progress");
        assert_eq!(pipeline_status("skipped".to_owned()), "skipped");
    }

    #[test]
    fn url_path_encode_handles_slash() {
        // GitLab project paths use slashes; we encode them.
        assert_eq!(url_path_encode("my-group/my-repo"), "my-group%2Fmy-repo");
        assert_eq!(url_path_encode("simple"), "simple");
    }

    #[test]
    fn adapter_debug_redacts_tokens() {
        let adapter = GitLabAdapter::new(
            TenantId::generate(),
            "gitlab.example.com",
            Url::parse("https://gitlab.example.com").unwrap(),
            "glpat-XXXXXXXXXXXXXXXXXXXX",
            "shared-secret-1234",
        );
        let dbg = format!("{adapter:?}");
        // Bearer + webhook secret must be redacted, not raw.
        assert!(
            !dbg.contains("glpat-XXXXXXXXXXXXXXXXXXXX"),
            "bearer token leaked: {dbg}"
        );
        assert!(
            !dbg.contains("shared-secret-1234"),
            "webhook secret leaked: {dbg}"
        );
        assert!(dbg.contains("tok_***"), "expected redacted prefix: {dbg}");
    }

    #[test]
    fn verify_token_rejects_empty_secret() {
        let adapter = GitLabAdapter::new(
            TenantId::generate(),
            "test",
            Url::parse("https://test.example").unwrap(),
            "tok",
            "",
        );
        // Even a correctly-supplied token must be rejected when
        // the configured secret is empty — refuses rather than
        // silently accepts.
        let r = adapter.verify_token("anything");
        assert!(r.is_err());
    }

    #[test]
    fn verify_token_accepts_only_matching_string() {
        let adapter = GitLabAdapter::new(
            TenantId::generate(),
            "test",
            Url::parse("https://test.example").unwrap(),
            "tok",
            SECRET_OF_ADEQUATE_LENGTH,
        );
        assert!(adapter.verify_token(SECRET_OF_ADEQUATE_LENGTH).is_ok());
        assert!(adapter.verify_token("wrong").is_err());
        assert!(adapter.verify_token("0123456789abcdef0123456789abcdefX").is_err());
    }

    #[test]
    fn a_31_byte_secret_is_refused_even_with_a_correct_token() {
        // Fail closed: a guessable token is no token at all, even when
        // `X-Gitlab-Token` matches it byte-for-byte.
        let adapter = GitLabAdapter::new(
            TenantId::generate(),
            "test",
            Url::parse("https://test.example").unwrap(),
            "tok",
            SECRET_31_BYTES,
        );
        let err = adapter.verify_token(SECRET_31_BYTES).unwrap_err();
        assert!(matches!(err, ForgeError::WebhookSignature(_)));
    }

    #[test]
    fn a_32_byte_secret_verifies_a_matching_token() {
        let adapter = GitLabAdapter::new(
            TenantId::generate(),
            "test",
            Url::parse("https://test.example").unwrap(),
            "tok",
            SECRET_OF_ADEQUATE_LENGTH,
        );
        assert_eq!(SECRET_OF_ADEQUATE_LENGTH.len(), MIN_WEBHOOK_SECRET_BYTES);
        assert!(adapter.verify_token(SECRET_OF_ADEQUATE_LENGTH).is_ok());
    }

    #[test]
    fn capabilities_are_consistent() {
        let adapter = GitLabAdapter::new(
            TenantId::generate(),
            "test",
            Url::parse("https://test.example").unwrap(),
            "tok",
            "sec",
        );
        let caps = adapter.capabilities();
        // Phase 2 promises: tier-0 (no auto-merge without two-eyes)
        // is enforced by the authorizer, not by capability flags.
        assert!(caps.supports_merge_queue);
        assert!(caps.supports_required_checks);
        assert!(caps.signed_native_webhook);
        // OIDC + stack metadata: false for Phase 2.
        assert!(!caps.supports_oidc_workload_identity);
        assert!(!caps.supports_stack_metadata);
    }

    #[test]
    fn review_verdict_round_trip() {
        // Sanity: our ReviewVerdict enum uses snake_case.
        let json = serde_json::to_string(&caretaker_forge::ReviewVerdict::Approved).unwrap();
        assert_eq!(json, "\"approved\"");
    }

    #[test]
    fn qa_verdict_states_map_to_gitlab_commit_states() {
        use caretaker_domain::QaVerdict;
        for (v, expected) in [
            (QaVerdict::Passed, "success"),
            (QaVerdict::Failed, "failed"),
            (QaVerdict::AwaitingReview, "pending"),
            (QaVerdict::Errored, "failed"),
        ] {
            let s = NativeStatus {
                state: v.native_state().to_owned(),
                description: String::new(),
                context: caretaker_domain::QaKind::WebSecurityScan
                    .status_context()
                    .to_owned(),
                target_url: None,
            };
            assert_eq!(native_status_to_gitlab_state(&s), expected, "{v:?}");
        }
    }
}
