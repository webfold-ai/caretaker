//! GitHub adapter — Phase-1 implementation.
//!
//! Targets github.com and self-hosted GitHub Enterprise Server (≥ 3.10).
//! The adapter covers:
//!
//! - Webhook signature verification: `X-Hub-Signature-256` HMAC-SHA256
//!   over the raw body, constant-time-compared against the configured
//!   webhook secret. Fails closed on missing signature or empty
//!   configured secret.
//!
//! - Webhook normalisation: pull_request, push, issues, issue_comment.
//!   PR opened/synchronised → `NormalisedPayload::ChangeOpened` (or
//!   `HeadChanged` for PR sync).
//!
//! - REST API for branches, MRs, comments, status, reviews, checks.
//!   Phase 1: REST v3 (the stable surface). Phase 2: GraphQL for
//!   rulesets + auto-merge.
//!
//! Capability disclosure:
//!
//! | Capability             | GitHub                      |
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

mod app_auth;
mod credential;
pub mod review;
mod review_token;
mod token_slot;
pub use app_auth::{GitHubAppTokenProvider, MintedToken};
pub use credential::{CredentialError, GitHubAppCredential};
pub use token_slot::{
    check_token_slot, sha256_hex, write_token_slot, SlotReceipt, SlotTarget, TokenSlotError, MIN_REMAINING,
    SLOT_MODE,
};

use std::sync::Arc;

use async_trait::async_trait;
use caretaker_forge::error::ForgeResult;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use reqwest::Client;
use serde::Deserialize;
use tracing::{debug, instrument, warn};

use caretaker_domain::identifier::{BranchName, GitSha, TenantId};
use caretaker_domain::{ProviderKind, RepositoryId};
use caretaker_forge::{
    BranchRef, ChangeFilter, ChangeOpenedEvent, CommitOrChange, CreateNativeChange, ForgeAdapter,
    ForgeCapabilities, ForgeError, ListingScope, MergeRequest, NativeChangeRef, NativeChangeSnapshot,
    NativeCheck, NativeCommentRef, NativeInlineReviewComment, NativeRepositoryRef, NativeReview,
    NativeStatus, NormalisedEvent, NormalisedPayload, RebaseOutcome, UpdateNativeChange, VerifiedWebhook,
    MIN_WEBHOOK_SECRET_BYTES,
};

/// The GitHub adapter. It accepts either a static bearer token or a
/// GitHub App installation-token provider, plus the webhook secret.
#[derive(Clone)]
pub struct GitHubAdapter {
    inner: Arc<Inner>,
}

struct Inner {
    /// github.com or the self-hosted host (e.g. https://github.acme.corp).
    base_url: String,
    auth: AuthMethod,
    /// Webhook secret — `X-Hub-Signature-256` is constant-time-
    /// compared against this. Never logged; redacted.
    webhook_secret: String,
    http: Client,
}

enum AuthMethod {
    Bearer(String),
    GitHubApp(GitHubAppTokenProvider),
}

impl Inner {
    async fn access_token(&self) -> Result<String, ForgeError> {
        match &self.auth {
            AuthMethod::Bearer(token) => Ok(token.clone()),
            AuthMethod::GitHubApp(provider) => provider.access_token().await,
        }
    }

    fn auth_kind(&self) -> &'static str {
        match &self.auth {
            AuthMethod::Bearer(_) => "static bearer token [REDACTED]",
            AuthMethod::GitHubApp(_) => "GitHub App installation token [REDACTED]",
        }
    }
}

impl std::fmt::Debug for GitHubAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Compliance evidence: §3.8 — every Debug print of a
        // GitHubAdapter emits a RedactionEvent recording that
        // redaction happened on `bearer_token` and `webhook_secret`.
        // The event records the field name and shape only; the
        // values never enter the evidence stream.
        caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::RedactionEvent(
            caretaker_evidence::RedactionEvent::new("bearer_token", "String", "GitHubAdapter::fmt"),
        ));
        caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::RedactionEvent(
            caretaker_evidence::RedactionEvent::new("webhook_secret", "String", "GitHubAdapter::fmt"),
        ));
        f.debug_struct("GitHubAdapter")
            .field("base_url", &self.inner.base_url)
            .field("auth", &self.inner.auth_kind())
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
            "GitHub webhook secret is shorter than the minimum; every inbound delivery will be refused"
        );
    }
}

impl GitHubAdapter {
    /// Construct a GitHub adapter. `base_url` is github.com (or a
    /// self-hosted instance); `bearer_token` is the API token; the
    /// `webhook_secret` is the shared secret configured under
    /// Repository → Settings → Webhooks.
    pub fn new(
        _tenant_id: TenantId,
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
        webhook_secret: impl Into<String>,
    ) -> Self {
        let webhook_secret = webhook_secret.into();
        warn_if_secret_too_short(&webhook_secret);
        Self {
            inner: Arc::new(Inner {
                base_url: base_url.into(),
                auth: AuthMethod::Bearer(bearer_token.into()),
                webhook_secret,
                http: Client::builder()
                    .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .expect("reqwest client"),
            }),
        }
    }

    /// Construct a GitHub adapter backed by an App installation. Installation
    /// tokens are requested with the smallest permissions supported by the
    /// configured App and refreshed before expiry.
    pub fn with_app(
        _tenant_id: TenantId,
        base_url: impl Into<String>,
        token_provider: GitHubAppTokenProvider,
        webhook_secret: impl Into<String>,
    ) -> Result<Self, ForgeError> {
        let http = Client::builder()
            .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let webhook_secret = webhook_secret.into();
        warn_if_secret_too_short(&webhook_secret);
        Ok(Self {
            inner: Arc::new(Inner {
                base_url: base_url.into(),
                auth: AuthMethod::GitHubApp(token_provider),
                webhook_secret,
                http,
            }),
        })
    }

    fn provider(&self) -> ProviderKind {
        ProviderKind::Github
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

    /// Compute GitHub's HMAC-SHA256 signature for `body` using `secret`.
    /// The signature is hex-encoded; the resulting string is what
    /// `X-Hub-Signature-256` carries.
    fn hmac_sha256_hex(secret: &[u8], body: &[u8]) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
        mac.update(body);
        let bytes = mac.finalize().into_bytes();
        hex::encode(bytes)
    }

    fn verify_signature(&self, signature_header: &str, body: &[u8]) -> Result<(), ForgeError> {
        if self.inner.webhook_secret.is_empty() {
            return Err(ForgeError::WebhookSignature(
                "no webhook secret configured; refusing all deliveries".to_owned(),
            ));
        }
        // Fail closed on a too-short secret: a guessable secret verifies
        // every delivery an attacker can craft, so a correct signature
        // under it means nothing. Same error as a bad signature — the
        // caller (caretakerd) maps both to 401.
        if self.inner.webhook_secret.len() < MIN_WEBHOOK_SECRET_BYTES {
            return Err(ForgeError::WebhookSignature(format!(
                "webhook secret shorter than {MIN_WEBHOOK_SECRET_BYTES} bytes; refusing all deliveries"
            )));
        }
        // Format: "sha256=<hex>". Strip the prefix.
        let sig_hex = signature_header
            .strip_prefix("sha256=")
            .ok_or_else(|| ForgeError::WebhookSignature("missing sha256= prefix".to_owned()))?;
        let expected = Self::hmac_sha256_hex(self.inner.webhook_secret.as_bytes(), body);
        if Self::ct_eq(sig_hex.as_bytes(), expected.as_bytes()) {
            Ok(())
        } else {
            Err(ForgeError::WebhookSignature(
                "X-Hub-Signature-256 mismatch".to_owned(),
            ))
        }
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
            supports_inline_review_comments: true,
            signed_native_webhook: true,
        }
    }

    #[instrument(skip(self, headers, body))]
    async fn verify_webhook(&self, headers: &HeaderMap, body: &[u8]) -> Result<VerifiedWebhook, ForgeError> {
        let event_kind = headers
            .get("X-GitHub-Event")
            .ok_or_else(|| ForgeError::MissingHeader("X-GitHub-Event".to_owned()))?
            .to_str()
            .map_err(|_| ForgeError::MissingHeader("X-GitHub-Event not utf-8".to_owned()))?
            .to_owned();
        let delivery_id = headers
            .get("X-GitHub-Delivery")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let signature = headers
            .get("X-Hub-Signature-256")
            .ok_or_else(|| ForgeError::MissingHeader("X-Hub-Signature-256".to_owned()))?
            .to_str()
            .map_err(|_| ForgeError::WebhookSignature("non-utf8 X-Hub-Signature-256".to_owned()))?;
        self.verify_signature(signature, body)?;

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
            source_kind: self.inner.base_url.clone(),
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
            "push" => {
                debug!("github: push events are reconciled, not normalised for Phase 1");
                let _ = (instance, observed_at);
            }
            "pull_request" => {
                let pr: PullRequestPayload = serde_json::from_value(webhook.body)
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                let change = pr.pull_request.to_change_opened(self.provider(), instance)?;
                let repository_id = change.repository.id.clone();
                let payload = match pr.action.as_str() {
                    "opened" | "reopened" => NormalisedPayload::ChangeOpened(change),
                    "synchronize" | "edited" => NormalisedPayload::ChangeRevisionUpdated(change),
                    "closed" if pr.pull_request.merged => NormalisedPayload::ChangeMerged {
                        repository_id: repository_id.clone(),
                        native_change_id: pr.number.to_string(),
                        resulting_sha: GitSha::new(
                            pr.pull_request.merge_commit_sha.clone().unwrap_or_default(),
                        ),
                    },
                    "closed" => NormalisedPayload::ChangeClosed {
                        repository_id,
                        native_change_id: pr.number.to_string(),
                        reason: Some("closed on GitHub".to_owned()),
                    },
                    _ => NormalisedPayload::Unknown {
                        raw_event_kind: format!("pull_request.{}", pr.action),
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
            "issues" => {
                let issue: IssuePayload = serde_json::from_value(webhook.body)
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                debug!(
                    issue_number = issue.issue.number,
                    action = %issue.action,
                    "github: issue event accepted (Phase 2 will normalise)"
                );
            }
            other => {
                debug!(event = %other, "github: event kind not yet normalised; skipping");
            }
        }
        Ok(out)
    }

    async fn list_repositories(&self, scope: ListingScope) -> Result<Vec<NativeRepositoryRef>, ForgeError> {
        let (filter, _label) = match scope {
            ListingScope::User { handle } => (format!("affiliation=owner&username={handle}"), "user"),
            ListingScope::Organisation { slug } => {
                (format!("affiliation=organization_member&org={slug}"), "org")
            }
            ListingScope::Group { id } => (format!("affiliation=organization_member&org={id}"), "group"),
            ListingScope::Namespace { slug, .. } => {
                (format!("affiliation=organization_member&org={slug}"), "namespace")
            }
            ListingScope::All => ("affiliation=collaborator&per_page=50".to_owned(), "all"),
        };
        let url = format!(
            "{}/user/repos?{filter}&per_page=50",
            self.inner.base_url.trim_end_matches('/')
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let repos: Vec<GitHubRepo> = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(repos
            .into_iter()
            .map(|r| r.into_native(self.provider()))
            .collect())
    }

    async fn get_repository(&self, repo: NativeRepositoryRef) -> Result<NativeRepositoryRef, ForgeError> {
        let url = format!(
            "{}/repos/{}",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let r: GitHubRepo = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(r.into_native(self.provider()))
    }

    #[allow(clippy::unnecessary_filter_map)]
    async fn list_changes(
        &self,
        repo: NativeRepositoryRef,
        filter: ChangeFilter,
        cursor: Option<String>,
    ) -> Result<Vec<NativeChangeSnapshot>, ForgeError> {
        let mut url = format!(
            "{}/repos/{}/pulls?per_page=50&state=all",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        if let Some(states) = filter.state.as_ref() {
            // GitHub accepts a single `state`; we map the first one.
            let q: Option<&str> = states
                .iter()
                .filter_map(|s| match s.as_str() {
                    "open" | "opened" => Some("open"),
                    "closed" => Some("closed"),
                    "merged" => Some("closed"),
                    "all" => Some("all"),
                    other => Some(other),
                })
                .next();
            if let Some(q) = q {
                url.push_str(&format!("&state={q}"));
            }
        }
        if let Some(cursor) = cursor {
            url.push_str(&format!("&page={cursor}"));
        }
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let prs: Vec<GitHubPullRequest> = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(prs
            .into_iter()
            .map(|pr| pr.into_snapshot(self.provider(), repo.clone()))
            .collect())
    }

    async fn get_change(&self, change: NativeChangeRef) -> Result<NativeChangeSnapshot, ForgeError> {
        let url = format!(
            "{}/repos/{}/pulls/{}",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let pr: GitHubPullRequest = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        let (default_branch, web_url, clone_url) = {
            let r = &pr.base.repo;
            (r.default_branch.clone(), r.html_url.clone(), r.clone_url.clone())
        };
        let repo = NativeRepositoryRef {
            provider: change.provider,
            instance: if pr.base.repo.full_name.is_empty() {
                format!("{}/{}", pr.base.repo.owner.login, pr.base.repo.name)
            } else {
                pr.base.repo.full_name.clone()
            },
            native_id: pr.base.repo.id.to_string(),
            namespace: pr.base.repo.owner.login.clone(),
            name: pr.base.repo.name.clone(),
            default_branch: BranchName::new(default_branch),
            web_url,
            clone_url,
        };
        Ok(pr.into_snapshot(self.provider(), repo))
    }

    async fn repository_archive(
        &self,
        repo: NativeRepositoryRef,
        sha: GitSha,
    ) -> Result<bytes::Bytes, ForgeError> {
        if repo.provider != self.provider()
            || repo.namespace.is_empty()
            || repo.name.is_empty()
            || sha.as_str().parse::<GitSha>().is_err()
        {
            return Err(ForgeError::Other("invalid GitHub archive reference".to_owned()));
        }
        let mut url = url::Url::parse(&self.inner.base_url)
            .map_err(|error| ForgeError::Other(format!("invalid GitHub API base URL: {error}")))?;
        url.path_segments_mut()
            .map_err(|_| ForgeError::Other("GitHub API base URL cannot accept path segments".to_owned()))?
            .pop_if_empty()
            .extend([
                "repos",
                repo.namespace.as_str(),
                repo.name.as_str(),
                "tarball",
                sha.as_str(),
            ]);
        let response = self
            .inner
            .http
            .get(url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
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
        if requires_attested_publication(&repo.instance) {
            return Err(ForgeError::Unsupported {
                capability: "requires_attested_git_publication",
            });
        }
        let url = format!(
            "{}/repos/{}/git/refs",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        let body = serde_json::json!({
            "ref": format!("refs/heads/{}", branch.as_str()),
            "sha": from.as_str(),
        });
        let resp = self
            .inner
            .http
            .post(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&body)
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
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
        let url = format!(
            "{}/repos/{}/pulls",
            self.inner.base_url.trim_end_matches('/'),
            input.repository.instance
        );
        let body = serde_json::json!({
            "title": input.title,
            "body": input.body,
            "head": input.source_branch.as_str(),
            "base": input.target_branch.as_str(),
            "draft": requires_attested_publication(&input.repository.instance),
        });
        let resp = self
            .inner
            .http
            .post(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&body)
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let pr: GitHubPullRequest = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(NativeChangeRef {
            provider: self.provider(),
            instance: input.repository.instance,
            native_id: pr.number.to_string(),
            web_url: pr.html_url,
        })
    }

    async fn update_change(
        &self,
        change: NativeChangeRef,
        patch: UpdateNativeChange,
    ) -> Result<(), ForgeError> {
        let url = format!(
            "{}/repos/{}/pulls/{}",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let mut body = serde_json::Map::new();
        if let Some(t) = patch.title {
            body.insert("title".into(), serde_json::Value::String(t));
        }
        if let Some(b) = patch.body {
            body.insert("body".into(), serde_json::Value::String(b));
        }
        let resp = self
            .inner
            .http
            .patch(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&body)
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    async fn get_reviews(&self, change: NativeChangeRef) -> Result<Vec<NativeReview>, ForgeError> {
        let url = format!(
            "{}/repos/{}/pulls/{}/reviews",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let reviews: Vec<GitHubReview> = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(reviews
            .into_iter()
            .map(|r| NativeReview {
                reviewer: r.user.login,
                verdict: match r.state.as_str() {
                    "APPROVED" => "approved".to_owned(),
                    "CHANGES_REQUESTED" => "changes_requested".to_owned(),
                    "COMMENTED" => "commented".to_owned(),
                    "DISMISSED" => "dismissed".to_owned(),
                    other => other.to_lowercase(),
                },
                at_head_sha: r.commit_id.map(GitSha::new),
                submitted_at: r.submitted_at.unwrap_or_else(Utc::now),
            })
            .collect())
    }

    async fn get_checks(&self, change: NativeChangeRef) -> Result<Vec<NativeCheck>, ForgeError> {
        // GitHub check runs come back from the Checks API.
        let url = format!(
            "{}/repos/{}/commits/{}/check-runs?per_page=50",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let runs: GitHubCheckRuns = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(runs
            .check_runs
            .into_iter()
            .map(|r| NativeCheck {
                external_id: r.id.to_string(),
                name: r.name,
                kind: "check_run".to_owned(),
                status: check_run_status(r.status.clone(), r.conclusion.clone()),
                conclusion: r.conclusion.clone(),
                details_url: r.details_url,
                started_at: r.started_at,
                completed_at: r.completed_at,
            })
            .collect())
    }

    async fn publish_status(&self, target: CommitOrChange, status: NativeStatus) -> Result<(), ForgeError> {
        let (project, sha) = match &target {
            CommitOrChange::Commit { repository, sha } => {
                (repository.instance.clone(), sha.as_str().to_owned())
            }
            CommitOrChange::Change(change) => {
                let url = format!(
                    "{}/repos/{}/pulls/{}",
                    self.inner.base_url.trim_end_matches('/'),
                    change.instance,
                    change.native_id
                );
                let resp = self
                    .inner
                    .http
                    .get(&url)
                    .bearer_auth(self.inner.access_token().await?)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2026-03-10")
                    .send()
                    .await
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(ForgeError::Provider {
                        status: resp.status().as_u16(),
                        body: resp.text().await.unwrap_or_default(),
                    });
                }
                let pr: GitHubPullRequest = resp
                    .json()
                    .await
                    .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
                (change.instance.clone(), pr.head.sha)
            }
        };
        let url = format!(
            "{}/repos/{project}/statuses/{sha}",
            self.inner.base_url.trim_end_matches('/'),
        );
        let body = serde_json::json!({
            "state": native_status_to_github_state(&status),
            "description": status.description,
            "context": status.context,
            "target_url": status.target_url,
        });
        let resp = self
            .inner
            .http
            .post(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&body)
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    async fn comment(&self, change: NativeChangeRef, body: String) -> Result<NativeCommentRef, ForgeError> {
        let url = format!(
            "{}/repos/{}/issues/{}/comments",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let resp = self
            .inner
            .http
            .post(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&serde_json::json!({ "body": body }))
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let c: GitHubComment = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(NativeCommentRef {
            native_id: c.id.to_string(),
            web_url: c.html_url,
        })
    }

    async fn inline_review_comment(
        &self,
        change: NativeChangeRef,
        comment: NativeInlineReviewComment,
    ) -> Result<NativeCommentRef, ForgeError> {
        if comment.line == 0 || comment.body.trim().is_empty() {
            return Err(ForgeError::Other("inline review comment is invalid".to_owned()));
        }
        let url = format!(
            "{}/repos/{}/pulls/{}/comments",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let body = serde_json::json!({
            "body": comment.body,
            "commit_id": comment.head_sha.as_str(),
            "path": comment.path.as_str(),
            "side": "RIGHT",
            "line": comment.line,
        });
        let response = self
            .inner
            .http
            .post(url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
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
        let comment: GitHubComment = response
            .json()
            .await
            .map_err(|error| ForgeError::MalformedBody(error.to_string()))?;
        Ok(NativeCommentRef {
            native_id: comment.id.to_string(),
            web_url: comment.html_url,
        })
    }

    async fn rebase(&self, change: NativeChangeRef) -> Result<RebaseOutcome, ForgeError> {
        if requires_attested_publication(&change.instance) {
            return Err(ForgeError::Unsupported {
                capability: "requires_attested_git_publication",
            });
        }
        let url = format!(
            "{}/repos/{}/pulls/{}/update-branch",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let resp = self
            .inner
            .http
            .put(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&serde_json::json!({ "expected_head_sha": "" }))
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        match resp.status().as_u16() {
            200..=299 => Ok(RebaseOutcome::Success {
                new_head_sha: GitSha::new(""),
            }),
            422 => Ok(RebaseOutcome::Conflict {
                message: "merge conflicts".to_owned(),
            }),
            _ => Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            }),
        }
    }

    async fn merge(
        &self,
        change: NativeChangeRef,
        request: MergeRequest,
    ) -> Result<caretaker_forge::MergeOutcome, ForgeError> {
        let url = format!(
            "{}/repos/{}/pulls/{}/merge",
            self.inner.base_url.trim_end_matches('/'),
            change.instance,
            change.native_id
        );
        let body = serde_json::json!({
            "commit_title": request.commit_message,
            "merge_method": match request.method.as_str() {
                "squash" => "squash",
                "rebase" => "rebase",
                _ => "merge",
            },
            "sha": request.expected_head_sha.as_str(),
        });
        let resp = self
            .inner
            .http
            .put(&url)
            .bearer_auth(self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&body)
            .send()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        // GitHub returns 200 + a Merge response; the resulting SHA is in
        // `sha`. Phase 2 will parse it.
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        let sha = v.get("sha").and_then(|s| s.as_str()).unwrap_or("").to_owned();
        Ok(caretaker_forge::MergeOutcome::Success {
            resulting_sha: GitSha::new(sha),
        })
    }

    async fn branch_head_sha(&self, repo: &NativeRepositoryRef) -> ForgeResult<GitSha> {
        let url = format!(
            "{}/repos/{}/git/ref/heads/{}",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance,
            repo.default_branch.as_str()
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(&self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        let sha = v
            .get("object")
            .and_then(|o| o.get("sha"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_owned();
        if sha.is_empty() {
            return Err(ForgeError::MalformedBody(
                "git ref response missing object.sha".to_owned(),
            ));
        }
        Ok(GitSha::new(sha))
    }

    async fn get_file(&self, repo: &NativeRepositoryRef, path: &str) -> ForgeResult<Option<String>> {
        let url = format!(
            "{}/repos/{}/contents/{path}",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(&self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        let encoded = v.get("content").and_then(|c| c.as_str()).unwrap_or("").to_owned();
        if encoded.is_empty() {
            return Err(ForgeError::MalformedBody(
                "contents response missing content".to_owned(),
            ));
        }
        // Contents API embeds newlines in the base64 payload; strip them.
        let cleaned: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .map_err(|e| ForgeError::MalformedBody(format!("base64 decode: {e}")))?;
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| ForgeError::MalformedBody(format!("file is not utf-8: {e}")))
    }

    async fn put_file(
        &self,
        repo: &NativeRepositoryRef,
        branch: &BranchName,
        path: &str,
        message: &str,
        content: &str,
    ) -> ForgeResult<()> {
        if requires_attested_publication(&repo.instance) {
            return Err(ForgeError::Unsupported {
                capability: "requires_attested_git_publication",
            });
        }
        let existing_sha = match self.get_contents_file_sha(repo, path).await {
            Ok(sha) => sha,
            Err(caretaker_forge::ForgeError::Unsupported { .. }) => None,
            Err(e) => return Err(e),
        };
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
        let mut body = serde_json::json!({
            "message": message,
            "content": encoded,
            "branch": branch.as_str(),
        });
        if let Some(sha) = existing_sha {
            body["sha"] = serde_json::Value::String(sha);
        }
        let url = format!(
            "{}/repos/{}/contents/{path}",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        let resp = self
            .inner
            .http
            .put(&url)
            .bearer_auth(&self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    async fn upsert_branch_ruleset(
        &self,
        repo: &NativeRepositoryRef,
        ruleset: &caretaker_forge::BranchRuleset,
    ) -> ForgeResult<caretaker_forge::RulesetRef> {
        let base = format!(
            "{}/repos/{}/rulesets",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        let list = self
            .inner
            .http
            .get(&base)
            .bearer_auth(&self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if !list.status().is_success() {
            return Err(ForgeError::Provider {
                status: list.status().as_u16(),
                body: list.text().await.unwrap_or_default(),
            });
        }
        let existing: Vec<serde_json::Value> = list
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        let found = existing
            .iter()
            .find(|r| r.get("name").and_then(|n| n.as_str()) == Some(ruleset.name.as_str()))
            .and_then(|r| r.get("id").and_then(|i| i.as_i64()));
        let resp = match found {
            Some(id) => {
                let url = format!("{base}/{id}");
                self.inner
                    .http
                    .put(&url)
                    .bearer_auth(&self.inner.access_token().await?)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .json(&ruleset.payload)
                    .send()
                    .await?
            }
            None => {
                let mut payload = ruleset.payload.clone();
                payload["name"] = serde_json::Value::String(ruleset.name.clone());
                self.inner
                    .http
                    .post(&base)
                    .bearer_auth(&self.inner.access_token().await?)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .json(&payload)
                    .send()
                    .await?
            }
        };
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let created: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(caretaker_forge::RulesetRef {
            native_id: created
                .get("id")
                .and_then(|i| i.as_i64())
                .map(|i| i.to_string())
                .unwrap_or_default(),
            name: ruleset.name.clone(),
            created: found.is_none(),
        })
    }

    async fn get_branch_ruleset(
        &self,
        repo: &NativeRepositoryRef,
        name: &str,
    ) -> ForgeResult<Option<serde_json::Value>> {
        let base = format!(
            "{}/repos/{}/rulesets",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        let list = self
            .inner
            .http
            .get(&base)
            .bearer_auth(&self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if !list.status().is_success() {
            return Err(ForgeError::Provider {
                status: list.status().as_u16(),
                body: list.text().await.unwrap_or_default(),
            });
        }
        let existing: Vec<serde_json::Value> = list
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        let id = existing
            .iter()
            .find(|r| r.get("name").and_then(|n| n.as_str()) == Some(name))
            .and_then(|r| r.get("id").and_then(|i| i.as_i64()));
        let Some(id) = id else {
            return Ok(None);
        };
        let url = format!("{base}/{id}");
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(&self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(Some(v))
    }
}

// ---------- API types ----------

impl GitHubAdapter {
    /// Return the existing blob SHA for a file on the default branch, or
    /// `None` when the file is absent (Contents API commit PUT requires
    /// the sha of the file being replaced).
    async fn get_contents_file_sha(
        &self,
        repo: &NativeRepositoryRef,
        path: &str,
    ) -> ForgeResult<Option<String>> {
        let url = format!(
            "{}/repos/{}/contents/{path}",
            self.inner.base_url.trim_end_matches('/'),
            repo.instance
        );
        let resp = self
            .inner
            .http
            .get(&url)
            .bearer_auth(&self.inner.access_token().await?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(ForgeError::Provider {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ForgeError::MalformedBody(e.to_string()))?;
        Ok(v.get("sha").and_then(|s| s.as_str()).map(|s| s.to_owned()))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct GitHubRepo {
    id: i64,
    full_name: String,
    name: String,
    owner: GitHubUser,
    html_url: String,
    #[serde(default)]
    default_branch: String,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    clone_url: String,
}

impl GitHubRepo {
    fn into_native(self, provider: ProviderKind) -> NativeRepositoryRef {
        let (namespace, name) = match self.full_name.split_once('/') {
            Some((ns, nm)) => (ns.to_owned(), nm.to_owned()),
            None => (self.owner.login.clone(), self.name.clone()),
        };
        let default_branch = if self.default_branch.is_empty() {
            BranchName::new("main".to_owned())
        } else {
            BranchName::new(self.default_branch.clone())
        };
        let _ = self.archived;
        NativeRepositoryRef {
            provider,
            instance: self.full_name.clone(),
            native_id: self.id.to_string(),
            namespace,
            name,
            default_branch,
            web_url: self.html_url.clone(),
            clone_url: self.clone_url,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct GitHubUser {
    login: String,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubPullRequest {
    number: i64,
    title: String,
    #[serde(default)]
    body: Option<String>,
    state: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    merge_commit_sha: Option<String>,
    head: GitHubPullRequestEnd,
    base: GitHubPullRequestEnd,
    html_url: String,
    #[serde(default)]
    user: Option<GitHubUser>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubPullRequestEnd {
    #[serde(rename = "ref")]
    branch_name: String,
    sha: String,
    repo: GitHubRepoLite,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubRepoLite {
    id: i64,
    name: String,
    #[serde(default)]
    full_name: String,
    owner: GitHubUser,
    html_url: String,
    #[serde(default)]
    default_branch: String,
    #[serde(default)]
    clone_url: String,
}

impl GitHubPullRequest {
    fn into_snapshot(self, _provider: ProviderKind, repo: NativeRepositoryRef) -> NativeChangeSnapshot {
        NativeChangeSnapshot {
            repository: repo,
            native_change_id: self.number.to_string(),
            kind: "pull_request".to_owned(),
            title: self.title,
            state: native_state(self.state.as_str(), self.draft),
            source_branch: BranchName::new(self.head.branch_name),
            source_head_sha: GitSha::new(self.head.sha.clone()),
            target_branch: BranchName::new(self.base.branch_name),
            base_sha: GitSha::new(self.base.sha.clone()),
            diff_start_sha: None,
            mergeable: true,
            merged: self.merged,
            web_url: self.html_url,
            labels: Vec::new(),
            assignees: Vec::new(),
            requested_reviewers: Vec::new(),
        }
    }

    fn to_change_opened(
        &self,
        provider: ProviderKind,
        instance: &str,
    ) -> Result<ChangeOpenedEvent, ForgeError> {
        let author = self
            .user
            .as_ref()
            .map(|u| u.login.clone())
            .unwrap_or_else(|| "unknown".to_owned());
        Ok(ChangeOpenedEvent {
            repository: caretaker_domain::RepositoryRef {
                id: RepositoryId::from_stable_key(&format!(
                    "{}\0{instance}\0{}",
                    provider.as_str(),
                    self.base.repo.html_url
                )),
                provider,
                instance: instance.to_owned(),
                native_id: if self.base.repo.full_name.is_empty() {
                    format!("{}/{}", self.base.repo.owner.login, self.base.repo.name)
                } else {
                    self.base.repo.full_name.clone()
                },
                canonical_uri: self.base.repo.html_url.clone(),
                default_branch: BranchName::new(if self.base.repo.default_branch.is_empty() {
                    "main".to_owned()
                } else {
                    self.base.repo.default_branch.clone()
                }),
            },
            native_change_id: self.number.to_string(),
            title: self.title.clone(),
            body: self.body.clone().unwrap_or_default(),
            source_branch: BranchName::new(self.head.branch_name.clone()),
            source_head_sha: GitSha::new(self.head.sha.clone()),
            target_branch: BranchName::new(self.base.branch_name.clone()),
            base_sha: GitSha::new(self.base.sha.clone()),
            author,
            is_fork: false,
            is_draft: self.draft,
            web_url: self.html_url.clone(),
            labels: Vec::new(),
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubReview {
    user: GitHubUser,
    state: String,
    #[serde(default)]
    commit_id: Option<String>,
    #[serde(default)]
    submitted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubCheckRuns {
    check_runs: Vec<GitHubCheckRun>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubCheckRun {
    id: i64,
    name: String,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    details_url: Option<String>,
    #[serde(default)]
    started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubComment {
    id: i64,
    html_url: String,
}

// ---------- webhook payload types ----------

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
struct PullRequestPayload {
    action: String,
    number: i64,
    pull_request: GitHubPullRequest,
    #[serde(default)]
    #[allow(dead_code)]
    repository: GitHubRepo,
    #[serde(default)]
    #[allow(dead_code)]
    sender: Option<GitHubUser>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
struct IssuePayload {
    action: String,
    issue: GitHubIssueLite,
    #[serde(default)]
    #[allow(dead_code)]
    repository: GitHubRepo,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubIssueLite {
    number: i64,
    #[allow(dead_code)]
    title: String,
}

// ---------- helpers ----------

fn native_state(state: &str, draft: bool) -> String {
    if draft {
        return "draft".to_owned();
    }
    match state {
        "open" => "open".to_owned(),
        "closed" => "closed".to_owned(),
        "merged" => "merged".to_owned(),
        other => other.to_owned(),
    }
}

fn check_run_status(status: String, conclusion: Option<String>) -> String {
    let s = match conclusion.as_deref() {
        Some("success") => "passed",
        Some("failure") | Some("cancelled") | Some("timed_out") => "failed",
        Some("neutral") | Some("skipped") | Some("stale") => "skipped",
        Some("action_required") => "action_required",
        _ => match status.as_str() {
            "queued" | "waiting" | "pending" | "requested" => "in_progress",
            "in_progress" => "in_progress",
            "completed" => "completed",
            _ => "in_progress",
        },
    };
    s.to_owned()
}

fn native_status_to_github_state(status: &NativeStatus) -> &'static str {
    // GitHub commit-status states: pending, success, error, failure.
    match status.state.as_str() {
        "pending" | "queued" => "pending",
        "running" | "in_progress" => "pending",
        "success" | "passed" => "success",
        "failure" | "failed" => "failure",
        "error" => "error",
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
        assert!(GitHubAdapter::ct_eq(b"abcdef", b"abcdef"));
        assert!(!GitHubAdapter::ct_eq(b"abcdef", b"abcdeg"));
        assert!(!GitHubAdapter::ct_eq(b"abcdef", b"abc"));
    }

    #[test]
    fn hmac_sha256_is_stable() {
        // Anchor: HMAC-SHA256 of "hello" with key "key" is a known constant.
        // (Pin: any drift here means the signature verification is broken.)
        let sig = GitHubAdapter::hmac_sha256_hex(b"key", b"hello");
        assert_eq!(
            sig,
            "9307b3b915efb5171ff14d8cb55fbcc798c6c0ef1456d66ded1a6aa723a58b7b"
        );
    }

    #[test]
    fn verify_signature_accepts_matching_string() {
        let adapter = GitHubAdapter::new(
            TenantId::generate(),
            "https://api.github.com",
            "ghp_xxx",
            SECRET_OF_ADEQUATE_LENGTH,
        );
        // Compute the expected signature for "test body"
        let body = b"test body";
        let expected = format!(
            "sha256={}",
            GitHubAdapter::hmac_sha256_hex(SECRET_OF_ADEQUATE_LENGTH.as_bytes(), body)
        );
        assert!(adapter.verify_signature(&expected, body).is_ok());
    }

    #[test]
    fn verify_signature_rejects_mismatch() {
        let adapter = GitHubAdapter::new(
            TenantId::generate(),
            "https://api.github.com",
            "ghp_xxx",
            SECRET_OF_ADEQUATE_LENGTH,
        );
        assert!(adapter.verify_signature("sha256=deadbeef", b"body").is_err());
    }

    #[test]
    fn verify_signature_rejects_empty_secret() {
        let adapter = GitHubAdapter::new(TenantId::generate(), "https://api.github.com", "tok", "");
        assert!(adapter.verify_signature("sha256=abcd", b"body").is_err());
    }

    #[test]
    fn verify_signature_requires_sha256_prefix() {
        let adapter = GitHubAdapter::new(
            TenantId::generate(),
            "https://api.github.com",
            "tok",
            SECRET_OF_ADEQUATE_LENGTH,
        );
        // Same hex, no prefix.
        let sig = GitHubAdapter::hmac_sha256_hex(SECRET_OF_ADEQUATE_LENGTH.as_bytes(), b"body");
        assert!(adapter.verify_signature(&sig, b"body").is_err());
    }

    #[test]
    fn a_31_byte_secret_is_refused_even_with_a_correct_signature() {
        // Fail closed: a guessable secret must not verify, even when the
        // `X-Hub-Signature-256` it produces is byte-correct.
        let adapter = GitHubAdapter::new(
            TenantId::generate(),
            "https://api.github.com",
            "ghp_xxx",
            SECRET_31_BYTES,
        );
        let body = b"test body";
        let correct = format!(
            "sha256={}",
            GitHubAdapter::hmac_sha256_hex(SECRET_31_BYTES.as_bytes(), body)
        );
        let err = adapter.verify_signature(&correct, body).unwrap_err();
        assert!(matches!(err, ForgeError::WebhookSignature(_)));
    }

    #[test]
    fn a_32_byte_secret_verifies_a_valid_signature() {
        let adapter = GitHubAdapter::new(
            TenantId::generate(),
            "https://api.github.com",
            "ghp_xxx",
            SECRET_OF_ADEQUATE_LENGTH,
        );
        assert_eq!(
            SECRET_OF_ADEQUATE_LENGTH.len(),
            MIN_WEBHOOK_SECRET_BYTES,
            "the boundary fixture must be exactly at the minimum"
        );
        let body = b"test body";
        let sig = format!(
            "sha256={}",
            GitHubAdapter::hmac_sha256_hex(SECRET_OF_ADEQUATE_LENGTH.as_bytes(), body)
        );
        assert!(adapter.verify_signature(&sig, body).is_ok());
    }

    #[test]
    fn adapter_debug_redacts_tokens() {
        let adapter = GitHubAdapter::new(
            TenantId::generate(),
            "https://api.github.com",
            "ghp_XXXXXXXXXXXXXXXXXXXX",
            "shared-secret-1234",
        );
        let dbg = format!("{adapter:?}");
        assert!(
            !dbg.contains("ghp_XXXXXXXXXXXXXXXXXXXX"),
            "bearer token leaked: {dbg}"
        );
        assert!(
            !dbg.contains("shared-secret-1234"),
            "webhook secret leaked: {dbg}"
        );
        assert!(dbg.contains("tok_***"));
    }

    #[test]
    fn native_state_translates_draft() {
        assert_eq!(native_state("open", true), "draft");
        assert_eq!(native_state("closed", false), "closed");
    }

    #[test]
    fn check_run_status_maps_conclusions() {
        assert_eq!(
            check_run_status("completed".to_owned(), Some("success".to_owned())),
            "passed"
        );
        assert_eq!(
            check_run_status("completed".to_owned(), Some("failure".to_owned())),
            "failed"
        );
        assert_eq!(check_run_status("in_progress".to_owned(), None), "in_progress");
    }

    #[test]
    fn native_status_to_github_state_round_trips() {
        let cases = [
            ("pending", "pending"),
            ("passed", "success"),
            ("failed", "failure"),
            ("error", "error"),
        ];
        for (input, expected) in cases {
            let s = NativeStatus {
                state: input.to_owned(),
                description: "test".to_owned(),
                context: "test".to_owned(),
                target_url: None,
            };
            assert_eq!(native_status_to_github_state(&s), expected, "for state {input:?}");
        }
    }

    #[test]
    fn qa_verdict_states_map_to_github_commit_states() {
        use caretaker_domain::QaVerdict;
        for (v, expected) in [
            (QaVerdict::Passed, "success"),
            (QaVerdict::Failed, "failure"),
            (QaVerdict::AwaitingReview, "pending"),
            (QaVerdict::Errored, "error"),
        ] {
            let s = NativeStatus {
                state: v.native_state().to_owned(),
                description: String::new(),
                context: caretaker_domain::QaKind::VisualRegression
                    .status_context()
                    .to_owned(),
                target_url: None,
            };
            assert_eq!(native_status_to_github_state(&s), expected, "{v:?}");
        }
    }
}

// A GitHub installation token authorises transport only. Direct Contents writes,
// branch creation and server-side rewrites skip the host's object verifier.
fn requires_attested_publication(instance: &str) -> bool {
    let owner = instance.split('/').next().unwrap_or_default();
    owner.eq_ignore_ascii_case("webfold-ai")
        || owner.eq_ignore_ascii_case("tasmanian-cloud")
        || std::path::Path::new("/etc/fleetsec/authority.json")
            .try_exists()
            .unwrap_or(true)
}

#[test]
fn fleet_owners_require_attested_publication() {
    assert!(requires_attested_publication("Webfold-AI/apeiron"));
    assert!(requires_attested_publication("tasmanian-cloud/project"));
}
