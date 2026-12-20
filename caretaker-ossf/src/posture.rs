//! SCM posture checks, beside the OpenSSF Scorecard measurement.
//!
//! Ported from the **ideas** in chain-bench's source-code group (Apache-2.0):
//! organization MFA, token scopes, inactive members and secret scanning for
//! the repositories the pipelines run in. chain-bench's Rego text was not
//! copied: each check here is written from the GitHub REST API's documented
//! fields and the check's stated intent. Its public CIS Software Supply Chain
//! benchmark is cited by group, not by fabricated control number.
//!
//! # Shape
//!
//! A read produces a [`PostureSnapshot`] (the facts); [`evaluate`] turns it
//! into one [`PostureRow`] per check. The row is the same shape as the
//! peregrine-sre probe row: a [`PostureSource`] with integration, endpoint,
//! query, time window and `retrieved_at`; `proves`; a mandatory
//! `does_not_prove`; `next_safe_step`; severity; compliance references; the
//! evidence; and `side_effect` (`read_only` for every row this module can
//! build - it has no write path).
//!
//! # Honesty
//!
//! A missing field is `Unknown`, never `Passed`: an absent MFA setting, a
//! token with no scope header (fine-grained tokens have none), a member whose
//! last activity was not returned, or a repository whose security settings
//! are not visible. Only a complete read can pass.
//!
//! # Reads
//!
//! [`read_snapshot`] is the only live path and takes a [`PostureHttp`]:
//! `GET /orgs/{org}`, `GET /orgs/{org}/members`, `GET /users/{login}/events/public`
//! (one event) and `GET /repos/{owner}/{repo}`. [`ReqwestHttp`] is the GitHub
//! implementation; tests inject a fake and never need a credential.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

/// Days without a public event after which a member is inactive.
pub const INACTIVE_MEMBER_DAYS: i64 = 90;
/// Most members examined.
pub const MAX_MEMBERS: usize = 500;
/// Most member pages followed (100 per page).
pub const MAX_MEMBER_PAGES: usize = 10;
/// Most repositories examined.
pub const MAX_REPOSITORIES: usize = 500;
/// Largest accepted API body.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// GitHub's API base.
pub const GITHUB_API: &str = "https://api.github.com";

/// Classic-token scopes a read-only posture reader may hold. Anything else is
/// a write or administrative capability and fails `scm-token-scopes`.
pub const READ_SCOPES: &[&str] = &[
    "read:org",
    "read:user",
    "read:packages",
    "read:discussion",
    "read:project",
    "read:audit_log",
    "security_events",
    "user:email",
];

/// One token scope's worth of text.
pub const MAX_SCOPE_CHARS: usize = 64;

/// Verdict of one posture check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureStatus {
    /// Read completely and the condition does not hold.
    Passed,
    /// Read showed the condition.
    Failed,
    /// Evidence missing or incomplete; never a pass.
    Unknown,
    /// Not run (no credential, no permission).
    Skipped,
}

impl PostureStatus {
    /// Only `Passed` counts as a pass.
    pub fn counts_as_passed(self) -> bool {
        self == PostureStatus::Passed
    }
}

/// How bad the condition is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureSeverity {
    /// Account-wide compromise path.
    Critical,
    /// A real exposure.
    High,
    /// Hardening gap.
    Medium,
    /// Hygiene.
    Low,
}

/// What a recommended step may change. The same ladder as the SRE probe
/// contract (`read_only < write_external`); this module can only build
/// `read_only` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureSideEffect {
    /// Reads only.
    ReadOnly,
    /// Changes the forge (a proposal for an approved act, never this module).
    WriteExternal,
}

/// Start/end of the data a read covered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureTimeWindow {
    /// Inclusive start, RFC 3339.
    pub start: Option<String>,
    /// Inclusive end, RFC 3339.
    pub end: Option<String>,
}

/// Where a row's facts came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureSource {
    /// Forge (`github`).
    pub integration: String,
    /// Endpoint or operation (`github:GET /orgs/{org}`).
    pub endpoint: String,
    /// The query/filter, if any.
    pub query: Option<String>,
    /// The covered window (a snapshot is a zero-width window at the read).
    pub time_window: Option<PostureTimeWindow>,
    /// RFC 3339 retrieval time.
    pub retrieved_at: String,
}

/// One posture check's row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureRow {
    /// Stable id (`scm-mfa-required`).
    pub id: String,
    /// One-line title.
    pub title: String,
    /// Verdict.
    pub status: PostureStatus,
    /// Provenance.
    pub source: PostureSource,
    /// What the read returned.
    pub proves: String,
    /// What it does not prove.
    pub does_not_prove: String,
    /// Next step, as a proposal.
    pub next_safe_step: String,
    /// Severity when the condition holds.
    pub severity: PostureSeverity,
    /// Benchmark references.
    pub compliance: Vec<String>,
    /// The read's evidence.
    pub evidence: Value,
    /// Always `read_only` here.
    pub side_effect: PostureSideEffect,
}

impl PostureRow {
    /// Check the invariants every row must hold.
    pub fn validate(&self) -> Result<(), String> {
        if self.side_effect != PostureSideEffect::ReadOnly {
            return Err(format!("{}: a posture row must be read_only", self.id));
        }
        if self.proves.trim().is_empty() {
            return Err(format!("{}: proves must not be empty", self.id));
        }
        if self.does_not_prove.trim().is_empty() {
            return Err(format!("{}: does_not_prove must not be empty", self.id));
        }
        if self.status == PostureStatus::Failed && self.evidence.is_null() {
            return Err(format!("{}: a failed check must carry evidence", self.id));
        }
        Ok(())
    }
}

/// One member and the last public activity seen, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberActivity {
    /// Login.
    pub login: String,
    /// RFC 3339 time of the last public event; `None` when the read returned none.
    pub last_active: Option<String>,
}

/// One repository's security settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSecurity {
    /// `owner/repo`.
    pub repository: String,
    /// Secret scanning enabled, when visible.
    pub secret_scanning: Option<bool>,
    /// Push protection enabled, when visible.
    pub push_protection: Option<bool>,
}

/// The facts a posture evaluation needs, read once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PostureSnapshot {
    /// Organization login.
    pub org: String,
    /// RFC 3339 time of the read.
    pub retrieved_at: String,
    /// `two_factor_requirement_enabled`.
    pub mfa_required: Option<bool>,
    /// Scopes the token reported, when the forge reports them.
    pub token_scopes: Option<Vec<String>>,
    /// Members, bounded.
    pub members: Vec<MemberActivity>,
    /// True when more member pages remained than were followed: the member
    /// list is incomplete, so an inactivity check cannot pass on it.
    #[serde(default)]
    pub members_truncated: bool,
    /// Repositories, bounded.
    pub repositories: Vec<RepoSecurity>,
}

impl PostureSnapshot {
    /// Provenance for one check's endpoint.
    fn source(&self, endpoint: impl Into<String>, query: Option<String>) -> PostureSource {
        PostureSource {
            integration: "github".to_string(),
            endpoint: endpoint.into(),
            query,
            time_window: Some(PostureTimeWindow {
                start: Some(self.retrieved_at.clone()),
                end: Some(self.retrieved_at.clone()),
            }),
            retrieved_at: self.retrieved_at.clone(),
        }
    }
}

// One row has ten distinct, named fields; a builder would only hide the
// mandatory `does_not_prove` and `side_effect` from the call site.
#[allow(clippy::too_many_arguments)]
fn row(
    snapshot: &PostureSnapshot,
    id: &str,
    title: &str,
    status: PostureStatus,
    endpoint: &str,
    proves: String,
    does_not_prove: &str,
    next_safe_step: &str,
    severity: PostureSeverity,
    compliance: &[&str],
    evidence: Value,
) -> PostureRow {
    let r = PostureRow {
        id: id.to_string(),
        title: title.to_string(),
        status,
        source: snapshot.source(endpoint, None),
        proves,
        does_not_prove: does_not_prove.to_string(),
        next_safe_step: next_safe_step.to_string(),
        severity,
        compliance: compliance.iter().map(|s| (*s).to_string()).collect(),
        evidence,
        side_effect: PostureSideEffect::ReadOnly,
    };
    debug_assert_eq!(r.side_effect, PostureSideEffect::ReadOnly);
    debug_assert!(!r.proves.trim().is_empty());
    debug_assert!(!r.does_not_prove.trim().is_empty());
    r
}

/// The ids `evaluate` can return.
pub const CHECK_IDS: [&str; 4] = [
    "scm-mfa-required",
    "scm-token-scopes",
    "scm-inactive-members",
    "scm-secret-scanning",
];

/// Evaluate every posture check against one snapshot.
pub fn evaluate(snapshot: &PostureSnapshot) -> Vec<PostureRow> {
    vec![
        mfa(snapshot),
        token_scopes(snapshot),
        inactive_members(snapshot),
        secret_scanning(snapshot),
    ]
}

fn mfa(s: &PostureSnapshot) -> PostureRow {
    let (status, proves) = match s.mfa_required {
        Some(true) => (
            PostureStatus::Passed,
            format!("organization {} requires two-factor authentication", s.org),
        ),
        Some(false) => (
            PostureStatus::Failed,
            format!(
                "organization {} does not require two-factor authentication",
                s.org
            ),
        ),
        None => (
            PostureStatus::Unknown,
            format!(
                "nothing: two_factor_requirement_enabled was not returned for {}",
                s.org
            ),
        ),
    };
    row(
        s,
        "scm-mfa-required",
        "The SCM organization requires MFA",
        status,
        &format!("github:GET /orgs/{}", s.org),
        proves,
        "that every member has enrolled a second factor, or that a session cannot be stolen: it reads the organization setting",
        "propose requiring 2FA for the organization and notifying members, with owner approval",
        PostureSeverity::Critical,
        &["cis-software-supply-chain: source-code (MFA)", "chain-bench: mfa"],
        json!({"org": s.org, "two_factor_requirement_enabled": s.mfa_required}),
    )
}

fn token_scopes(s: &PostureSnapshot) -> PostureRow {
    let (status, proves, evidence) = match &s.token_scopes {
        None => (
            PostureStatus::Unknown,
            "nothing: the forge reported no token scopes (a fine-grained token has none)".to_string(),
            json!({"scopes": Value::Null}),
        ),
        Some(scopes) => {
            let unexpected: Vec<&String> = scopes
                .iter()
                .filter(|sc| !READ_SCOPES.iter().any(|a| a == sc))
                .take(64)
                .collect();
            let evidence = json!({"scopes": scopes, "outside_read_only_allowlist": unexpected});
            if unexpected.is_empty() {
                (
                    PostureStatus::Passed,
                    format!("the token holds only read scopes ({})", scopes.join(", ")),
                    evidence,
                )
            } else {
                let names: Vec<&str> = unexpected.iter().map(|s| s.as_str()).collect();
                (
                    PostureStatus::Failed,
                    format!("the token holds non-read scope(s): {}", names.join(", ")),
                    evidence,
                )
            }
        }
    };
    row(
        s,
        "scm-token-scopes",
        "The SCM token is read-only",
        status,
        "github:GET /user (x-oauth-scopes)",
        proves,
        "the token's effective permissions: classic scopes are coarse and a fine-grained token's detail is not in this header",
        "propose replacing the token with a fine-grained read-only one, with owner approval",
        PostureSeverity::High,
        &["cis-software-supply-chain: source-code (token permissions)", "chain-bench: token-permissions"],
        evidence,
    )
}

fn inactive_members(s: &PostureSnapshot) -> PostureRow {
    let now = DateTime::parse_from_rfc3339(&s.retrieved_at)
        .map(|t| t.with_timezone(&Utc))
        .ok();
    let mut inactive: Vec<Value> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let mut examined = 0usize;
    for m in s.members.iter().take(MAX_MEMBERS) {
        examined += 1;
        match m
            .last_active
            .as_deref()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        {
            Some(at) => {
                let at = at.with_timezone(&Utc);
                let days = now.map(|n| (n - at).num_days()).unwrap_or_default();
                if days > INACTIVE_MEMBER_DAYS {
                    inactive.push(json!({"login": m.login, "last_active": m.last_active, "days": days}));
                }
            }
            None => unknown.push(m.login.clone()),
        }
    }
    let truncated = s.members_truncated || s.members.len() > MAX_MEMBERS;
    let evidence = json!({
        "members_examined": examined,
        "inactive": inactive,
        "unknown": unknown,
        "threshold_days": INACTIVE_MEMBER_DAYS,
        "truncated": truncated,
    });
    let (status, proves) = if !inactive.is_empty() {
        let names: Vec<String> = inactive
            .iter()
            .filter_map(|i| i.get("login").and_then(Value::as_str).map(str::to_string))
            .collect();
        (
            PostureStatus::Failed,
            format!(
                "organization member(s) {} have no public activity for more than {INACTIVE_MEMBER_DAYS} days",
                names.join(", ")
            ),
        )
    } else if examined == 0 || truncated || !unknown.is_empty() || now.is_none() {
        (
            PostureStatus::Unknown,
            "nothing: not every member's last activity could be read".to_string(),
        )
    } else {
        (
            PostureStatus::Passed,
            format!("all {examined} member(s) have public activity within {INACTIVE_MEMBER_DAYS} days"),
        )
    };
    row(
        s,
        "scm-inactive-members",
        "No SCM organization member is inactive",
        status,
        &format!("github:GET /orgs/{}/members + GET /users/{{login}}/events/public", s.org),
        proves,
        "that a member has no access (an inactive login can still hold a token), or that private activity did not happen: it reads public events",
        "propose suspending the inactive member(s) from the organization, with owner approval",
        PostureSeverity::Medium,
        &["cis-software-supply-chain: source-code (inactive accounts)", "chain-bench: inactive-members"],
        evidence,
    )
}

fn secret_scanning(s: &PostureSnapshot) -> PostureRow {
    let mut missing: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let mut examined = 0usize;
    for r in s.repositories.iter().take(MAX_REPOSITORIES) {
        examined += 1;
        match (r.secret_scanning, r.push_protection) {
            (Some(true), Some(true)) => {}
            (Some(false), _) | (_, Some(false)) => missing.push(r.repository.clone()),
            _ => unknown.push(r.repository.clone()),
        }
    }
    let truncated = s.repositories.len() > MAX_REPOSITORIES;
    let evidence = json!({
        "repositories_examined": examined,
        "without_secret_scanning_or_push_protection": missing,
        "unknown": unknown,
        "truncated": truncated,
    });
    let (status, proves) = if !missing.is_empty() {
        (
            PostureStatus::Failed,
            format!(
                "repositories(s) {} do not have secret scanning and push protection enabled",
                missing.join(", ")
            ),
        )
    } else if examined == 0 || truncated || !unknown.is_empty() {
        (
            PostureStatus::Unknown,
            "nothing: not every repository's security settings were visible".to_string(),
        )
    } else {
        (
            PostureStatus::Passed,
            format!("all {examined} repository(ies) have secret scanning and push protection"),
        )
    };
    row(
        s,
        "scm-secret-scanning",
        "Pipelines run in repositories with secret scanning and push protection",
        status,
        "github:GET /repos/{owner}/{repo} (security_and_analysis)",
        proves,
        "that a secret already committed is not in a log, or that a pipeline masks its output: it reads the repository's scanning settings",
        "propose enabling secret scanning and push protection for the repository, with owner approval",
        PostureSeverity::High,
        &["cis-software-supply-chain: build-pipelines (secrets)", "chain-bench: secret-scanning"],
        evidence,
    )
}

// ---------------------------------------------------------------------------
// the read
// ---------------------------------------------------------------------------

/// Why a live posture read failed.
#[derive(Debug, Error)]
pub enum PostureError {
    /// Transport failure (the message never carries the token).
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    /// The forge answered a non-success status.
    #[error("the forge answered HTTP {0}")]
    Status(u16),
    /// The body was not JSON.
    #[error("response body is not JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The request or its arguments were refused before sending.
    #[error("{0}")]
    Invalid(String),
    /// The body was larger than [`MAX_BODY_BYTES`].
    #[error("response exceeds {0} bytes")]
    TooLarge(usize),
}

/// One forge reply: the JSON body and the scopes the credential reported.
#[derive(Debug, Clone)]
pub struct PostureReply {
    /// Parsed JSON.
    pub body: Value,
    /// `x-oauth-scopes`, split, when present.
    pub scopes: Option<Vec<String>>,
    /// The `rel="next"` path from the `Link` header, when there is another page.
    pub next: Option<String>,
}

/// The read-only forge surface `read_snapshot` needs.
#[async_trait]
pub trait PostureHttp: Send + Sync {
    /// GET `path` (absolute API path, starting with `/`).
    async fn get(&self, path: &str) -> Result<PostureReply, PostureError>;
}

/// Whether `login` is a syntactically valid GitHub organization/member login.
pub fn valid_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 39
        && !login.starts_with('-')
        && !login.ends_with('-')
        && login.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether `name` is a syntactically valid GitHub repository name.
fn valid_repo_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `repo` is a valid `owner/name`.
pub fn valid_repository(repo: &str) -> bool {
    match repo.split_once('/') {
        Some((owner, name)) => valid_login(owner) && valid_repo_name(name),
        None => false,
    }
}

fn enabled(v: Option<&Value>) -> Option<bool> {
    match v.and_then(|v| v.get("status")).and_then(Value::as_str) {
        Some("enabled") => Some(true),
        Some("disabled") => Some(false),
        _ => None,
    }
}

/// Read the posture facts. Every call is a GET; nothing is written.
pub async fn read_snapshot(
    http: &dyn PostureHttp,
    org: &str,
    repositories: &[String],
    retrieved_at: &str,
) -> Result<PostureSnapshot, PostureError> {
    if !valid_login(org) {
        return Err(PostureError::Invalid(
            "org is not a valid GitHub login".to_string(),
        ));
    }
    let org_reply = http.get(&format!("/orgs/{org}")).await?;
    let mfa_required = org_reply
        .body
        .get("two_factor_requirement_enabled")
        .and_then(Value::as_bool);

    // Follow the Link header until a page has no next link, the member cap is
    // reached, or the page cap is reached. A remaining page is recorded as
    // truncated - never silently dropped, because a pass on an incomplete
    // member list would be a false all-clear.
    let member_prefix = format!("/orgs/{org}/members");
    let mut members: Vec<MemberActivity> = Vec::new();
    let mut members_truncated = false;
    let mut path = format!("{member_prefix}?per_page=100");
    let mut pages = 0usize;
    loop {
        let reply = http.get(&path).await?;
        pages += 1;
        let member_list = reply.body.as_array().map(|a| a.as_slice()).unwrap_or(&[]);
        for m in member_list {
            if members.len() >= MAX_MEMBERS {
                break;
            }
            let Some(login) = m.get("login").and_then(Value::as_str) else {
                continue;
            };
            if !valid_login(login) {
                continue;
            }
            let events = http
                .get(&format!("/users/{login}/events/public?per_page=1"))
                .await?;
            let last_active = events
                .body
                .as_array()
                .and_then(|a| a.first())
                .and_then(|e| e.get("created_at"))
                .and_then(Value::as_str)
                .map(str::to_string);
            members.push(MemberActivity {
                login: login.to_string(),
                last_active,
            });
        }
        let Some(next) = reply.next else { break };
        if !next.starts_with(&member_prefix) {
            return Err(PostureError::Invalid(
                "the member page link does not point at this organization's members".to_string(),
            ));
        }
        if members.len() >= MAX_MEMBERS || pages >= MAX_MEMBER_PAGES {
            members_truncated = true;
            break;
        }
        path = next;
    }

    let mut repos: Vec<RepoSecurity> = Vec::new();
    for repo in repositories.iter().take(MAX_REPOSITORIES) {
        if !valid_repository(repo) {
            return Err(PostureError::Invalid(format!("{repo:?} is not owner/name")));
        }
        let reply = http.get(&format!("/repos/{repo}")).await?;
        let analysis = reply.body.get("security_and_analysis");
        repos.push(RepoSecurity {
            repository: repo.clone(),
            secret_scanning: enabled(analysis.and_then(|a| a.get("secret_scanning"))),
            push_protection: enabled(analysis.and_then(|a| a.get("secret_scanning_push_protection"))),
        });
    }

    Ok(PostureSnapshot {
        org: org.to_string(),
        retrieved_at: retrieved_at.to_string(),
        mfa_required,
        token_scopes: org_reply.scopes,
        members,
        members_truncated,
        repositories: repos,
    })
}

/// The GitHub implementation of [`PostureHttp`].
pub struct ReqwestHttp {
    client: reqwest::Client,
    base: String,
    token: String,
}

impl std::fmt::Debug for ReqwestHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestHttp")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl ReqwestHttp {
    /// Build against the public API.
    pub fn new(token: String) -> Result<Self, PostureError> {
        let client = reqwest::Client::builder()
            .user_agent("caretaker-ossf-posture")
            .build()
            .map_err(PostureError::Http)?;
        Ok(ReqwestHttp {
            client,
            base: GITHUB_API.to_string(),
            token,
        })
    }

    /// Point at another API (a GitHub Enterprise host, or a test server).
    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base = base.into().trim_end_matches('/').to_string();
        self
    }
}

/// Split an `x-oauth-scopes` header value.
pub fn parse_scopes(header: &str) -> Vec<String> {
    header
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= MAX_SCOPE_CHARS)
        .map(str::to_string)
        .collect()
}

/// The `rel="next"` path from a `Link` header, if any.
///
/// Only the path and query are kept (`/orgs/acme/members?per_page=100&page=2`):
/// the caller has already fixed the host, so a link can never redirect the
/// read to another origin.
pub fn parse_next_link(header: &str) -> Option<String> {
    for part in header.split(',') {
        let mut pieces = part.split(';');
        let target = pieces.next()?.trim();
        let is_next = pieces.any(|p| {
            let p = p.trim().replace(' ', "");
            p == "rel=\"next\""
        });
        if !is_next {
            continue;
        }
        let url = target.trim().trim_start_matches('<').trim_end_matches('>');
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
        if let Some(i) = rest.find('/') {
            let path = &rest[i..];
            if path.starts_with('/') {
                return Some(path.to_string());
            }
        }
    }
    None
}

#[async_trait]
impl PostureHttp for ReqwestHttp {
    async fn get(&self, path: &str) -> Result<PostureReply, PostureError> {
        if !path.starts_with('/') {
            return Err(PostureError::Invalid("path must start with /".to_string()));
        }
        let resp = self
            .client
            .get(format!("{}{}", self.base, path))
            .header("authorization", format!("Bearer {}", self.token))
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(PostureError::Status(resp.status().as_u16()));
        }
        let scopes = resp
            .headers()
            .get("x-oauth-scopes")
            .and_then(|v| v.to_str().ok())
            .map(parse_scopes);
        let next = resp
            .headers()
            .get("link")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_next_link);
        let text = resp.text().await?;
        if text.len() > MAX_BODY_BYTES {
            return Err(PostureError::TooLarge(MAX_BODY_BYTES));
        }
        let body: Value = serde_json::from_str(&text)?;
        Ok(PostureReply { body, scopes, next })
    }
}

/// Render rows as a stable JSON document, one entry per check id.
pub fn to_json(rows: &[PostureRow]) -> Value {
    let map: BTreeMap<&str, &PostureRow> = rows.iter().map(|r| (r.id.as_str(), r)).collect();
    serde_json::to_value(map).unwrap_or(Value::Null)
}
