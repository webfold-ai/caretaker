//! Runner-facing git endpoint (Orca item 186). Design: `docs/runner-git-endpoint.md`.
//!
//! Ephemeral runners never hold a forge credential. They fetch and push git smart-HTTP through
//! this endpoint, which authenticates a per-run Kleis lease, checks the request against the
//! worker's push policy, forwards it to the forge with caretaker's **own** credential, and records
//! every request in the evidence log. Verification uses the host’s read-only mirror and a temporary object quarantine.
//!
//! ```text
//! GET  /git/v1/:tenant/:work_order/:repo/info/refs?service=git-upload-pack|git-receive-pack
//! POST /git/v1/:tenant/:work_order/:repo/git-upload-pack
//! POST /git/v1/:tenant/:work_order/:repo/git-receive-pack
//! ```

mod lease;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context as _, Result};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, WWW_AUTHENTICATE},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use caretaker_evidence::{EventSink, EvidenceEvent, RunnerGitEvent};
use caretaker_worker::runner_push::{authorize_push, parse_with_pack, RefCommand};
use caretaker_worker::PolicyTable;
use reqwest::Url;
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use lease::{check_lease, is_identifier, lease_scope, read_secret_file, AuthFailure, Resolver};

/// Largest receive-pack body (the pack) accepted before the forge is contacted.
pub const DEFAULT_MAX_PUSH_BYTES: usize = 16 * 1024 * 1024;
/// Requests served at once across all runners; the rest are shed with 503.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 16;
/// Requests that have not yet authenticated, served at once; a separate, small lane so that
/// unauthenticated traffic cannot starve authenticated runners of the global lane.
pub const DEFAULT_MAX_PRE_AUTH: usize = 4;
/// Requests served at once for one lease (one run of one repo); the rest are shed with 429.
pub const DEFAULT_MAX_PER_LEASE: usize = 2;
/// Largest upload-pack request body (wants and haves).
pub const DEFAULT_MAX_FETCH_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Largest receive-pack response (a report-status) relayed to a runner.
const MAX_RECEIVE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_LOGGED_REF_BYTES: usize = 200;

/// Environment: the endpoint is off unless `CARETAKER_RUNNER_GIT_RESOLVE_URL` is set.
pub const ENV_RESOLVE_URL: &str = "CARETAKER_RUNNER_GIT_RESOLVE_URL";
pub const ENV_SERVICE_TOKEN_FILE: &str = "CARETAKER_RUNNER_GIT_SERVICE_TOKEN_FILE";
pub const ENV_UPSTREAMS: &str = "CARETAKER_RUNNER_GIT_UPSTREAMS";
pub const ENV_UPSTREAM_TOKEN_FILE: &str = "CARETAKER_RUNNER_GIT_UPSTREAM_TOKEN_FILE";
pub const ENV_UPSTREAM_USER: &str = "CARETAKER_RUNNER_GIT_UPSTREAM_USER";
pub const ENV_MAX_PUSH_BYTES: &str = "CARETAKER_RUNNER_GIT_MAX_PUSH_BYTES";
pub const ENV_MAX_IN_FLIGHT: &str = "CARETAKER_RUNNER_GIT_MAX_IN_FLIGHT";
pub const ENV_MAX_PRE_AUTH: &str = "CARETAKER_RUNNER_GIT_MAX_PRE_AUTH";
pub const ENV_MAX_PER_LEASE: &str = "CARETAKER_RUNNER_GIT_MAX_PER_LEASE";
pub const ENV_MAX_RESOLVES: &str = "CARETAKER_RUNNER_GIT_MAX_RESOLVES";
pub const ENV_NEGATIVE_TTL_SECS: &str = "CARETAKER_RUNNER_GIT_NEGATIVE_TTL_SECS";

/// Caretaker's own forge credential. Never leaves this struct except as the `Authorization`
/// header of an upstream request.
struct UpstreamCredential {
    header: HeaderValue,
    token: Arc<str>,
}

impl UpstreamCredential {
    fn new(user: &str, token: &str) -> Result<Self> {
        if user.is_empty() || user.contains(':') || token.is_empty() {
            bail!("invalid upstream credential");
        }
        let mut header =
            HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(format!("{user}:{token}"))))
                .map_err(|_| anyhow!("invalid upstream credential"))?;
        header.set_sensitive(true);
        Ok(Self {
            header,
            token: token.into(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_push_bytes: usize,
    pub max_fetch_request_bytes: usize,
    pub max_in_flight: usize,
    pub max_pre_auth: usize,
    pub max_per_lease: usize,
    pub max_resolves: usize,
    pub negative_ttl: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_push_bytes: DEFAULT_MAX_PUSH_BYTES,
            max_fetch_request_bytes: DEFAULT_MAX_FETCH_REQUEST_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_pre_auth: DEFAULT_MAX_PRE_AUTH,
            max_per_lease: DEFAULT_MAX_PER_LEASE,
            max_resolves: lease::DEFAULT_MAX_RESOLVES,
            negative_ttl: lease::DEFAULT_NEGATIVE_TTL,
        }
    }
}

#[derive(Clone)]
pub struct RunnerGitState {
    #[cfg(test)]
    fixture_verdict: Option<bool>,
    resolver: Resolver,
    upstreams: Arc<BTreeMap<(String, String), Url>>,
    credential: Arc<UpstreamCredential>,
    client: reqwest::Client,
    limits: Limits,
    policy: Arc<PolicyTable>,
    admission: Arc<Admission>,
    sink: Option<Arc<dyn EventSink>>,
}

/// Admission control, all taken BEFORE a body is buffered: a small pre-auth lane (held only while a
/// request authenticates), then, once a lease is verified, a global lane and one lane per lease. A
/// request that finds its lane full is shed at once (never queued), so the memory a burst can pin is
/// bounded by `max_in_flight x max body`, and one leaked key can hold at most `max_per_lease` lanes.
/// Permits cover reading the request and the upstream round trip; a streamed fetch response is relayed
/// chunk by chunk, never buffered, and is not counted after its headers are sent.
#[derive(Debug)]
struct Admission {
    global: Arc<Semaphore>,
    pre_auth: Arc<Semaphore>,
    per_lease: parking_lot::Mutex<HashMap<String, Arc<Semaphore>>>,
    per_lease_max: usize,
}

const MAX_TRACKED_LEASES: usize = 1024;

impl Admission {
    fn new(limits: &Limits) -> Self {
        Self {
            global: Arc::new(Semaphore::new(limits.max_in_flight.max(1))),
            pre_auth: Arc::new(Semaphore::new(limits.max_pre_auth.max(1))),
            per_lease: parking_lot::Mutex::default(),
            per_lease_max: limits.max_per_lease.max(1),
        }
    }

    fn pre_auth(&self) -> Option<OwnedSemaphorePermit> {
        self.pre_auth.clone().try_acquire_owned().ok()
    }

    fn global(&self) -> Option<OwnedSemaphorePermit> {
        self.global.clone().try_acquire_owned().ok()
    }

    fn lease(&self, lease: &str) -> Option<OwnedSemaphorePermit> {
        let lane = {
            let mut lanes = self.per_lease.lock();
            if lanes.len() >= MAX_TRACKED_LEASES {
                // Forget lanes nobody holds; a held lane has a second owner.
                lanes.retain(|_, lane| Arc::strong_count(lane) > 1);
            }
            lanes
                .entry(lease.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(self.per_lease_max)))
                .clone()
        };
        lane.try_acquire_owned().ok()
    }
}

impl std::fmt::Debug for RunnerGitState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerGitState")
            .field("resolver", &self.resolver)
            .field("repositories", &self.upstreams.len())
            .field("upstream_credential", &"[REDACTED]")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// `tenant/repo=https://forge/owner/repo.git`, comma separated.
fn parse_upstreams(raw: &str) -> Result<BTreeMap<(String, String), Url>> {
    let mut map = BTreeMap::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (key, url) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("upstream entry must be tenant/repo=url"))?;
        let (tenant, repo) = key
            .split_once('/')
            .ok_or_else(|| anyhow!("upstream key must be tenant/repo"))?;
        if !is_identifier(tenant) || !is_identifier(repo) {
            bail!("upstream tenant and repo must be identifiers ([A-Za-z0-9_-], at most 64 bytes)");
        }
        let url = Url::parse(url).map_err(|_| anyhow!("invalid upstream URL for {tenant}/{repo}"))?;
        if !lease::is_safe_endpoint(&url) || url.cannot_be_a_base() {
            bail!("upstream URL for {tenant}/{repo} must be https (or loopback http) with no userinfo, query or fragment");
        }
        if map.insert((tenant.to_owned(), repo.to_owned()), url).is_some() {
            bail!("duplicate upstream for {tenant}/{repo}");
        }
    }
    if map.is_empty() {
        bail!("{ENV_UPSTREAMS} names no repository");
    }
    Ok(map)
}

/// Build the endpoint from the environment. `Ok(None)` when it is not configured; a partial or
/// invalid configuration is an error, so a misconfigured daemon fails to start instead of serving
/// less than the operator meant.
pub fn router_from_env() -> Result<Option<Router>> {
    let Some(resolve_url) = std::env::var_os(ENV_RESOLVE_URL) else {
        return Ok(None);
    };
    let resolve_url = resolve_url
        .to_str()
        .ok_or_else(|| anyhow!("{ENV_RESOLVE_URL} is not UTF-8"))?;
    let path = |name: &str| -> Result<PathBuf> {
        std::env::var_os(name)
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("{name} is required when {ENV_RESOLVE_URL} is set"))
    };
    let resolver =
        Resolver::from_token_file(resolve_url, &path(ENV_SERVICE_TOKEN_FILE)?).map_err(anyhow::Error::msg)?;
    let upstreams = parse_upstreams(
        &std::env::var(ENV_UPSTREAMS)
            .with_context(|| format!("{ENV_UPSTREAMS} is required when {ENV_RESOLVE_URL} is set"))?,
    )?;
    let token = read_secret_file(&path(ENV_UPSTREAM_TOKEN_FILE)?, "upstream forge token")
        .map_err(anyhow::Error::msg)?;
    let user = std::env::var(ENV_UPSTREAM_USER).unwrap_or_else(|_| "x-access-token".to_owned());
    let mut limits = Limits::default();
    if let Ok(raw) = std::env::var(ENV_MAX_PUSH_BYTES) {
        limits.max_push_bytes = raw
            .parse()
            .with_context(|| format!("{ENV_MAX_PUSH_BYTES} is not a byte count"))?;
    }
    let parse = |name: &str, default: usize| -> Result<usize> {
        match std::env::var(name) {
            Ok(raw) => raw.parse().with_context(|| format!("{name} is not a count")),
            Err(_) => Ok(default),
        }
    };
    limits.max_in_flight = parse(ENV_MAX_IN_FLIGHT, limits.max_in_flight)?;
    limits.max_pre_auth = parse(ENV_MAX_PRE_AUTH, limits.max_pre_auth)?;
    limits.max_per_lease = parse(ENV_MAX_PER_LEASE, limits.max_per_lease)?;
    limits.max_resolves = parse(ENV_MAX_RESOLVES, limits.max_resolves)?;
    limits.negative_ttl =
        Duration::from_secs(parse(ENV_NEGATIVE_TTL_SECS, limits.negative_ttl.as_secs() as usize)? as u64);
    let state = RunnerGitState::new(
        resolver,
        upstreams,
        UpstreamCredential::new(&user, &token)?,
        limits,
    )?;
    Ok(Some(router(state)))
}

impl RunnerGitState {
    fn new(
        resolver: Resolver,
        upstreams: BTreeMap<(String, String), Url>,
        credential: UpstreamCredential,
        limits: Limits,
    ) -> Result<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            // A redirect would carry the forge credential to a host the operator never named.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(1800))
            .build()
            .context("building the upstream git client")?;
        let resolver = resolver.with_limits(limits.max_resolves, limits.negative_ttl);
        let admission = Arc::new(Admission::new(&limits));
        Ok(Self {
            #[cfg(test)]
            fixture_verdict: None,
            resolver,
            admission,
            upstreams: Arc::new(upstreams),
            credential: Arc::new(credential),
            client,
            limits,
            policy: Arc::new(PolicyTable::default()),
            sink: None,
        })
    }

    #[cfg(test)]
    fn with_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    fn emit(&self, event: RunnerGitEvent) {
        let event = EvidenceEvent::RunnerGit(event);
        match &self.sink {
            Some(sink) => sink.emit(&event),
            None => caretaker_evidence::emit(&event),
        }
    }
}

pub fn router(state: RunnerGitState) -> Router {
    Router::new()
        .route("/git/v1/:tenant/:work_order/:repo/info/refs", get(info_refs))
        .route(
            "/git/v1/:tenant/:work_order/:repo/git-upload-pack",
            post(upload_pack),
        )
        .route(
            "/git/v1/:tenant/:work_order/:repo/git-receive-pack",
            post(receive_pack),
        )
        .with_state(state)
}

// ---------- request bookkeeping ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    Upload,
    Receive,
}

impl Service {
    fn name(self) -> &'static str {
        match self {
            Self::Upload => "git-upload-pack",
            Self::Receive => "git-receive-pack",
        }
    }
    fn request_type(self) -> &'static str {
        match self {
            Self::Upload => "application/x-git-upload-pack-request",
            Self::Receive => "application/x-git-receive-pack-request",
        }
    }
    fn result_type(self) -> &'static str {
        match self {
            Self::Upload => "application/x-git-upload-pack-result",
            Self::Receive => "application/x-git-receive-pack-result",
        }
    }
    fn advertisement_type(self) -> &'static str {
        match self {
            Self::Upload => "application/x-git-upload-pack-advertisement",
            Self::Receive => "application/x-git-receive-pack-advertisement",
        }
    }
}

/// One in-flight request: identity for the event log, filled in as the request authenticates.
struct Audit {
    operation: &'static str,
    tenant_id: String,
    principal: String,
    repository: String,
    work_order_id: String,
    refs: Vec<String>,
    bytes_in: u64,
}

impl Audit {
    fn new(operation: &'static str, tenant: &str, work_order: &str, repo: &str) -> Self {
        let valid = [tenant, work_order, repo].into_iter().all(is_identifier);
        let shown = |s: &str| if valid { s.to_owned() } else { "-".to_owned() };
        Self {
            operation,
            tenant_id: "-".to_owned(),
            principal: "-".to_owned(),
            repository: shown(repo),
            work_order_id: shown(work_order),
            refs: Vec::new(),
            bytes_in: 0,
        }
    }
}

fn clean_ref(name: &str) -> String {
    name.chars()
        .take(MAX_LOGGED_REF_BYTES)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

fn finish(
    state: &RunnerGitState,
    audit: Audit,
    outcome: &str,
    reason: &str,
    status: StatusCode,
    response: Response,
) -> Response {
    tracing::info!(
        operation = audit.operation,
        repository = %audit.repository,
        work_order = %audit.work_order_id,
        outcome,
        reason,
        status = status.as_u16(),
        "runner git request"
    );
    state.emit(RunnerGitEvent {
        ts: chrono::Utc::now(),
        tenant_id: audit.tenant_id,
        principal: audit.principal,
        repository: audit.repository,
        work_order_id: audit.work_order_id,
        operation: audit.operation.to_owned(),
        refs: audit.refs,
        outcome: outcome.to_owned(),
        reason: reason.to_owned(),
        status: status.as_u16(),
        bytes_in: audit.bytes_in,
    });
    response
}

/// A refusal. The body is the fixed reason code: nothing the forge said, nothing secret.
fn deny(state: &RunnerGitState, audit: Audit, status: StatusCode, reason: &'static str) -> Response {
    let mut response = (status, format!("caretaker: {reason}\n")).into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"caretaker-git\""),
        );
    }
    finish(state, audit, "denied", reason, status, response)
}

fn upstream_failure(state: &RunnerGitState, audit: Audit, reason: &str) -> Response {
    let status = StatusCode::BAD_GATEWAY;
    let response = (status, "caretaker: upstream error\n").into_response();
    finish(state, audit, "error", reason, status, response)
}

struct Authorized {
    upstream: Url,
    runner_digest: String,
    /// The lease scope, which names the per-lease admission lane.
    lease: String,
}

async fn authorize(
    state: &RunnerGitState,
    headers: &HeaderMap,
    audit: &mut Audit,
    tenant: &str,
    work_order: &str,
    repo: &str,
) -> Result<Authorized, AuthFailure> {
    if ![tenant, work_order, repo].into_iter().all(is_identifier) {
        return Err(AuthFailure {
            status: 400,
            reason: "bad_path",
        });
    }
    let caller = state.resolver.authenticate(headers).await?;
    audit.tenant_id = caller.tenant.clone();
    audit.principal = caller.principal();
    check_lease(&caller, tenant, repo, work_order)?;
    let upstream = state
        .upstreams
        .get(&(tenant.to_owned(), repo.to_owned()))
        .cloned()
        .ok_or(AuthFailure {
            status: 403,
            reason: "repo_not_allowed",
        })?;
    let lease = lease_scope(tenant, repo, work_order).ok_or(AuthFailure {
        status: 403,
        reason: "lease_mismatch",
    })?;
    let runner_digest = caretaker_evidence::publication::runner_binding(&caller.principal(), &lease)
        .map_err(|_| AuthFailure {
            status: 403,
            reason: "runner_binding",
        })?;
    Ok(Authorized {
        upstream,
        lease,
        runner_digest,
    })
}

fn denied_by(state: &RunnerGitState, audit: Audit, failure: AuthFailure) -> Response {
    let status = StatusCode::from_u16(failure.status).unwrap_or(StatusCode::FORBIDDEN);
    deny(state, audit, status, failure.reason)
}

// ---------- upstream ----------

fn upstream_url(base: &Url, tail: &str, service: Option<Service>) -> Url {
    let mut url = base.clone();
    let path = format!("{}/{}", base.path().trim_end_matches('/'), tail);
    url.set_path(&path);
    url.set_query(service.map(|s| format!("service={}", s.name())).as_deref());
    url
}

/// `Git-Protocol` is forwarded only in the shape git sends it.
fn git_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    let value = headers.get("git-protocol")?;
    let text = value.to_str().ok()?;
    let ok = text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'=' | b':' | b'-' | b','));
    ok.then(|| value.clone())
}

fn content_type_is(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case(expected))
        })
}

fn relayed_headers(content_type: &str) -> [(axum::http::HeaderName, HeaderValue); 2] {
    [
        (
            CONTENT_TYPE,
            HeaderValue::from_str(content_type)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
        ),
        (
            CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-store, must-revalidate"),
        ),
    ]
}

/// Did the forge answer with the git content type we asked for, status 200?
fn upstream_ok(response: &reqwest::Response, expected: &str) -> bool {
    response.status() == reqwest::StatusCode::OK
        && response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case(expected))
            })
}

// ---------- handlers ----------

#[derive(Deserialize)]
struct InfoRefsQuery {
    service: Option<String>,
}

async fn info_refs(
    State(state): State<RunnerGitState>,
    Path((tenant, work_order, repo)): Path<(String, String, String)>,
    Query(query): Query<InfoRefsQuery>,
    headers: HeaderMap,
) -> Response {
    let service = match query.service.as_deref() {
        Some("git-upload-pack") => Service::Upload,
        Some("git-receive-pack") => Service::Receive,
        _ => {
            let audit = Audit::new("info_refs_unknown", &tenant, &work_order, &repo);
            return deny(&state, audit, StatusCode::BAD_REQUEST, "bad_service");
        }
    };
    let operation = match service {
        Service::Upload => "info_refs_upload_pack",
        Service::Receive => "info_refs_receive_pack",
    };
    let mut audit = Audit::new(operation, &tenant, &work_order, &repo);
    // Pre-auth lane: unauthenticated traffic can only ever occupy this small lane.
    let Some(pre_auth) = state.admission.pre_auth() else {
        return deny(&state, audit, StatusCode::SERVICE_UNAVAILABLE, "pre_auth_busy");
    };
    let authorized = match authorize(&state, &headers, &mut audit, &tenant, &work_order, &repo).await {
        Ok(a) => a,
        Err(failure) => return denied_by(&state, audit, failure),
    };
    drop(pre_auth);
    // Authenticated: the global lane (and so the body buffer) is only reachable with a valid lease.
    let Some(_global) = state.admission.global() else {
        return deny(&state, audit, StatusCode::SERVICE_UNAVAILABLE, "busy");
    };
    let Some(_lane) = state.admission.lease(&authorized.lease) else {
        return deny(&state, audit, StatusCode::TOO_MANY_REQUESTS, "lease_busy");
    };
    let mut request = state
        .client
        .get(upstream_url(&authorized.upstream, "info/refs", Some(service)))
        .header(reqwest::header::AUTHORIZATION, state.credential.header.clone())
        .header(reqwest::header::USER_AGENT, "caretakerd-runner-git")
        .header(reqwest::header::ACCEPT, service.advertisement_type());
    if let Some(protocol) = git_protocol(&headers) {
        request = request.header("Git-Protocol", protocol);
    }
    let response = match request.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e.without_url(), "upstream info/refs failed");
            return upstream_failure(&state, audit, "upstream_unreachable");
        }
    };
    if !upstream_ok(&response, service.advertisement_type()) {
        let reason = format!("upstream_status_{}", response.status().as_u16());
        return upstream_failure(&state, audit, &reason);
    }
    let body = Body::from_stream(response.bytes_stream());
    let relayed = (
        StatusCode::OK,
        relayed_headers(service.advertisement_type()),
        body,
    )
        .into_response();
    finish(&state, audit, "allowed", "ok", StatusCode::OK, relayed)
}

async fn upload_pack(
    State(state): State<RunnerGitState>,
    Path((tenant, work_order, repo)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let service = Service::Upload;
    let mut audit = Audit::new("upload_pack", &tenant, &work_order, &repo);
    // Pre-auth lane: unauthenticated traffic can only ever occupy this small lane.
    let Some(pre_auth) = state.admission.pre_auth() else {
        return deny(&state, audit, StatusCode::SERVICE_UNAVAILABLE, "pre_auth_busy");
    };
    let authorized = match authorize(&state, &headers, &mut audit, &tenant, &work_order, &repo).await {
        Ok(a) => a,
        Err(failure) => return denied_by(&state, audit, failure),
    };
    drop(pre_auth);
    // Authenticated: the global lane (and so the body buffer) is only reachable with a valid lease.
    let Some(_global) = state.admission.global() else {
        return deny(&state, audit, StatusCode::SERVICE_UNAVAILABLE, "busy");
    };
    let Some(_lane) = state.admission.lease(&authorized.lease) else {
        return deny(&state, audit, StatusCode::TOO_MANY_REQUESTS, "lease_busy");
    };
    if !content_type_is(&headers, service.request_type()) {
        return deny(
            &state,
            audit,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "bad_content_type",
        );
    }
    let gzip = match headers
        .get(CONTENT_ENCODING)
        .map(|v| v.to_str().map(str::to_ascii_lowercase))
    {
        None => false,
        Some(Ok(v)) if v == "gzip" => true,
        Some(_) => {
            return deny(
                &state,
                audit,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "bad_content_encoding",
            )
        }
    };
    let bytes = match axum::body::to_bytes(body, state.limits.max_fetch_request_bytes).await {
        Ok(b) => b,
        Err(_) => return deny(&state, audit, StatusCode::PAYLOAD_TOO_LARGE, "oversized"),
    };
    audit.bytes_in = bytes.len() as u64;
    let mut request = state
        .client
        .post(upstream_url(&authorized.upstream, "git-upload-pack", None))
        .header(reqwest::header::AUTHORIZATION, state.credential.header.clone())
        .header(reqwest::header::USER_AGENT, "caretakerd-runner-git")
        .header(reqwest::header::CONTENT_TYPE, service.request_type())
        .header(reqwest::header::ACCEPT, service.result_type())
        .body(bytes);
    if gzip {
        request = request.header(reqwest::header::CONTENT_ENCODING, "gzip");
    }
    if let Some(protocol) = git_protocol(&headers) {
        request = request.header("Git-Protocol", protocol);
    }
    let response = match request.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e.without_url(), "upstream upload-pack failed");
            return upstream_failure(&state, audit, "upstream_unreachable");
        }
    };
    if !upstream_ok(&response, service.result_type()) {
        let reason = format!("upstream_status_{}", response.status().as_u16());
        return upstream_failure(&state, audit, &reason);
    }
    let body = Body::from_stream(response.bytes_stream());
    let relayed = (StatusCode::OK, relayed_headers(service.result_type()), body).into_response();
    finish(&state, audit, "allowed", "ok", StatusCode::OK, relayed)
}

// This process receives bytes and public coordinates only. No forge token, workspace
// hooks or inherited Git configuration cross the trust boundary.
async fn verify_pack(
    state: &RunnerGitState,
    phase: &str,
    tenant: &str,
    work: &str,
    authorized: &Authorized,
    commands: &[RefCommand],
    pack: &[u8],
) -> bool {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    #[cfg(test)]
    if let Some(allow) = state.fixture_verdict {
        return allow;
    }
    if pack.len() > state.limits.max_push_bytes || !pack.starts_with(b"PACK") {
        return false;
    }
    let verify = async {
        let mut cmd = tokio::process::Command::new("/usr/bin/timeout");
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .args([
                "-k",
                "2",
                "120",
                "/usr/local/bin/fleet-commit-guard",
                phase,
                tenant,
                work,
                authorized.upstream.as_str().trim_end_matches('/'),
                &authorized.runner_digest,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true);
        for c in commands {
            cmd.args([&c.name, &c.old, &c.new]);
        }
        let mut child = cmd.spawn()?;
        let mut stdin = child.stdin.take().context("missing verification pipe")?;
        stdin.write_all(pack).await?;
        drop(stdin);
        Ok::<bool, anyhow::Error>(child.wait().await?.success())
    };
    matches!(verify.await, Ok(true))
}

async fn receive_pack(
    State(state): State<RunnerGitState>,
    Path((tenant, work_order, repo)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let service = Service::Receive;
    let mut audit = Audit::new("receive_pack", &tenant, &work_order, &repo);
    // Pre-auth lane: unauthenticated traffic can only ever occupy this small lane.
    let Some(pre_auth) = state.admission.pre_auth() else {
        return deny(&state, audit, StatusCode::SERVICE_UNAVAILABLE, "pre_auth_busy");
    };
    let authorized = match authorize(&state, &headers, &mut audit, &tenant, &work_order, &repo).await {
        Ok(a) => a,
        Err(failure) => return denied_by(&state, audit, failure),
    };
    drop(pre_auth);
    // Authenticated: the global lane (and so the body buffer) is only reachable with a valid lease.
    let Some(_global) = state.admission.global() else {
        return deny(&state, audit, StatusCode::SERVICE_UNAVAILABLE, "busy");
    };
    let Some(_lane) = state.admission.lease(&authorized.lease) else {
        return deny(&state, audit, StatusCode::TOO_MANY_REQUESTS, "lease_busy");
    };
    if !content_type_is(&headers, service.request_type()) {
        return deny(
            &state,
            audit,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "bad_content_type",
        );
    }
    if headers.contains_key(CONTENT_ENCODING) {
        return deny(
            &state,
            audit,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "bad_content_encoding",
        );
    }
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > state.limits.max_push_bytes as u64) {
        audit.bytes_in = declared.unwrap_or(0);
        return deny(&state, audit, StatusCode::PAYLOAD_TOO_LARGE, "oversized");
    }
    let bytes = match axum::body::to_bytes(body, state.limits.max_push_bytes).await {
        Ok(b) => b,
        Err(_) => return deny(&state, audit, StatusCode::PAYLOAD_TOO_LARGE, "oversized"),
    };
    audit.bytes_in = bytes.len() as u64;

    // The command list is read, and judged, before one byte reaches the forge.
    let (commands, pack) = match parse_with_pack(&bytes) {
        Ok(c) => c,
        Err(denied) => return deny(&state, audit, StatusCode::FORBIDDEN, denied.code()),
    };
    audit.refs = commands.iter().map(|c| clean_ref(&c.name)).collect();
    if let Err(denied) = authorize_push(&work_order, &commands, &state.policy) {
        return deny(&state, audit, StatusCode::FORBIDDEN, denied.code());
    }

    if !verify_pack(
        &state,
        "receive",
        &tenant,
        &work_order,
        &authorized,
        &commands,
        pack,
    )
    .await
    {
        return deny(&state, audit, StatusCode::FORBIDDEN, "commit_policy_denied");
    }

    let response = match state
        .client
        .post(upstream_url(&authorized.upstream, "git-receive-pack", None))
        .header(reqwest::header::AUTHORIZATION, state.credential.header.clone())
        .header(reqwest::header::USER_AGENT, "caretakerd-runner-git")
        .header(reqwest::header::CONTENT_TYPE, service.request_type())
        .header(reqwest::header::ACCEPT, service.result_type())
        .body(bytes.clone())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e.without_url(), "upstream receive-pack failed");
            return upstream_failure(&state, audit, "upstream_unreachable");
        }
    };
    if !upstream_ok(&response, service.result_type()) {
        let reason = format!("upstream_status_{}", response.status().as_u16());
        return upstream_failure(&state, audit, &reason);
    }
    // A report-status is small: read it whole, refuse it if it carries the credential, and note a
    // per-ref rejection (`ng <ref> …`) in the event.
    let mut response = response;
    let mut report = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if report.len().saturating_add(chunk.len()) > MAX_RECEIVE_RESPONSE_BYTES {
                    return upstream_failure(&state, audit, "upstream_response_too_large");
                }
                report.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return upstream_failure(&state, audit, "upstream_stream_error"),
        }
    }
    if contains(&report, state.credential.token.as_bytes()) {
        tracing::error!(
            "upstream receive-pack response echoed the forge credential; withheld from the runner"
        );
        return upstream_failure(&state, audit, "upstream_response_withheld");
    }
    let reason = if contains(&report, b"ng refs/") || contains(&report, b"unpack error") {
        "forge_ref_rejected"
    } else if !verify_pack(
        &state,
        "received",
        &tenant,
        &work_order,
        &authorized,
        &commands,
        pack,
    )
    .await
    {
        // The upstream may already have accepted the ref. Never attempt rollback.
        return upstream_failure(&state, audit, "published_verification_pending");
    } else {
        "ok"
    };
    let relayed = (StatusCode::OK, relayed_headers(service.result_type()), report).into_response();
    finish(&state, audit, "allowed", reason, StatusCode::OK, relayed)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}
