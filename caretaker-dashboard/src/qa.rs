//! QA endpoints: pending visual diffs, a11y / security findings, and the
//! human-only baseline accept/reject actions.
//!
//! ```text
//! GET  /api/v1/qa/changes/{change_id}            runs (latest per kind) + pending diffs
//! GET  /api/v1/qa/changes/{change_id}/diffs      pending visual diffs, side-by-side metadata
//! GET  /api/v1/qa/changes/{change_id}/findings   a11y + security findings of the latest runs
//! POST /api/v1/qa/baselines/{id}/accept          human only   body: {"reason": "..."}
//! POST /api/v1/qa/baselines/{id}/reject          human only   body: {"reason": "..."}  (reason required)
//! ```
//!
//! Reads follow the rest of the dashboard (no authentication; they expose
//! hashes, labels and counts, never image bytes). **Writes require an
//! authenticated human**: a bearer token that the operator mapped to a
//! [`HumanId`]. Tokens of service principals and agents are never registered
//! as humans, and the baseline service independently denies any non-human
//! actor, so there is no path from this API to an agent-made decision.
//!
//! Responses and errors are typed (`caretaker_domain::qa_api`). Image
//! entries carry the producer-manifest BLAKE3 and a link built from the run's
//! report URL (http/https only, no embedded credentials).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use sha2::Digest as _;
use tracing::{error, warn};
use url::Url;

use caretaker_domain::qa_api::{
    ApiErrorBody, BaselineView, ChangeQaView, DecisionRequest, FindingsView, ImageRef, PendingDiffsView,
    QaRunView, VisualDiffView,
};
use caretaker_domain::{
    BaselineDecision, BaselineError, BaselineId, BaselineRecord, ChangeId, DecisionActor, HumanId, QaFileRef,
    QaKind, QaRepoError, QaRun, QaVisualRecord,
};
use caretaker_policy::baseline::{BaselineService, BaselineServiceError};

/// Maps a presented bearer token to the human it belongs to.
pub trait HumanAuthenticator: Send + Sync {
    fn authenticate(&self, bearer_token: &str) -> Option<HumanId>;
}

/// Token -> human, by SHA-256 of the token. The operator configures the
/// hashes (`sha256(token)` in hex), never the tokens, so the config file is
/// not a credential.
#[derive(Debug, Default, Clone)]
pub struct StaticTokenAuthenticator {
    by_hash: BTreeMap<String, HumanId>,
}

impl StaticTokenAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a human by the hex SHA-256 of their token.
    pub fn add_token_hash(&mut self, sha256_hex: &str, human: HumanId) -> Result<(), String> {
        let h = sha256_hex.to_ascii_lowercase();
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("token hash must be 64 hex characters (sha256)".to_owned());
        }
        self.by_hash.insert(h, human);
        Ok(())
    }

    /// Register a human from a plaintext token (tests and tooling that
    /// generate tokens; the daemon loads hashes).
    pub fn add_token(&mut self, token: &str, human: HumanId) {
        self.by_hash.insert(hash_token(token), human);
    }

    /// `{"<sha256-hex>": "alice", ...}` -> authenticator. Handles are
    /// validated as [`HumanId`] handles.
    pub fn from_hashed_json(src: &str) -> Result<Self, String> {
        let map: BTreeMap<String, String> = serde_json::from_str(src).map_err(|e| e.to_string())?;
        let mut a = Self::new();
        for (hash, handle) in map {
            let human = HumanId::new(&handle).map_err(|e| e.to_string())?;
            a.add_token_hash(&hash, human)?;
        }
        Ok(a)
    }

    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }
}

pub fn hash_token(token: &str) -> String {
    hex::encode(sha2::Sha256::digest(token.as_bytes()))
}

impl HumanAuthenticator for StaticTokenAuthenticator {
    fn authenticate(&self, bearer_token: &str) -> Option<HumanId> {
        if bearer_token.is_empty() {
            return None;
        }
        self.by_hash.get(&hash_token(bearer_token)).cloned()
    }
}

/// State of the QA API.
#[derive(Clone)]
pub struct QaApi {
    service: BaselineService,
    auth: Arc<dyn HumanAuthenticator>,
}

impl std::fmt::Debug for QaApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QaApi").finish_non_exhaustive()
    }
}

impl QaApi {
    pub fn new(service: BaselineService, auth: Arc<dyn HumanAuthenticator>) -> Self {
        Self { service, auth }
    }
}

/// The QA routes, ready to `merge` into the dashboard router.
pub fn router(api: QaApi) -> Router {
    Router::new()
        .route("/api/v1/qa/changes/:change_id", get(get_change))
        .route("/api/v1/qa/changes/:change_id/diffs", get(get_diffs))
        .route("/api/v1/qa/changes/:change_id/findings", get(get_findings))
        .route("/api/v1/qa/baselines/:id/accept", post(accept))
        .route("/api/v1/qa/baselines/:id/reject", post(reject))
        .with_state(Arc::new(api))
}

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

struct ApiError(StatusCode, ApiErrorBody);

impl ApiError {
    fn new(status: StatusCode, code: &str, detail: impl Into<String>) -> Self {
        Self(
            status,
            ApiErrorBody {
                error: code.to_owned(),
                detail: detail.into(),
            },
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.0, Json(self.1)).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            );
        }
        resp
    }
}

fn store_error(e: QaRepoError) -> ApiError {
    match e {
        QaRepoError::BaselineNotFound(id) => ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("baseline {id} not found"),
        ),
        QaRepoError::Baseline(BaselineError::ReasonRequired) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "a reason is required to reject a baseline",
        ),
        QaRepoError::Baseline(b @ BaselineError::AlreadyDecided { .. }) => {
            ApiError::new(StatusCode::CONFLICT, "conflict", b.to_string())
        }
        e @ QaRepoError::DecidedByAnother { .. } => {
            ApiError::new(StatusCode::CONFLICT, "conflict", e.to_string())
        }
        other => {
            error!(error = %other, "QA store error");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal error")
        }
    }
}

fn service_error(e: BaselineServiceError) -> ApiError {
    match e {
        BaselineServiceError::Denied { reason, .. } => {
            ApiError::new(StatusCode::FORBIDDEN, "forbidden", reason)
        }
        BaselineServiceError::Store(s) => store_error(s),
    }
}

fn parse_change(raw: &str) -> Result<ChangeId, ApiError> {
    raw.parse::<ChangeId>()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "bad_request", "invalid change id"))
}

fn parse_baseline(raw: &str) -> Result<BaselineId, ApiError> {
    raw.parse::<BaselineId>()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "bad_request", "invalid baseline id"))
}

/// Authenticate the caller as a human, or 401.
fn require_human(api: &QaApi, headers: &HeaderMap) -> Result<HumanId, ApiError> {
    let unauthenticated = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "a human bearer token is required",
        )
    };
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(unauthenticated)?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .ok_or_else(unauthenticated)?;
    api.auth.authenticate(token.trim()).ok_or_else(|| {
        warn!("rejected a QA write with an unknown bearer token");
        unauthenticated()
    })
}

// ---------------------------------------------------------------------------
// views
// ---------------------------------------------------------------------------

fn run_view(run: &QaRun) -> QaRunView {
    QaRunView {
        id: run.id.clone(),
        kind: run.kind,
        verdict: run.verdict,
        description: run.status_description(),
        summary: run.summary.clone(),
        head_sha: run.head_sha.clone(),
        branch: run.branch.clone(),
        producer: run.producer.clone(),
        producer_version: run.producer_version.clone(),
        report_url: run.report_url.clone(),
        completed_at: run.completed_at,
    }
}

/// `report_url` joined with a report-relative path; http(s) only, no creds.
fn image_link(report_url: Option<&str>, file: &QaFileRef) -> Option<String> {
    let base = Url::parse(report_url?).ok()?;
    let joined = base.join(&file.path).ok()?;
    let ok = matches!(joined.scheme(), "http" | "https")
        && joined.username().is_empty()
        && joined.password().is_none();
    ok.then(|| joined.to_string())
}

fn image_ref(report_url: Option<&str>, file: Option<&QaFileRef>) -> ImageRef {
    match file {
        Some(f) => ImageRef {
            link: image_link(report_url, f),
            blake3: f.blake3.clone(),
        },
        None => ImageRef::default(),
    }
}

fn latest_per_kind(runs: &[QaRun]) -> Vec<&QaRun> {
    QaKind::ALL
        .into_iter()
        .filter_map(|k| runs.iter().find(|r| r.kind == k))
        .collect()
}

fn diff_view(b: &BaselineRecord, visual_run: Option<(&QaRun, &[QaVisualRecord])>) -> VisualDiffView {
    let matched = visual_run.and_then(|(run, records)| {
        records
            .iter()
            .find(|r| r.result.target == b.target && r.result.current_blake3.as_ref() == Some(&b.content))
            .map(|r| (run, r))
    });
    let report_url = matched.and_then(|(run, _)| run.report_url.as_deref());
    let result = matched.map(|(_, r)| &r.result);
    VisualDiffView {
        baseline_id: b.id.clone(),
        snapshot_id: b.snapshot_id.clone(),
        target: b.target.clone(),
        target_label: b.target.label(),
        status: b.status,
        proposed_by: b.proposed_by.map(|p| p.as_str().to_owned()),
        proposal_reason: b.proposed_by.and(b.reason.clone()),
        result: result.map(|r| r.status),
        baseline_blake3: b.replaces.clone(),
        candidate_blake3: b.content.clone(),
        candidate_size: caretaker_domain::ImageSize {
            width: b.width,
            height: b.height,
        },
        baseline_image: image_ref(report_url, result.and_then(|r| r.baseline_image.as_ref())),
        candidate_image: image_ref(report_url, result.and_then(|r| r.current_image.as_ref())),
        diff_image: image_ref(report_url, result.and_then(|r| r.diff_image.as_ref())),
        changed: result.and_then(|r| r.changed.clone()),
        source_run: b.source_run.clone(),
    }
}

fn pending_diffs(api: &QaApi, change: &ChangeId) -> Result<Vec<VisualDiffView>, ApiError> {
    let repo = api.service.repository();
    let pending = repo.pending_for_change(change).map_err(store_error)?;
    let runs = repo.runs_for_change(change).map_err(store_error)?;
    let visual_run = runs.iter().find(|r| r.kind == QaKind::VisualRegression);
    let records = match visual_run {
        Some(r) => repo.visual_for_run(&r.id).map_err(store_error)?,
        None => Vec::new(),
    };
    Ok(pending
        .iter()
        .map(|b| diff_view(b, visual_run.map(|r| (r, records.as_slice()))))
        .collect())
}

fn baseline_view(b: &BaselineRecord) -> BaselineView {
    BaselineView {
        id: b.id.clone(),
        target_label: b.target.label(),
        branch: b.branch.clone(),
        content: b.content.clone(),
        status: b.status,
        proposed_by: b.proposed_by.map(|p| p.as_str().to_owned()),
        decided_by: b.decided_by.clone(),
        decided_at: b.decided_at,
        reason: b.reason.clone(),
    }
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

async fn get_change(
    State(api): State<Arc<QaApi>>,
    Path(raw): Path<String>,
) -> Result<Json<ChangeQaView>, ApiError> {
    let change = parse_change(&raw)?;
    let runs = api
        .service
        .repository()
        .runs_for_change(&change)
        .map_err(store_error)?;
    Ok(Json(ChangeQaView {
        runs: latest_per_kind(&runs).into_iter().map(run_view).collect(),
        pending_diffs: pending_diffs(&api, &change)?,
        change_id: change,
    }))
}

async fn get_diffs(
    State(api): State<Arc<QaApi>>,
    Path(raw): Path<String>,
) -> Result<Json<PendingDiffsView>, ApiError> {
    let change = parse_change(&raw)?;
    let diffs = pending_diffs(&api, &change)?;
    Ok(Json(PendingDiffsView {
        count: diffs.len(),
        diffs,
        change_id: change,
    }))
}

async fn get_findings(
    State(api): State<Arc<QaApi>>,
    Path(raw): Path<String>,
) -> Result<Json<FindingsView>, ApiError> {
    let change = parse_change(&raw)?;
    let repo = api.service.repository();
    let runs = repo.runs_for_change(&change).map_err(store_error)?;
    let mut view = FindingsView {
        change_id: change,
        a11y: Vec::new(),
        security: Vec::new(),
    };
    if let Some(r) = runs.iter().find(|r| r.kind == QaKind::AccessibilityAudit) {
        view.a11y = repo.a11y_for_run(&r.id).map_err(store_error)?;
    }
    if let Some(r) = runs.iter().find(|r| r.kind == QaKind::WebSecurityScan) {
        view.security = repo.security_for_run(&r.id).map_err(store_error)?;
    }
    Ok(Json(view))
}

async fn decide(
    api: Arc<QaApi>,
    headers: HeaderMap,
    raw_id: String,
    body: DecisionRequest,
    decision: BaselineDecision,
) -> Result<Json<BaselineView>, ApiError> {
    let human = require_human(&api, &headers)?;
    let id = parse_baseline(&raw_id)?;
    let reason: Option<String> = body.reason.map(|r| r.chars().take(2000).collect());
    let record = api
        .service
        .decide(
            &DecisionActor::Human(human),
            &id,
            decision,
            reason.as_deref(),
            Utc::now(),
        )
        .map_err(service_error)?;
    Ok(Json(baseline_view(&record)))
}

async fn accept(
    State(api): State<Arc<QaApi>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DecisionRequest>,
) -> Result<Json<BaselineView>, ApiError> {
    decide(api, headers, id, body, BaselineDecision::Accept).await
}

async fn reject(
    State(api): State<Arc<QaApi>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DecisionRequest>,
) -> Result<Json<BaselineView>, ApiError> {
    decide(api, headers, id, body, BaselineDecision::Reject).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use caretaker_domain::authorize::Principal;
    use caretaker_domain::{
        A11yConfidence, A11yFinding, A11yLevel, A11ySeverity, BaselineStatus, Blake3Hash, BranchName,
        ChangedRegionSummary, Digest, GitSha, QaRepository, QaSummary, QaVerdict, RepositoryId, RuleId,
        SchemaVersion, SnapshotId, SuccessCriterion, TargetKey, TargetName, TenantId, ViewportSpec,
        VisualCheckResult, VisualStatus,
    };
    use chrono::TimeZone;
    use tower::ServiceExt;

    const ALICE_TOKEN: &str = "alice-secret-token";
    const AGENT_TOKEN: &str = "agent-proposer-token";

    struct Fx {
        app: Router,
        repo: QaRepository,
        change: ChangeId,
        baseline: BaselineRecord,
    }

    fn hash(c: char) -> Blake3Hash {
        Blake3Hash::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn target() -> TargetKey {
        TargetKey {
            name: TargetName::parse("home").unwrap(),
            viewport: ViewportSpec {
                name: "desktop".into(),
                width: 1280,
                height: 720,
            },
            theme: "light".into(),
            locale: "en-US".into(),
        }
    }

    fn fixture() -> Fx {
        let repo = QaRepository::in_memory();
        let repo_id = RepositoryId::from_stable_key("github/acme/web");
        let change = ChangeId::from_stable_key("tenant|acme/web|7");
        let head = GitSha::new("abcdef0");
        let rd = Digest::sha256_hex("r");
        let pd = Digest::sha256_hex("p");
        let now = Utc.with_ymd_and_hms(2026, 10, 9, 12, 0, 0).unwrap();
        let mk_run = |kind: QaKind, verdict: QaVerdict, summary: QaSummary| QaRun {
            id: QaRun::stable_id(&repo_id, &head, kind, &rd, &pd),
            repository_id: repo_id.clone(),
            change_id: Some(change.clone()),
            kind,
            branch: BranchName::new("feat/x"),
            head_sha: head.clone(),
            base_sha: Some(GitSha::new("1234567")),
            producer: "ptyktos-qa".into(),
            producer_version: "0.4.1".into(),
            schema_version: SchemaVersion::CURRENT,
            report_digest: rd.clone(),
            report_url: Some("https://ci.example/run/9/report.html".into()),
            policy_digest: pd.clone(),
            verdict,
            summary,
            started_at: now,
            completed_at: now,
        };
        let vrun = mk_run(
            QaKind::VisualRegression,
            QaVerdict::Failed,
            QaSummary {
                targets: 2,
                visual_changed: 1,
                awaiting_review: 1,
                ..QaSummary::default()
            },
        );
        let arun = mk_run(
            QaKind::AccessibilityAudit,
            QaVerdict::Failed,
            QaSummary {
                a11y_findings: 1,
                gating_findings: 1,
                ..QaSummary::default()
            },
        );
        repo.record_run(&vrun).unwrap();
        repo.record_run(&arun).unwrap();

        let t = target();
        let content = hash('b');
        let snap = QaVisualRecord::snapshot_id_for(&vrun.id, &t);
        repo.record_visual(&[QaVisualRecord {
            run_id: vrun.id.clone(),
            snapshot_id: snap.clone(),
            result: VisualCheckResult {
                target: t.clone(),
                status: VisualStatus::Changed,
                baseline_blake3: Some(hash('a')),
                current_blake3: Some(content.clone()),
                baseline_branch: Some(BranchName::new("main")),
                current_size: None,
                changed: Some(ChangedRegionSummary {
                    region_count: 1,
                    changed_pixels: 8400,
                    changed_percentage: 14.0,
                    largest: None,
                    regions: vec![],
                }),
                baseline_image: Some(QaFileRef {
                    path: "baseline/h.png".into(),
                    blake3: Some(hash('1')),
                }),
                current_image: Some(QaFileRef {
                    path: "current/h.png".into(),
                    blake3: Some(hash('2')),
                }),
                diff_image: Some(QaFileRef {
                    path: "diff/h.png".into(),
                    blake3: None,
                }),
                error: None,
            },
        }])
        .unwrap();
        let baseline = BaselineRecord {
            id: BaselineRecord::stable_id(&repo_id, &vrun.branch, &t, &content),
            repository_id: repo_id.clone(),
            branch: vrun.branch.clone(),
            target: t,
            content,
            width: 1280,
            height: 720,
            snapshot_id: snap,
            status: BaselineStatus::Pending,
            proposed_by: None,
            proposed_at: None,
            decided_by: None,
            decided_at: None,
            reason: None,
            replaces: Some(hash('a')),
            source_run: Some(vrun.id.clone()),
            change_id: Some(change.clone()),
            promoted_from: None,
            promoted_sha: None,
            created_at: now,
        };
        repo.record_candidates(std::slice::from_ref(&baseline)).unwrap();
        repo.record_a11y_findings(
            &arun.id,
            &[A11yFinding {
                rule: RuleId::parse("WCAG-1.1.1").unwrap(),
                sc: SuccessCriterion::parse("1.1.1").unwrap(),
                level: A11yLevel::A,
                severity: A11ySeverity::Critical,
                confidence: A11yConfidence::Deterministic,
                selector: Some("img".into()),
                message: "Image missing alt".into(),
                evidence: None,
                target: None,
                suppression: None,
            }],
        )
        .unwrap();

        let mut auth = StaticTokenAuthenticator::new();
        auth.add_token(ALICE_TOKEN, HumanId::new("alice").unwrap());
        // The agent's token is deliberately NOT registered: agents are not humans.
        let service = BaselineService::new(repo.clone(), TenantId::generate());
        let app = router(QaApi::new(service, Arc::new(auth)));
        Fx {
            app,
            repo,
            change,
            baseline,
        }
    }

    async fn send(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn lists_pending_diffs_with_hashes_and_links_not_bytes() {
        let fx = fixture();
        let (st, v) = send(
            &fx.app,
            "GET",
            &format!("/api/v1/qa/changes/{}/diffs", fx.change),
            None,
            "",
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["count"], 1);
        let d = &v["diffs"][0];
        assert_eq!(d["baseline_id"], fx.baseline.id.to_string());
        assert_eq!(d["status"], "pending");
        assert_eq!(d["result"], "changed");
        assert_eq!(d["baseline_blake3"], "a".repeat(64));
        assert_eq!(d["candidate_blake3"], "b".repeat(64));
        assert_eq!(
            d["baseline_image"]["link"],
            "https://ci.example/run/9/baseline/h.png"
        );
        assert_eq!(d["baseline_image"]["blake3"], "1".repeat(64));
        assert_eq!(
            d["candidate_image"]["link"],
            "https://ci.example/run/9/current/h.png"
        );
        assert_eq!(d["diff_image"]["link"], "https://ci.example/run/9/diff/h.png");
        assert_eq!(d["changed"]["changed_pixels"], 8400);
        assert_eq!(d["target_label"], "home @1280x720 light en-US");
        // Metadata only: nothing resembling image bytes.
        assert!(!v.to_string().contains("base64"));
    }

    #[tokio::test]
    async fn change_view_has_latest_run_per_kind_and_findings_endpoint_lists_a11y() {
        let fx = fixture();
        let (st, v) = send(
            &fx.app,
            "GET",
            &format!("/api/v1/qa/changes/{}", fx.change),
            None,
            "",
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let kinds: Vec<&str> = v["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["visual_regression", "accessibility_audit"]);
        assert_eq!(v["runs"][0]["verdict"], "failed");
        assert!(v["runs"][0]["description"]
            .as_str()
            .unwrap()
            .starts_with("Visual regression"));
        assert_eq!(v["pending_diffs"].as_array().unwrap().len(), 1);

        let (st, f) = send(
            &fx.app,
            "GET",
            &format!("/api/v1/qa/changes/{}/findings", fx.change),
            None,
            "",
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(f["a11y"][0]["sc"], "1.1.1");
        assert_eq!(f["a11y"][0]["severity"], "critical");
        assert_eq!(f["security"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn writes_require_an_authenticated_human() {
        let fx = fixture();
        let uri = format!("/api/v1/qa/baselines/{}/accept", fx.baseline.id);
        // No header, wrong scheme, unknown token, and the agent's token: all 401.
        for token in [None, Some("nope"), Some(AGENT_TOKEN), Some("")] {
            let (st, body) = send(&fx.app, "POST", &uri, token, "{}").await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{token:?}");
            assert_eq!(body["error"], "unauthenticated");
        }
        let basic = Request::builder()
            .method("POST")
            .uri(&uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Basic YWxpY2U6eA==")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(
            fx.app.clone().oneshot(basic).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        // Nothing changed.
        assert_eq!(
            fx.repo.get_baseline(&fx.baseline.id).unwrap().unwrap().status,
            BaselineStatus::Pending
        );
    }

    #[tokio::test]
    async fn a_human_accepts_and_the_diff_leaves_the_pending_list() {
        let fx = fixture();
        let (st, b) = send(
            &fx.app,
            "POST",
            &format!("/api/v1/qa/baselines/{}/accept", fx.baseline.id),
            Some(ALICE_TOKEN),
            r#"{"reason":"intended redesign"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        assert_eq!(b["status"], "accepted");
        assert_eq!(b["decided_by"], "human_alice");
        assert_eq!(b["reason"], "intended redesign");

        let (_, v) = send(
            &fx.app,
            "GET",
            &format!("/api/v1/qa/changes/{}/diffs", fx.change),
            None,
            "",
        )
        .await;
        assert_eq!(v["count"], 0);

        // Decisions are final: a second decision is a conflict.
        let (st, e) = send(
            &fx.app,
            "POST",
            &format!("/api/v1/qa/baselines/{}/reject", fx.baseline.id),
            Some(ALICE_TOKEN),
            r#"{"reason":"changed my mind"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(e["error"], "conflict");
    }

    #[tokio::test]
    async fn rejecting_needs_a_reason() {
        let fx = fixture();
        let uri = format!("/api/v1/qa/baselines/{}/reject", fx.baseline.id);
        let (st, e) = send(&fx.app, "POST", &uri, Some(ALICE_TOKEN), "{}").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(e["error"], "bad_request");
        let (st, b) = send(
            &fx.app,
            "POST",
            &uri,
            Some(ALICE_TOKEN),
            r#"{"reason":"unintended shift"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(b["status"], "rejected");
    }

    #[tokio::test]
    async fn an_agent_proposal_is_visible_but_does_not_leave_the_pending_list() {
        let fx = fixture();
        fx.repo
            .propose_baseline(
                &fx.baseline.id,
                Principal::AgentProposer,
                Utc::now(),
                Some("looks intended"),
            )
            .unwrap();
        let (_, v) = send(
            &fx.app,
            "GET",
            &format!("/api/v1/qa/changes/{}/diffs", fx.change),
            None,
            "",
        )
        .await;
        assert_eq!(v["count"], 1);
        assert_eq!(v["diffs"][0]["status"], "proposed");
        assert_eq!(v["diffs"][0]["proposed_by"], "agent-proposer");
        assert_eq!(v["diffs"][0]["proposal_reason"], "looks intended");
    }

    #[tokio::test]
    async fn bad_ids_and_unknown_baselines() {
        let fx = fixture();
        let (st, _) = send(&fx.app, "GET", "/api/v1/qa/changes/not-an-id/diffs", None, "").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = send(
            &fx.app,
            "POST",
            "/api/v1/qa/baselines/nope/accept",
            Some(ALICE_TOKEN),
            "{}",
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let missing = BaselineId::from_stable_key("missing");
        let (st, e) = send(
            &fx.app,
            "POST",
            &format!("/api/v1/qa/baselines/{missing}/accept"),
            Some(ALICE_TOKEN),
            "{}",
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(e["error"], "not_found");
    }

    #[test]
    fn authenticator_loads_hashes_not_tokens() {
        let json = format!(
            r#"{{"{}": "alice", "{}": "bob@example.org"}}"#,
            hash_token("t1"),
            hash_token("t2")
        );
        let a = StaticTokenAuthenticator::from_hashed_json(&json).unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a.authenticate("t1").unwrap().handle(), "alice");
        assert_eq!(a.authenticate("t2").unwrap().handle(), "bob@example.org");
        assert!(a.authenticate("t3").is_none());
        assert!(a.authenticate("").is_none());
        // Bad hash, bad handle.
        assert!(StaticTokenAuthenticator::from_hashed_json(r#"{"abc": "alice"}"#).is_err());
        assert!(
            StaticTokenAuthenticator::from_hashed_json(&format!(r#"{{"{}": "a b"}}"#, hash_token("x")))
                .is_err()
        );
    }

    #[test]
    fn image_links_reject_hostile_urls() {
        let f = QaFileRef {
            path: "diff/h.png".into(),
            blake3: None,
        };
        assert!(image_link(Some("https://ci.example/r/report.html"), &f).is_some());
        assert!(image_link(Some("https://u:p@ci.example/r/report.html"), &f).is_none());
        assert!(image_link(Some("ftp://ci.example/r/report.html"), &f).is_none());
        assert!(image_link(None, &f).is_none());
        let evil = QaFileRef {
            path: "javascript:alert(1)".into(),
            blake3: None,
        };
        assert!(image_link(Some("https://ci.example/r/report.html"), &evil).is_none());
        let snap = SnapshotId::generate();
        let _ = snap;
    }
}
