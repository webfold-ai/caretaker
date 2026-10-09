//! Web dashboard. axum-based, single-binary surface.
//!
//! Phase 1 ships:
//!
//! - `GET /healthz` — liveness.
//! - `GET /readyz` — readiness (returns 200 once the policy bundle has
//!   loaded).
//! - `GET /api/v1/inventory` — list of repository records (filterable).
//! - `GET /api/v1/repositories/{id}` — single repository detail.
//! - `GET /api/v1/repositories/{id}/plan` — last computed plan for a
//!   repository.
//!
//! Real surfaces (dependency dashboard, fleet dashboards, exceptions
//! registry) land in Phase 2/3.

#![forbid(unsafe_code)]

pub mod qa;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json},
    routing::get,
    Router,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

use caretaker_domain::ChangeId;
use caretaker_inventory::RepositoryRecord;
use caretaker_review::ReviewQueue;

#[derive(Debug, Clone, Default)]
pub struct DashboardState {
    pub repositories: Arc<parking_lot::RwLock<BTreeMap<String, RepositoryRecord>>>,
    pub last_plan_for_repo: Arc<parking_lot::RwLock<BTreeMap<String, serde_json::Value>>>,
    pub review_queue: Arc<parking_lot::RwLock<ReviewQueue>>,
    pub policy_loaded: Arc<std::sync::atomic::AtomicBool>,
    /// Last SSDLC compliance measurement per `owner/repo`, recorded by
    /// the daemon's reconciliation sweep. `caretaker_ossf::RepoCompliance`
    /// as JSON to keep the dashboard crate independent of the ossf crate.
    pub compliance: Arc<parking_lot::RwLock<BTreeMap<String, serde_json::Value>>>,
    /// The QA endpoints (pending visual diffs, findings, human-only baseline
    /// decisions). `None` leaves them unmounted.
    pub qa: Option<qa::QaApi>,
}

impl DashboardState {
    pub fn new() -> Self {
        Self {
            repositories: Arc::new(parking_lot::RwLock::new(BTreeMap::new())),
            last_plan_for_repo: Arc::new(parking_lot::RwLock::new(BTreeMap::new())),
            review_queue: Arc::new(parking_lot::RwLock::new(ReviewQueue::default())),
            compliance: Arc::new(parking_lot::RwLock::new(BTreeMap::new())),
            policy_loaded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            qa: None,
        }
    }

    /// Mount the QA endpoints.
    pub fn with_qa(mut self, api: qa::QaApi) -> Self {
        self.qa = Some(api);
        self
    }

    pub fn upsert_repository(&self, record: RepositoryRecord) {
        self.repositories.write().insert(record.id.0.clone(), record);
    }

    pub fn record_plan(&self, repo_id: &str, plan: serde_json::Value) {
        self.last_plan_for_repo.write().insert(repo_id.to_owned(), plan);
    }

    /// Record the latest compliance measurement for a repository.
    pub fn record_compliance(&self, repo_path: &str, compliance: &serde_json::Value) {
        self.compliance
            .write()
            .insert(repo_path.to_owned(), compliance.clone());
    }

    /// Snapshot of the fleet compliance matrix (sorted by repo path).
    pub fn compliance_snapshot(&self) -> Vec<(String, serde_json::Value)> {
        self.compliance
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn mark_policy_loaded(&self) {
        self.policy_loaded
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The router. Bind to a `TcpListener` from `caretakerd`.
pub fn router(state: DashboardState) -> Router {
    let qa_routes = state.qa.clone().map(qa::router);
    let state = Arc::new(state);
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/inventory", get(list_inventory))
        .route("/api/v1/repositories/:id", get(get_repository))
        .route("/api/v1/repositories/:id/plan", get(get_last_plan))
        .route("/api/v1/reviews/queue", get(get_review_queue))
        .route("/api/v1/reviews/results", get(get_review_results))
        .route("/api/v1/reviews/changes/:id", get(get_review_change))
        .route("/api/v1/compliance", get(list_compliance))
        .with_state(state);
    match qa_routes {
        Some(qa) => app.merge(qa),
        None => app,
    }
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn readyz(State(state): State<Arc<DashboardState>>) -> impl IntoResponse {
    if state.policy_loaded.load(std::sync::atomic::Ordering::SeqCst) {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "policy not yet loaded")
    }
}

#[derive(Debug, Deserialize)]
pub struct InventoryQuery {
    pub tier: Option<String>,
    pub kind: Option<String>,
    pub lifecycle: Option<String>,
}

async fn list_inventory(
    State(state): State<Arc<DashboardState>>,
    Query(q): Query<InventoryQuery>,
) -> impl IntoResponse {
    let g = state.repositories.read();
    let filtered: Vec<&RepositoryRecord> = g
        .values()
        .filter(|r| match &q.kind {
            Some(s) => format!("{:?}", r.classification.kind).eq_ignore_ascii_case(s),
            None => true,
        })
        .filter(|r| match &q.tier {
            Some(s) => r.classification.criticality.as_str().eq_ignore_ascii_case(s),
            None => true,
        })
        .filter(|r| match &q.lifecycle {
            Some(s) => format!("{:?}", r.lifecycle_state).eq_ignore_ascii_case(s),
            None => true,
        })
        .collect();
    Json(InventoryResponse {
        count: filtered.len(),
        items: filtered.into_iter().cloned().collect(),
    })
}

async fn get_repository(
    State(state): State<Arc<DashboardState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.repositories.read().get(&id).cloned() {
        Some(rec) => Json(rec).into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn get_last_plan(
    State(state): State<Arc<DashboardState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.last_plan_for_repo.read().get(&id).cloned() {
        Some(p) => Json(p).into_response(),
        None => (StatusCode::NOT_FOUND, "no plan yet").into_response(),
    }
}

async fn get_review_queue(State(state): State<Arc<DashboardState>>) -> impl IntoResponse {
    let queue = state.review_queue.read();
    Json(ReviewQueueResponse {
        count: queue.len(),
        items: queue.pending(),
    })
}

async fn get_review_results(State(state): State<Arc<DashboardState>>) -> impl IntoResponse {
    let queue = state.review_queue.read();
    let items = queue.completed_runs();
    Json(ReviewResultsResponse {
        count: items.len(),
        items,
    })
}

async fn get_review_change(
    State(state): State<Arc<DashboardState>>,
    Path(raw_id): Path<String>,
) -> impl IntoResponse {
    let change_id = match raw_id.parse::<ChangeId>() {
        Ok(change_id) => change_id,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid change id").into_response(),
    };
    match state.review_queue.read().lookup_change(&change_id) {
        Some(status) => Json(status).into_response(),
        None => (StatusCode::NOT_FOUND, "review change not found").into_response(),
    }
}

#[derive(Debug, Serialize)]
struct ComplianceResponse {
    count: usize,
    items: Vec<ComplianceItem>,
}

#[derive(Debug, Serialize)]
struct ComplianceItem {
    repository: String,
    compliance: serde_json::Value,
}

async fn list_compliance(State(state): State<Arc<DashboardState>>) -> impl IntoResponse {
    let items: Vec<ComplianceItem> = state
        .compliance_snapshot()
        .into_iter()
        .map(|(repository, compliance)| ComplianceItem {
            repository,
            compliance,
        })
        .collect();
    Json(ComplianceResponse {
        count: items.len(),
        items,
    })
}

#[derive(Debug, Serialize)]
struct InventoryResponse {
    count: usize,
    items: Vec<RepositoryRecord>,
}

#[derive(Debug, Serialize)]
struct ReviewQueueResponse {
    count: usize,
    items: Vec<caretaker_review::ReviewCandidate>,
}

#[derive(Debug, Serialize)]
struct ReviewResultsResponse {
    count: usize,
    items: Vec<caretaker_domain::ReviewRun>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_returns_ok() {
        let app = router(DashboardState::new());
        let req = Request::builder().uri("/healthz").body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn readyz_returns_503_until_policy_loaded() {
        let app = router(DashboardState::new());
        let req = Request::builder().uri("/readyz").body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let app = router({
            let s = DashboardState::new();
            s.mark_policy_loaded();
            s
        });
        let req = Request::builder().uri("/readyz").body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn compliance_endpoint_reflects_recorded_state() {
        let app = router({
            let s = DashboardState::new();
            s.record_compliance(
                "acme/widget",
                &serde_json::json!({
                    "repository": "acme/widget",
                    "files": [[".github/workflows/ci.yml", {"state": "compliant"}]],
                    "ruleset": {"state": "compliant"},
                    "scorecard": null
                }),
            );
            s
        });
        let req = Request::builder()
            .uri("/api/v1/compliance")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["items"][0]["repository"], "acme/widget");
        assert_eq!(v["items"][0]["compliance"]["files"][0][1]["state"], "compliant");
    }

    #[tokio::test]
    async fn compliance_endpoint_is_empty_before_first_sweep() {
        let app = router(DashboardState::new());
        let req = Request::builder()
            .uri("/api/v1/compliance")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["count"], 0);
    }
}
