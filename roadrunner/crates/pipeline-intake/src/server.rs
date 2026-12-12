//! The HTTP surface: the GitHub webhook, run status, and the approval/rollback API.
//!
//! `POST /webhooks/github` is authenticated by the delivery's HMAC, not by a bearer token (GitHub
//! cannot send one). Everything else that changes state needs the API token **and** an
//! `x-actor` header naming who is acting: approvals are attributed, and the person whose push
//! started a run cannot approve it. If no token is configured those endpoints answer 503 rather
//! than being open. (A bearer token plus a self-declared actor is a stopgap for real identity;
//! it is where kleis `rel` checks belong.)

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use saga_pipeline::intake::{handle, Action, Delivery, IntakeConfig};
use saga_pipeline::run::RunState;
use serde_json::{json, Value};
use tracing::{error, info, warn};

use crate::driver::{Driver, DriverError};
use crate::leases::Leases;
use crate::ports::RunnerPort;
use crate::pr_gate::GateService;

/// GitHub caps webhook payloads at 25 MiB; real pushes are far smaller.
const MAX_BODY: usize = 5 * 1024 * 1024;
/// How many delivery ids are remembered for redelivery suppression.
const SEEN_CAP: usize = 4096;

#[derive(Default)]
struct Recent {
    ids: VecDeque<String>,
    set: std::collections::HashSet<String>,
}

impl Recent {
    /// Forget `id` so a redelivery of it is processed again.
    fn remove(&mut self, id: &str) {
        if self.set.remove(id) {
            self.ids.retain(|x| x != id);
        }
    }

    /// `true` if `id` is new.
    fn insert(&mut self, id: &str) -> bool {
        if !self.set.insert(id.to_string()) {
            return false;
        }
        self.ids.push_back(id.to_string());
        while self.ids.len() > SEEN_CAP {
            if let Some(old) = self.ids.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

struct Inner {
    cfg: IntakeConfig,
    driver: Arc<Driver>,
    runners: Arc<dyn RunnerPort>,
    leases: Mutex<Leases>,
    seen: Mutex<Recent>,
    /// build dedupe key -> run id, for runs still in flight. `None` is a reservation: the build is
    /// being submitted and has no run id yet. Reserving is atomic with the check, so two
    /// concurrent deliveries for one commit cannot both submit.
    building: Mutex<HashMap<String, Option<String>>>,
    api_token: Option<String>,
    /// The pull-request gate, when this deployment serves one.
    gate: Option<Arc<GateService>>,
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

impl AppState {
    #[must_use]
    pub fn new(
        cfg: IntakeConfig,
        driver: Arc<Driver>,
        runners: Arc<dyn RunnerPort>,
        api_token: Option<String>,
    ) -> Self {
        Self::build(cfg, driver, runners, api_token, None)
    }

    /// A deployment that also serves the pull-request gate.
    #[must_use]
    pub fn with_gate(
        cfg: IntakeConfig,
        driver: Arc<Driver>,
        runners: Arc<dyn RunnerPort>,
        api_token: Option<String>,
        gate: Arc<GateService>,
    ) -> Self {
        Self::build(cfg, driver, runners, api_token, Some(gate))
    }

    fn build(
        cfg: IntakeConfig,
        driver: Arc<Driver>,
        runners: Arc<dyn RunnerPort>,
        api_token: Option<String>,
        gate: Option<Arc<GateService>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                cfg,
                driver,
                runners,
                leases: Mutex::new(Leases::new()),
                seen: Mutex::new(Recent::default()),
                building: Mutex::new(HashMap::new()),
                api_token: api_token.filter(|t| !t.is_empty()),
                gate,
            }),
        }
    }

    #[must_use]
    pub fn driver(&self) -> &Arc<Driver> {
        &self.inner.driver
    }

    /// How many build dedupe entries are held (in-flight builds plus reservations).
    #[must_use]
    pub fn building_len(&self) -> usize {
        self.inner
            .building
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Release the runners of finished jobs and of leases past their TTL. Run periodically.
    pub async fn sweep_runners(&self) {
        let due = self
            .inner
            .leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sweep(Utc::now());
        for job_id in due {
            match self.inner.runners.release(job_id).await {
                Ok(()) => self
                    .inner
                    .leases
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .forget(job_id),
                Err(e) => {
                    warn!(job_id, error = %e, "runner release failed; will retry on the next sweep")
                }
            }
        }
    }
}

type Reply = (StatusCode, Json<Value>);

fn reply(status: u16, v: Value) -> Reply {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(v),
    )
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/webhooks/github", post(github_webhook))
        .route("/webhooks/github/gate", post(github_gate))
        .route("/runs/{id}", get(get_run))
        .route("/runs/{id}/approve", post(approve_run))
        .route("/runs/{id}/reject", post(reject_run))
        .route("/runs/{id}/rollback", post(rollback_run))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

async fn github_webhook(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Reply {
    let (reply, seen_id) = process_delivery(&st, &headers, &body).await;
    // A delivery that failed for a reason that may pass (the queue was down, the edge refused)
    // must be processable when GitHub redelivers it, so it is not left marked as seen.
    if reply.0.is_server_error() {
        if let Some(id) = seen_id {
            st.inner
                .seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id);
        }
    }
    reply
}

async fn github_gate(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Reply {
    let Some(gate) = st.inner.gate.clone() else {
        return reply(503, json!({"error": "the PR gate is not configured"}));
    };
    let (code, v) = gate.deliver(&headers, &body).await;
    reply(code, v)
}

/// Handle one delivery. Also returns the delivery id if this call marked it as seen.
async fn process_delivery(
    st: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
) -> (Reply, Option<String>) {
    let mut seen_id = None;
    let reply = process_delivery_inner(st, headers, body, &mut seen_id).await;
    (reply, seen_id)
}

async fn process_delivery_inner(
    st: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    seen_id: &mut Option<String>,
) -> Reply {
    let (Some(event), Some(signature)) = (
        header(headers, "x-github-event"),
        header(headers, "x-hub-signature-256"),
    ) else {
        return reply(
            400,
            json!({"error": "x-github-event and x-hub-signature-256 are required"}),
        );
    };
    let action = match handle(
        &st.inner.cfg,
        Delivery {
            event,
            signature,
            body,
        },
    ) {
        Ok(a) => a,
        Err(e) => return reply(e.http_status(), json!({"error": e.to_string()})),
    };
    // Only an authenticated delivery may mark an id as seen.
    if let Some(id) = header(headers, "x-github-delivery") {
        if !st
            .inner
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id)
        {
            return reply(200, json!({"status": "duplicate_delivery"}));
        }
        *seen_id = Some(id.to_string());
    }

    match action {
        Action::Ignore { reason } => reply(200, json!({"status": "ignored", "reason": reason})),

        Action::StartRun(req) => {
            let key = req.build.dedupe_key();
            // Check-and-reserve under one lock. Entries whose run has finished (or was dropped
            // from the store) are pruned here, so the map holds only runs in flight.
            {
                let mut building = st
                    .inner
                    .building
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                building.retain(|_, run| match run {
                    None => true,
                    Some(id) => st
                        .inner
                        .driver
                        .store
                        .get(id)
                        .is_some_and(|r| !r.run.is_finished()),
                });
                if let Some(existing) = building.get(&key) {
                    return reply(
                        200,
                        json!({"status": "already_building", "run_id": existing}),
                    );
                }
                building.insert(key.clone(), None);
            }
            let (kind, hostname, project) =
                (req.kind, req.hostname.clone(), req.build.project.clone());
            match st.inner.driver.start(*req).await {
                Ok(started) => {
                    st.inner
                        .building
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, Some(started.run_id.clone()));
                    info!(run_id = %started.run_id, %project, %hostname, "build submitted");
                    let driver = st.inner.driver.clone();
                    let (run_id, lane) = (started.run_id.clone(), started.lane);
                    tokio::spawn(async move { driver.drive(&run_id, lane).await });
                    reply(
                        202,
                        json!({"status": "build_submitted", "run_id": started.run_id, "kind": format!("{kind:?}").to_lowercase(), "hostname": hostname, "lane": started.lane.wire_name()}),
                    )
                }
                Err(e) => {
                    // The reservation must not outlive a failed submission, or a retry of this
                    // commit would be told it is already building.
                    st.inner
                        .building
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&key);
                    warn!(%project, error = %e, "could not start run");
                    reply(e.http_status(), json!({"error": e.to_string()}))
                }
            }
        }

        Action::TearDownPreview { project, hostname } => {
            match st.inner.driver.teardown_preview(&hostname).await {
                Ok(was_live) => {
                    info!(%project, %hostname, was_live, "preview torn down");
                    reply(
                        200,
                        json!({"status": if was_live { "torn_down" } else { "nothing_live" }, "hostname": hostname}),
                    )
                }
                Err(e) => {
                    error!(%project, %hostname, error = %e, "preview teardown failed");
                    reply(502, json!({"error": e}))
                }
            }
        }

        Action::ProvisionRunner {
            project,
            job_id,
            spec,
        } => {
            let (lease, fresh) = {
                let mut leases = st
                    .inner
                    .leases
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let (l, fresh) = leases.request_spec(job_id, &project, spec, Utc::now());
                (l.clone(), fresh)
            };
            if !fresh {
                return reply(
                    200,
                    json!({"status": "runner_already_requested", "job_id": job_id}),
                );
            }
            match st.inner.runners.provision(&lease).await {
                Ok(()) => reply(
                    202,
                    json!({"status": "runner_provisioning", "job_id": job_id}),
                ),
                Err(e) => {
                    warn!(job_id, error = %e, "runner not provisioned");
                    st.inner
                        .leases
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .forget(job_id);
                    reply(
                        200,
                        json!({"status": "runner_unavailable", "job_id": job_id, "reason": e}),
                    )
                }
            }
        }

        Action::ReleaseRunner { job_id } => {
            st.inner
                .leases
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .release(job_id);
            st.sweep_runners().await;
            reply(200, json!({"status": "runner_released", "job_id": job_id}))
        }
    }
}

/// Constant-time equality for the API token.
fn token_matches(given: &str, expected: &str) -> bool {
    let (a, b) = (given.as_bytes(), expected.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

/// Authenticate an API call and return who is acting.
fn actor(st: &AppState, headers: &HeaderMap) -> Result<String, Reply> {
    let Some(expected) = &st.inner.api_token else {
        return Err(reply(
            503,
            json!({"error": "the run API is disabled: no API token is configured"}),
        ));
    };
    let given = header(headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !token_matches(given, expected) {
        return Err(reply(401, json!({"error": "bad or missing bearer token"})));
    }
    match header(headers, "x-actor")
        .map(str::trim)
        .filter(|a| !a.is_empty() && a.len() <= 128)
    {
        Some(a) => Ok(a.to_string()),
        None => Err(reply(
            400,
            json!({"error": "x-actor (who is acting) is required"}),
        )),
    }
}

fn state_json(s: &RunState) -> Value {
    match s {
        RunState::Running { stage } => json!({"state": "running", "stage": stage}),
        RunState::AwaitingApproval => json!({"state": "awaiting_approval"}),
        RunState::Succeeded => json!({"state": "succeeded"}),
        RunState::Failed { stage, reason } => {
            json!({"state": "failed", "stage": stage, "reason": reason})
        }
        RunState::Cancelled => json!({"state": "cancelled"}),
    }
}

async fn get_run(State(st): State<AppState>, Path(id): Path<String>) -> Reply {
    let Some(rec) = st.inner.driver.store.get(&id) else {
        return reply(404, json!({"error": "unknown run"}));
    };
    reply(
        200,
        json!({
            "run_id": rec.id,
            "project": rec.req.build.project,
            "commit": rec.req.build.source.commit,
            "hostname": rec.req.hostname,
            "kind": rec.req.kind,
            "triggered_by": rec.req.actor,
            "status": state_json(rec.run.state()),
            "digest": rec.run.digest(),
            "approvals": rec.run.approvals().iter().map(|a| &a.approver).collect::<Vec<_>>(),
            "log": rec.log.iter().map(|l| json!({"at": l.at, "stage": l.stage, "message": l.message})).collect::<Vec<_>>(),
        }),
    )
}

fn driver_error(e: &DriverError) -> Reply {
    match e {
        DriverError::UnknownRun => reply(404, json!({"error": e.to_string()})),
        DriverError::Run(_) => reply(409, json!({"error": e.to_string()})),
        DriverError::Edge(_) | DriverError::Other(_) => reply(502, json!({"error": e.to_string()})),
    }
}

async fn approve_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Reply {
    let who = match actor(&st, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    match st.inner.driver.approve(&id, &who) {
        Ok(promote_now) => {
            if promote_now {
                let driver = st.inner.driver.clone();
                tokio::spawn(async move { driver.promote(&id).await });
            }
            reply(
                200,
                json!({"status": if promote_now { "approved_promoting" } else { "approved_more_needed" }}),
            )
        }
        Err(e) => driver_error(&e),
    }
}

async fn reject_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Reply {
    let who = match actor(&st, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let reason = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("reason").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| "no reason given".to_string());
    match st.inner.driver.reject(&id, &who, &reason) {
        Ok(()) => {
            st.inner.driver.report_final(&id).await;
            reply(200, json!({"status": "rejected"}))
        }
        Err(e) => driver_error(&e),
    }
}

async fn rollback_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Reply {
    if let Err(r) = actor(&st, &headers) {
        return r;
    }
    match st.inner.driver.rollback(&id).await {
        Ok(()) => reply(200, json!({"status": "rolled_back"})),
        Err(e) => driver_error(&e),
    }
}
