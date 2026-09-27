//! Webhook handler — Phase 2.
//!
//! HTTP adapter that:
//!
//! 1. Receives the forge webhook body.
//! 2. Hands it to the registered `ForgeAdapter` for the provider.
//! 3. The adapter verifies the signature and returns a `VerifiedWebhook`.
//! 4. The adapter normalises it to one or more `NormalisedEvent`s.
//! 5. The daemon hands each event to the lifecycle engine.
//!
//! The handler is intentionally thin — provider mechanics belong to
//! adapters, business policy belongs to the lifecycle engine, the
//! surface here is just the HTTP boundary.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use parking_lot::RwLock;
use serde::Serialize;
use tokio::sync::mpsc;

use caretaker_domain::TenantId;
use caretaker_forge::{ForgeAdapter, NormalisedEvent};

#[derive(Clone)]
pub struct WebhookState {
    pub tenant_by_path: Arc<RwLock<BTreeMap<String, TenantId>>>,
    pub adapters_by_path: Arc<RwLock<BTreeMap<String, Arc<dyn ForgeAdapter>>>>,
    pub delivered: Arc<parking_lot::Mutex<u64>>,
    /// Bounded ingress to the review lifecycle. The handler acknowledges a
    /// delivery only after the normalized batch is persisted when durable
    /// review state is configured (otherwise, after in-memory upsert).
    event_queue: mpsc::Sender<ReviewIntakeBatch>,
    /// Threat-intel state (replay guard + rate limiter + path guard).
    /// Phase 1: optional — `Option` lets the test paths skip it.
    /// Phase 2: always populated by `caretakerd::run`.
    pub threat_intel: Arc<crate::threats::ThreatIntel>,
}

pub struct ReviewIntakeBatch {
    pub events: Vec<NormalisedEvent>,
    pub durable_ack: tokio::sync::oneshot::Sender<bool>,
}

impl WebhookState {
    /// Default-noop constructor for tests. Production wiring uses
    /// `with_threat_intel` to install the actual guard.
    #[allow(dead_code)]
    pub fn new() -> Self {
        let (event_queue, _receiver) = mpsc::channel(1);
        Self {
            tenant_by_path: Arc::new(RwLock::new(BTreeMap::new())),
            adapters_by_path: Arc::new(RwLock::new(BTreeMap::new())),
            delivered: Arc::new(parking_lot::Mutex::new(0)),
            event_queue,
            threat_intel: Arc::new(crate::threats::ThreatIntel::new(
                std::time::Duration::from_secs(3600),
                65_536,
                256,
                50.0,
            )),
        }
    }

    /// Construct a state with the threat-intel layer wired in. Used
    /// by `caretakerd::run`; tests default to a no-op threat intel.
    pub fn with_threat_intel(
        intel: crate::threats::ThreatIntel,
        event_queue: mpsc::Sender<ReviewIntakeBatch>,
    ) -> Self {
        Self {
            tenant_by_path: Arc::new(RwLock::new(BTreeMap::new())),
            adapters_by_path: Arc::new(RwLock::new(BTreeMap::new())),
            delivered: Arc::new(parking_lot::Mutex::new(0)),
            event_queue,
            threat_intel: Arc::new(intel),
        }
    }

    pub fn register(&self, path: &str, tenant: TenantId, adapter: Arc<dyn ForgeAdapter>) {
        self.tenant_by_path.write().insert(path.to_owned(), tenant);
        self.adapters_by_path.write().insert(path.to_owned(), adapter);
    }

    pub fn deliveries(&self) -> u64 {
        *self.delivered.lock()
    }
}

#[derive(Debug, Serialize)]
struct WebhookResponse {
    accepted: usize,
    rejected: usize,
}

/// The router. Bind to a separate listener in `caretakerd`.
pub fn router(state: WebhookState) -> Router {
    let state = Arc::new(state);
    Router::new()
        .route("/webhooks/:path", post(receive))
        .with_state(state)
}

async fn receive(
    State(state): State<Arc<WebhookState>>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // Threat-intel gate: path validation + replay detection + rate
    // limit. Run BEFORE the adapter lookup so a flood of bogus paths
    // doesn't even reach the adapter registry.
    let delivery_id = headers
        .get("x-gitea-delivery")
        .or_else(|| headers.get("x-github-delivery"))
        .or_else(|| headers.get("x-forgejo-delivery"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());
    if let Err(rejection) = state.threat_intel.check(&path, delivery_id.as_deref()) {
        let status = match rejection {
            crate::threats::ThreatRejection::InvalidPath => StatusCode::NOT_FOUND,
            crate::threats::ThreatRejection::Replay => StatusCode::UNAUTHORIZED,
            crate::threats::ThreatRejection::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        };
        tracing::warn!(
            path = %path,
            rejection = ?rejection,
            "webhook rejected by threat intel"
        );
        // Compliance evidence: PCI-DSS Req 11.5, ISO 27001 A.5.7 / A.5.24,
        // ISO 9001 9.1.1, ISO 42001 A.8.4, SOC 2 CC7.4.
        let peer = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_owned());
        let user_agent = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_owned());
        let mut event =
            caretaker_evidence::ThreatIntelRejectionEvent::new(path.clone(), format!("{rejection:?}"));
        if let Some(id) = delivery_id.clone() {
            event = event.with_delivery_id(id);
        }
        if let Some(p) = peer.clone() {
            event = event.with_peer(p);
        }
        if let Some(ua) = user_agent.clone() {
            event = event.with_user_agent(ua);
        }
        caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::ThreatIntelRejection(event));
        return (status, format!("webhook rejected ({})", rejection.status())).into_response();
    }
    let adapter = {
        let map = state.adapters_by_path.read();
        map.get(&path).cloned()
    };
    let Some(adapter) = adapter else {
        state.threat_intel.release_delivery(delivery_id.as_deref());
        return (
            StatusCode::NOT_FOUND,
            format!("no adapter registered at /webhooks/{path}"),
        )
            .into_response();
    };
    let tenant = {
        let map = state.tenant_by_path.read();
        map.get(&path).cloned()
    };
    let Some(tenant) = tenant else {
        state.threat_intel.release_delivery(delivery_id.as_deref());
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant not registered for adapter path",
        )
            .into_response();
    };

    // Verify + normalise.
    let verified = match adapter.verify_webhook(&headers, &body).await {
        Ok(v) => v,
        Err(e) => {
            state.threat_intel.release_delivery(delivery_id.as_deref());
            tracing::warn!(error = %e, "webhook verification failed");
            return (StatusCode::UNAUTHORIZED, "signature verification failed").into_response();
        }
    };
    let normalised = match adapter.normalise(tenant, &path, verified).await {
        Ok(events) => events,
        Err(e) => {
            state.threat_intel.release_delivery(delivery_id.as_deref());
            tracing::warn!(error = %e, "normalise failed");
            return (StatusCode::BAD_REQUEST, "normalisation failed").into_response();
        }
    };

    let count = normalised.len();
    let (durable_ack, persisted) = tokio::sync::oneshot::channel();
    if state
        .event_queue
        .send(ReviewIntakeBatch {
            events: normalised,
            durable_ack,
        })
        .await
        .is_err()
    {
        state.threat_intel.release_delivery(delivery_id.as_deref());
        tracing::error!(path = %path, "review event queue is unavailable; refusing webhook acknowledgement");
        return (StatusCode::SERVICE_UNAVAILABLE, "review queue unavailable").into_response();
    }
    match persisted.await {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            state.threat_intel.release_delivery(delivery_id.as_deref());
            tracing::error!(path = %path, "review state could not be persisted; refusing webhook acknowledgement");
            return (StatusCode::SERVICE_UNAVAILABLE, "review state persistence failed").into_response();
        }
    }
    *state.delivered.lock() += 1;
    tracing::info!(path = %path, count, "webhook accepted");
    // Compliance evidence: §3.6 — every accepted webhook delivery
    // emits a WebhookDeliveryEvent with path, delivery_id, peer,
    // event_kind, outcome, events_emitted, authorizer_decision.
    let peer = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());
    let mut event = caretaker_evidence::WebhookDeliveryEvent::new(
        path.clone(),
        adapter.provider_kind().as_str(),
        "normalised",
        "allow",
        count as u32,
    );
    if let Some(id) = delivery_id.clone() {
        event = event.with_delivery_id(id);
    }
    if let Some(p) = peer {
        event = event.with_peer(p);
    }
    caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::WebhookDelivery(event));
    (
        StatusCode::OK,
        axum::Json(WebhookResponse {
            accepted: count,
            rejected: 0,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_forge_github::GitHubAdapter;

    #[test]
    fn register_then_lookup() {
        let s = WebhookState::new();
        let path = "github-prod".to_owned();
        let adapter: Arc<dyn ForgeAdapter> = Arc::new(GitHubAdapter::new(
            TenantId::generate(),
            "https://api.github.com",
            "test-bearer",
            "test-webhook-secret",
        ));
        s.register(&path, TenantId::generate(), adapter);
        assert_eq!(s.deliveries(), 0);
    }

    #[test]
    fn unknown_path_returns_none() {
        let s = WebhookState::new();
        assert!(s.adapters_by_path.read().get("missing").is_none());
    }
}
