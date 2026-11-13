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
            "0123456789abcdef0123456789abcdef",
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

// ---------------------------------------------------------------------------
// Negative-path coverage for the inbound webhook HMAC verification.
//
// The production comparison lives in
// `caretaker_forge_github::GitHubAdapter::verify_signature`, which the
// `receive` handler below reaches through `ForgeAdapter::verify_webhook`.
// These tests drive the REAL axum router over a real TCP listener and
// assert the real HTTP outcome, so nothing here can pass by asserting on
// a mock.
//
// The signing oracle below is deliberately an INDEPENDENT implementation
// of HMAC-SHA256 (RFC 2104) built on `sha2`, which caretakerd already
// depends on. If it agreed with production only by construction it would
// prove nothing; `hmac_oracle_matches_rfc4231_test_case_1` pins it to a
// published vector so a bug in the oracle cannot mask a bug in production.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod hmac_negative {
    use super::tests_support::*;

    /// A body the GitHub adapter normalises to zero events (`ping` is not
    /// one of the Phase-1 normalised kinds), so a *correctly signed*
    /// delivery exercises verification end-to-end and still reaches 200.
    const PING_BODY: &str = r#"{"zen":"Keep it logically awesome.","hook_id":1}"#;

    // --- positive control -------------------------------------------------

    #[tokio::test]
    async fn correctly_signed_delivery_is_accepted() {
        // The control. Without it, "rejected" assertions below could be
        // satisfied by a router that rejects everything.
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        let r = h
            .post(
                "delivery-ok-1",
                PING_BODY,
                &sign("0123456789abcdef0123456789abcdef", PING_BODY),
            )
            .await;
        assert_eq!(r.status(), 200, "valid signature must be accepted");
        assert!(
            r.body.contains("\"accepted\":0"),
            "expected the ping to normalise to zero events, got {}",
            r.body
        );
        assert_eq!(h.state.deliveries(), 1);
    }

    // --- negative 1: bad signature ---------------------------------------

    #[tokio::test]
    async fn signature_over_a_different_body_is_rejected() {
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        // Signature is valid, but for a body the attacker substituted.
        let r = h
            .post(
                "delivery-bad-sig-1",
                r#"{"zen":"tampered"}"#,
                &sign("0123456789abcdef0123456789abcdef", PING_BODY),
            )
            .await;
        assert_eq!(r.status(), 401, "signature/body mismatch must be refused");
        assert_eq!(
            r.body, "signature verification failed",
            "the refusal body must not leak why"
        );
        assert_eq!(h.state.deliveries(), 0, "nothing may be acknowledged");
    }

    #[tokio::test]
    async fn signature_from_the_wrong_secret_is_rejected() {
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        let r = h
            .post(
                "delivery-bad-sig-2",
                PING_BODY,
                &sign("abcdefabcdefabcdefabcdefabcdefabcdefab", PING_BODY),
            )
            .await;
        assert_eq!(r.status(), 401, "wrong-secret signature must be refused");
        assert_eq!(h.state.deliveries(), 0);
    }

    #[tokio::test]
    async fn signature_with_a_single_flipped_nibble_is_rejected() {
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        let good = sign("0123456789abcdef0123456789abcdef", PING_BODY);
        // Flip the LAST hex digit of the digest — the attacker keeps the
        // `sha256=` prefix and the 64-char length, so only a real
        // comparison can catch this.
        let last = good.as_bytes()[good.len() - 1];
        let flipped = if last == b'0' { '1' } else { '0' };
        let mut tampered = good.clone();
        tampered.pop();
        tampered.push(flipped as char);
        assert!(tampered.starts_with("sha256="), "prefix must survive");
        assert_eq!(tampered.len(), good.len(), "length must survive");
        let r = h.post("delivery-bad-sig-3", PING_BODY, &tampered).await;
        assert_eq!(r.status(), 401, "one-nibble difference must be refused");
        assert_eq!(h.state.deliveries(), 0);
    }

    #[tokio::test]
    async fn missing_signature_header_is_rejected() {
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        let r = h.post_without_signature("delivery-no-sig-1", PING_BODY).await;
        assert_eq!(r.status(), 401, "an unsigned delivery must be refused");
        assert_eq!(h.state.deliveries(), 0);
    }

    // --- negative 2: replayed delivery id -------------------------------

    #[tokio::test]
    async fn replayed_delivery_id_is_rejected() {
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        let sig = sign("0123456789abcdef0123456789abcdef", PING_BODY);
        let first = h.post("delivery-replay-1", PING_BODY, &sig).await;
        assert_eq!(first.status(), 200, "first delivery is legitimate");
        assert_eq!(h.state.deliveries(), 1);

        // Byte-identical replay: same body, same signature, same id.
        let replay = h.post("delivery-replay-1", PING_BODY, &sig).await;
        assert_eq!(replay.status(), 401, "replayed delivery id must be refused");
        assert_eq!(
            h.state.deliveries(),
            1,
            "a replay must not be counted as a second delivery"
        );
    }

    #[tokio::test]
    async fn a_refused_delivery_releases_its_id_for_a_genuine_retry() {
        // Fail-closed on the signature must not poison the replay guard:
        // the forge's real retry of the same id has to be able to land.
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        let forged = h
            .post(
                "delivery-retry-1",
                PING_BODY,
                &sign("abcdefabcdefabcdefabcdefabcdefabcdefab", PING_BODY),
            )
            .await;
        assert_eq!(forged.status(), 401);
        let good = h
            .post(
                "delivery-retry-1",
                PING_BODY,
                &sign("0123456789abcdef0123456789abcdef", PING_BODY),
            )
            .await;
        assert_eq!(good.status(), 200, "genuine retry must be accepted");
        assert_eq!(h.state.deliveries(), 1);
    }

    // --- negative 3: missing secret --------------------------------------

    #[tokio::test]
    async fn an_empty_configured_secret_refuses_every_delivery() {
        // Fail closed: with no secret configured the adapter must reject
        // even a signature that is "correct" for the empty key.
        let h = Harness::start("").await;
        let r = h
            .post("delivery-no-secret-1", PING_BODY, &sign("", PING_BODY))
            .await;
        assert_eq!(r.status(), 401, "an unconfigured secret must refuse all");
        assert_eq!(h.state.deliveries(), 0);
    }

    #[tokio::test]
    async fn an_empty_configured_secret_refuses_even_without_a_header() {
        let h = Harness::start("").await;
        let r = h.post_without_signature("delivery-no-secret-2", PING_BODY).await;
        assert_eq!(r.status(), 401);
        assert_eq!(h.state.deliveries(), 0);
    }

    // --- negative 4/5: short secret and clock skew ------------------------

    /// 31 bytes — one below `MIN_WEBHOOK_SECRET_BYTES`.
    const SHORT_SECRET: &str = "0123456789abcdef0123456789abcde";
    /// Exactly `MIN_WEBHOOK_SECRET_BYTES`.
    const MINIMUM_SECRET: &str = "0123456789abcdef0123456789abcdef";

    #[tokio::test]
    async fn a_31_byte_secret_is_refused_even_with_a_correct_signature() {
        // Fail closed. A secret one byte under the 32-byte minimum is
        // guessable, so accepting a correct signature under it accepts
        // every forged delivery too. The daemon must answer exactly like
        // the bad-signature path: 401, nothing persisted.
        assert_eq!(SHORT_SECRET.len(), 31);
        let h = Harness::start(SHORT_SECRET).await;
        let r = h
            .post(
                "delivery-short-secret-1",
                PING_BODY,
                &sign(SHORT_SECRET, PING_BODY),
            )
            .await;
        assert_eq!(r.status(), 401, "a sub-minimum secret must be refused");
        assert_eq!(h.state.deliveries(), 0);
    }

    #[tokio::test]
    async fn a_32_byte_secret_still_verifies_a_valid_signature() {
        // The boundary: exactly at the minimum nothing changes — a valid
        // signature under an adequate secret is accepted as before.
        assert_eq!(MINIMUM_SECRET.len(), 32);
        let h = Harness::start(MINIMUM_SECRET).await;
        let r = h
            .post(
                "delivery-minimum-secret-1",
                PING_BODY,
                &sign(MINIMUM_SECRET, PING_BODY),
            )
            .await;
        assert_eq!(r.status(), 200, "a 32-byte secret must verify");
        assert_eq!(h.state.deliveries(), 1);
    }

    #[tokio::test]
    async fn webhook_signatures_carry_no_timestamp_known_gap() {
        // DOCUMENTED GAP. `X-Hub-Signature-256` is HMAC(secret, body)
        // only — GitHub, Gitea and GitLab all sign a body that contains no
        // signing timestamp, so there is no skew window to bound. The
        // daemon's only defence against a captured body+signature replayed
        // later is the delivery-id replay guard
        // (`delivery_replayed_delivery_id_is_rejected`), and a replay
        // under a FRESH delivery id is not detected at all.
        let h = Harness::start("0123456789abcdef0123456789abcdef").await;
        let sig = sign("0123456789abcdef0123456789abcdef", PING_BODY);
        let first = h.post("delivery-skew-fresh-1", PING_BODY, &sig).await;
        assert_eq!(first.status(), 200);
        // Same captured body + signature, brand-new delivery id: there is
        // no age check to reject this on.
        let late = h.post("delivery-skew-fresh-2", PING_BODY, &sig).await;
        assert_eq!(late.status(), 200, "documents the absent timestamp/skew window");
        assert_eq!(h.state.deliveries(), 2);
    }

    // --- oracle self-check ------------------------------------------------

    #[test]
    fn hmac_oracle_matches_rfc4231_test_case_1() {
        // key = 0x0b × 20, data = "Hi There"
        let key = [0x0bu8; 20];
        assert_eq!(
            sign_bytes(&key, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn hmac_oracle_matches_rfc4231_test_case_2() {
        // key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            sign_bytes(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}

/// Test-only helpers for the negative-HMAC suite. Kept in their own module
/// so the production surface above stays untouched.
#[cfg(test)]
mod tests_support {
    use super::*;
    use caretaker_forge_github::GitHubAdapter;
    use sha2::{Digest, Sha256};
    use tokio::net::TcpListener;

    pub const PATH: &str = "github-prod";

    /// A live `caretakerd` webhook router bound to an ephemeral port,
    /// with a GitHub adapter wired in and a review-intake consumer that
    /// acknowledges durable persistence (so the queue is never the reason
    /// a delivery is refused).
    pub struct Harness {
        pub base_url: String,
        pub state: Arc<WebhookState>,
    }

    impl Harness {
        pub async fn start(webhook_secret: &str) -> Self {
            let (event_queue, mut receiver) = mpsc::channel::<ReviewIntakeBatch>(16);
            tokio::spawn(async move {
                while let Some(batch) = receiver.recv().await {
                    // Stand in for durable review-state persistence.
                    let _ = batch.durable_ack.send(true);
                }
            });

            let state = Arc::new(WebhookState::with_threat_intel(
                crate::threats::ThreatIntel::new(std::time::Duration::from_secs(3600), 65_536, 256, 50.0),
                event_queue,
            ));
            let tenant = TenantId::generate();
            let adapter: Arc<dyn ForgeAdapter> = Arc::new(GitHubAdapter::new(
                tenant.clone(),
                "https://api.github.com",
                "test-bearer",
                webhook_secret,
            ));
            state.register(PATH, tenant, adapter);

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local addr");
            let app = router((*state).clone());
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            Self {
                base_url: format!("http://{addr}"),
                state,
            }
        }

        pub async fn post(&self, delivery_id: &str, body: &str, signature: &str) -> TestResponse {
            self.send(delivery_id, body, Some(signature)).await
        }

        pub async fn post_without_signature(&self, delivery_id: &str, body: &str) -> TestResponse {
            self.send(delivery_id, body, None).await
        }

        async fn send(&self, delivery_id: &str, body: &str, signature: Option<&str>) -> TestResponse {
            let client = reqwest::Client::new();
            let mut req = client
                .post(format!("{}/webhooks/{PATH}", self.base_url))
                .header("Content-Type", "application/json")
                .header("X-GitHub-Event", "ping")
                .header("X-GitHub-Delivery", delivery_id)
                .body(body.to_owned());
            if let Some(sig) = signature {
                req = req.header("X-Hub-Signature-256", sig);
            }
            let resp = req.send().await.expect("webhook request");
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            TestResponse { status, body }
        }
    }

    pub struct TestResponse {
        status: reqwest::StatusCode,
        pub body: String,
    }

    impl TestResponse {
        pub fn status(&self) -> reqwest::StatusCode {
            self.status
        }
    }

    /// Build an `X-Hub-Signature-256` header value for `body` under `secret`.
    pub fn sign(secret: &str, body: &str) -> String {
        format!("sha256={}", sign_bytes(secret.as_bytes(), body.as_bytes()))
    }

    /// Independent HMAC-SHA256 (RFC 2104) over `sha2::Sha256`.
    ///
    /// Intentionally not the `hmac` crate: this is the test's oracle, and a
    /// shared implementation would make the tests tautological. Pinned to
    /// the RFC 4231 vectors by the tests above.
    pub fn sign_bytes(secret: &[u8], body: &[u8]) -> String {
        const BLOCK: usize = 64;
        let mut key = [0u8; BLOCK];
        if secret.len() > BLOCK {
            let digest = Sha256::digest(secret);
            key[..digest.len()].copy_from_slice(&digest);
        } else {
            key[..secret.len()].copy_from_slice(secret);
        }
        let mut ipad = [0x36u8; BLOCK];
        let mut opad = [0x5cu8; BLOCK];
        for (i, k) in key.iter().enumerate() {
            ipad[i] ^= k;
            opad[i] ^= k;
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(body);
        let inner_digest = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        to_hex(&outer.finalize())
    }

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
        out
    }
}
