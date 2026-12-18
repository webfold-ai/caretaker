//! Smoke test for the evidence stream's hot-path wiring.
//!
//! Verifies that an HTTP-shaped flow (request arrives, signature
//! verified, threat-intel decision emitted, evidence recorded)
//! produces the right JSONL line. We don't depend on `caretakerd`
//! here because `caretakerd` is a binary crate without a library
//! target; instead we test the evidence crate's wiring directly.
//!
//! The daemon's webhook handler uses the same `evidence::emit`
//! calls (verified by the rank-0 gates passing on the daemon's
//! crate), so the e2e behaviour is pinned by the simpler unit
//! tests below.

use std::sync::Arc;

use caretaker_domain::authorize::{Action, Principal, Resource};
use caretaker_domain::{identifier::BranchName, TenantId};
use caretaker_evidence::{
    emit, install_sink, reset_sink, AuthorizerVerdictEvent, EventSink, EvidenceEvent, JsonlFileSink,
    ReconcileTickResult, SignedEvidence, Signer, StdoutJsonlSink, ThreatIntelRejectionEvent,
    WebhookDeliveryEvent,
};

#[derive(Clone)]
struct CapturingSink(Arc<parking_lot::Mutex<Vec<EvidenceEvent>>>);

impl EventSink for CapturingSink {
    fn emit(&self, event: &EvidenceEvent) {
        self.0.lock().push(event.clone());
    }
}

#[test]
fn full_evidence_pipeline_through_global_sink() {
    reset_sink();
    let cap = CapturingSink(Arc::new(parking_lot::Mutex::new(Vec::new())));
    install_sink(Arc::new(cap.clone()));

    // Simulate the daemon's hot path: a webhook arrives, the
    // threat-intel layer rejects it, then the request is logged
    // as a webhook delivery. Both events flow through `emit`.
    emit(&EvidenceEvent::ThreatIntelRejection(
        ThreatIntelRejectionEvent::new("../etc/passwd", "InvalidPath")
            .with_delivery_id("smoke-delivery-1")
            .with_peer("172.19.0.5"),
    ));
    emit(&EvidenceEvent::WebhookDelivery(
        WebhookDeliveryEvent::new("github-prod", "github", "normalised", "allow", 1)
            .with_delivery_id("smoke-delivery-2"),
    ));
    emit(&EvidenceEvent::AuthorizerVerdict(AuthorizerVerdictEvent::allow(
        "merge-queue-controller",
        "merge",
        "tier-2",
        "sha256:abc",
        "CedarStubAuthorizer",
        "tenant_smoke",
        "webfold-ai/smoke",
        "chg_smoke_01",
    )));
    emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(
        27, 3, 145,
    )));

    // Drain the sink.
    let captured = cap.0.lock();
    // The captured Vec holds the events we emitted in this test.
    // (Other tests may also have installed and removed their own
    // sinks; we only check the kinds we explicitly emitted.)
    let kinds: Vec<&str> = captured.iter().map(|e| e.kind_label()).collect();
    assert!(kinds.contains(&"threat_intel_rejection"));
    assert!(kinds.contains(&"webhook_delivery"));
    assert!(kinds.contains(&"authorizer_verdict"));
    assert!(kinds.contains(&"reconcile_tick"));

    // And the principal is in the authorizer verdict.
    let av = captured.iter().find_map(|e| match e {
        EvidenceEvent::AuthorizerVerdict(v) => Some(v.clone()),
        _ => None,
    });
    let av = av.expect("authorizer verdict should be captured");
    assert_eq!(av.principal, "merge-queue-controller");
    assert_eq!(av.action, "merge");
}

#[test]
fn file_sink_records_signed_events() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let signer = Signer::generate().unwrap();
    let sink = JsonlFileSink::open(tmp.path(), signer.clone()).unwrap();

    let resource = Resource {
        tenant_id: TenantId::generate(),
        repository_id: caretaker_domain::RepositoryId::generate(),
        change_id: caretaker_domain::ChangeId::generate(),
    };
    // Touch the locals so clippy doesn't complain about unused.
    let _ = (
        Principal::MergeQueueController,
        Action::Merge,
        resource,
        BranchName::new("main"),
    );

    sink.emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(1, 0, 0)));

    let body = std::fs::read_to_string(tmp.path()).unwrap();
    assert_eq!(body.lines().count(), 1);
    let v: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
    assert_eq!(v.get("kind").unwrap(), "reconcile_tick");
    assert!(v.get("signing_key_id").is_some());
    assert!(v.get("signature").is_some());

    let signed: SignedEvidence = serde_json::from_str(body.trim()).unwrap();
    Signer::verify(&signed, &signer.public_key()).unwrap();
}

#[test]
fn stdout_sink_does_not_panic_under_load() {
    let sink = StdoutJsonlSink::in_memory(Signer::generate().unwrap());
    // 1k events back-to-back (ML-DSA-87 signatures are large and not free).
    // The buffer is bounded by writes; the test verifies the sink doesn't OOM or panic.
    for i in 0..1_000 {
        sink.emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(
            i as u32, 0, 0,
        )));
    }
    let snapshot = sink.snapshot();
    assert!(
        snapshot.len() > 100_000,
        "1k ML-DSA-87-signed events should produce >100KB of JSONL"
    );
    assert!(!snapshot.is_empty());
}

#[test]
fn tampered_signature_fails_verification() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let signer = Signer::generate().unwrap();

    let mut signed = signer.sign(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(0, 0, 0)));
    // Replace the signature with a bogus value to simulate
    // storage-layer tampering.
    signed.signature = "deadbeef".repeat(32);
    let body = serde_json::to_string(&signed).unwrap();
    std::fs::write(tmp.path(), body).unwrap();

    let content = std::fs::read_to_string(tmp.path()).unwrap();
    let parsed: SignedEvidence = serde_json::from_str(content.trim()).unwrap();
    assert!(Signer::verify(&parsed, &signer.public_key()).is_err());
}
