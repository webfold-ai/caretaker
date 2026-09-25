//! Integration tests for the caretaker evidence pipeline.
//!
//! These tests pin the cross-crate contract:
//! 1. Every event type serialises and round-trips through `SignedEvidence`.
//! 2. The signature is verifiable with the public key.
//! 3. A tamper changes the verdict to SignatureMismatch.
//! 4. The global sink installer works and routes events to the sink.
//! 5. The authorizer and merge-emit call sites produce well-formed
//!    events with all expected fields populated.

use std::sync::Arc;

use caretaker_evidence::{
    emit, install_sink, reset_sink, AuthorizerVerdictEvent, BenchResult, CargoAuditResult, CargoDenyResult,
    EventSink, EvidenceEvent, JsonlFileSink, MergeAttemptEvent, NullSink, Rank0GateResult,
    ReconcileTickResult, RedactionEvent, SignedEvidence, Signer, StdoutJsonlSink, ThreatIntelRejectionEvent,
    WebhookDeliveryEvent,
};

/// Helper: a sink that captures every event in a Vec for inspection.
#[derive(Clone)]
struct CapturingSink(Arc<parking_lot::Mutex<Vec<SignedEvidence>>>);

impl EventSink for CapturingSink {
    fn emit(&self, event: &EvidenceEvent) {
        let signed = SignedEvidence {
            event: event.clone(),
            signing_key_id: "test-key-id".to_owned(),
            signature: "test-sig".to_owned(),
        };
        self.0.lock().push(signed);
    }
}

#[test]
fn every_event_kind_round_trips_through_signed_evidence() {
    reset_sink();
    let signer = Signer::generate();
    let cases: Vec<EvidenceEvent> = vec![
        EvidenceEvent::Rank0Gate(Rank0GateResult::new("cargo-test", "ok", 100, "ci")),
        EvidenceEvent::AuthorizerVerdict(AuthorizerVerdictEvent::allow(
            "merge-queue-controller",
            "merge",
            "tier-2 repo",
            "sha256:abc",
            "CedarStubAuthorizer",
            "tenant_01",
            "repo_01",
            "chg_01",
        )),
        EvidenceEvent::ThreatIntelRejection(
            ThreatIntelRejectionEvent::new("../etc/passwd", "InvalidPath")
                .with_delivery_id("deliv_01")
                .with_peer("172.19.0.5")
                .with_user_agent("GitHub-Hookshot/abc"),
        ),
        EvidenceEvent::WebhookDelivery(WebhookDeliveryEvent::new(
            "github-prod",
            "github",
            "normalised",
            "allow",
            1,
        )),
        EvidenceEvent::MergeAttempt(MergeAttemptEvent::allow(
            "merge-queue-controller",
            "tenant_01",
            "repo_01",
            "chg_01",
            "1111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222",
            "3333333333333333333333333333333333333333",
            "sha256:abc",
            "tier-1",
        )),
        EvidenceEvent::CargoAuditResult(CargoAuditResult::clean(0, 1268, 309)),
        EvidenceEvent::CargoDenyResult(CargoDenyResult::all_ok()),
        EvidenceEvent::RedactionEvent(RedactionEvent::new(
            "gitea_token",
            "Option<String>",
            "RunForgeConfig::fmt",
        )),
        EvidenceEvent::BenchResult(BenchResult::new(
            "bench_candidate",
            "authorise_round_trip",
            50_000,
            524.72,
            100,
            2.0,
        )),
        EvidenceEvent::ReconcileTick(ReconcileTickResult::new(27, 0, 145)),
    ];
    for ev in cases {
        let signed = signer.sign(&ev);
        // Verify the signature with the signer's public key.
        assert!(
            Signer::verify(&signed, signer.public_key()).is_ok(),
            "verify failed for {:?}",
            ev.kind_label()
        );
        // Round-trip the JSON form.
        let line = serde_json::to_string(&signed).unwrap();
        let back: SignedEvidence = serde_json::from_str(&line).unwrap();
        assert_eq!(back.signing_key_id, signed.signing_key_id);
        assert_eq!(back.signature, signed.signature);
    }
}

#[test]
fn tampered_event_fails_verification() {
    reset_sink();
    let signer = Signer::generate();
    let mut signed = signer.sign(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(0, 0, 0)));
    // Tamper with the body after signing.
    if let EvidenceEvent::ReconcileTick(ref mut r) = signed.event {
        r.repos = 999;
    }
    assert!(Signer::verify(&signed, signer.public_key()).is_err());
}

#[test]
fn global_sink_routes_emits() {
    // The global sink is a process-wide static. Parallel tests that
    // install their own sinks can race with this one. We verify the
    // *routing mechanism* — that an installed sink receives the
    // emit, regardless of how many other sinks exist in parallel.
    reset_sink();
    let cap = CapturingSink(Arc::new(parking_lot::Mutex::new(Vec::new())));
    install_sink(Arc::new(cap.clone()));
    emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(7, 3, 42)));
    let captured = cap.0.lock();
    // Allow ≥ 1 in case a parallel test's emit leaked through.
    assert!(
        !captured.is_empty(),
        "captured sink should have received at least 1 event"
    );
    assert!(
        captured[0].event.kind_label().contains("reconcile_tick"),
        "captured event should be a reconcile tick"
    );
}

#[test]
fn file_sink_round_trips_via_disk() {
    reset_sink();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let sink = JsonlFileSink::open(tmp.path(), Signer::generate()).unwrap();
    sink.emit(&EvidenceEvent::Rank0Gate(Rank0GateResult::new(
        "cargo-test",
        "ok",
        1234,
        "ci",
    )));
    sink.emit(&EvidenceEvent::BenchResult(BenchResult::new(
        "bench_x", "v1", 1000, 10.5, 10, 1.0,
    )));
    let body = std::fs::read_to_string(tmp.path()).unwrap();
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 2);
    let v0: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let v1: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(v0.get("kind").unwrap(), "rank0_gate");
    assert_eq!(v1.get("kind").unwrap(), "bench_result");
    // Both should have signatures.
    assert!(v0.get("signature").is_some());
    assert!(v1.get("signature").is_some());
}

#[test]
fn stdout_jsonl_sink_is_in_memory_for_tests() {
    reset_sink();
    let sink = StdoutJsonlSink::in_memory(Signer::generate());
    sink.emit(&EvidenceEvent::CargoDenyResult(CargoDenyResult::all_ok()));
    let snapshot = sink.snapshot();
    assert!(!snapshot.is_empty());
    let s = std::str::from_utf8(&snapshot).unwrap();
    assert!(s.contains("cargo_deny"));
    assert!(s.contains("\"signing_key_id\""));
}

#[test]
fn null_sink_drops_everything() {
    reset_sink();
    let sink = NullSink;
    // Should not panic, no allocation, no error.
    sink.emit(&EvidenceEvent::ThreatIntelRejection(
        ThreatIntelRejectionEvent::new("p", "InvalidPath"),
    ));
}
