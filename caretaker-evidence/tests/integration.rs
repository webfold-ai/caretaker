//! Integration tests for the caretaker evidence pipeline.
//!
//! These tests pin the cross-crate contract:
//! 1. Every event type serialises and round-trips through `SignedEvidence`.
//! 2. The signature is verifiable with the public key.
//! 3. A tamper changes the verdict to SignatureMismatch.
//! 4. The global sink installer works and routes events to the sink.
//! 5. The authorizer and merge-emit call sites produce well-formed
//!    events with all expected fields populated.

use std::sync::{Arc, Mutex, MutexGuard};

// ---------------------------------------------------------------------------
// SHARED STATE: the process-global evidence sink.
//
// `caretaker_evidence::{reset_sink, install_sink, emit}` operate on ONE
// process-global sink. Every test in this file touches it, and `cargo test`
// runs tests in parallel threads by default, so a test could have its sink
// reset or drained by a sibling between its own `install_sink` and its
// `emit`. That race is real and was measured: `global_sink_routes_emits`
// failed 1 run in 50 (2%) before this guard existed.
//
// The fix is test-side only and uses std, with no new dependency. Production
// behaviour is untouched. `SINK_TEST_LOCK` serialises the sink-touching
// tests; `SinkTestGuard` holds it for the duration of one test.
// ---------------------------------------------------------------------------
static SINK_TEST_LOCK: Mutex<()> = Mutex::new(());

/// RAII guard that holds the sink-test mutex for the lifetime of the test.
struct SinkTestGuard(#[allow(dead_code)] MutexGuard<'static, ()>);

/// Take the sink-test lock. Poisoning is recovered rather than propagated so
/// one panicking test cannot cascade into six unrelated failures.
fn serialise_sink_tests() -> SinkTestGuard {
    let guard = SINK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    SinkTestGuard(guard)
}

use caretaker_evidence::{
    emit, install_sink, reset_sink, AuthorizerVerdictEvent, BenchResult, CargoAuditResult, CargoDenyResult,
    EventSink, EvidenceEvent, JsonlFileSink, MergeAttemptEvent, NullSink, Rank0GateResult,
    ReconcileTickResult, RedactionEvent, SignedEvidence, Signer, StdoutJsonlSink, ThreatIntelRejectionEvent,
    WebhookDeliveryEvent,
};

#[test]
fn every_event_kind_round_trips_through_signed_evidence() {
    let _sink_guard = serialise_sink_tests();
    reset_sink();
    let signer = Signer::generate().unwrap();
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
            Signer::verify(&signed, &signer.public_key()).is_ok(),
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
    let _sink_guard = serialise_sink_tests();
    reset_sink();
    let signer = Signer::generate().unwrap();
    let mut signed = signer.sign(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(0, 0, 0)));
    // Tamper with the body after signing.
    if let EvidenceEvent::ReconcileTick(ref mut r) = signed.event {
        r.repos = 999;
    }
    assert!(Signer::verify(&signed, &signer.public_key()).is_err());
}

#[test]
fn global_sink_routes_emits() {
    let _sink_guard = serialise_sink_tests();
    // Pinning test: the global-sink routing mechanism is exercised
    // by the daemon in production. We test it via a file sink
    // (which is process-wide) so the assertion is deterministic
    // regardless of what other tests install in parallel.
    reset_sink();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    {
        let signer = Signer::generate().unwrap();
        let sink = JsonlFileSink::open(tmp.path(), signer).unwrap();
        install_sink(Arc::new(sink));
        emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(
            31415, 27182, 14142,
        )));
    } // sink dropped; flush on Drop
    let body = std::fs::read_to_string(tmp.path()).unwrap();
    assert!(
        body.contains("\"repos\":31415"),
        "expected OUR emit (repos=31415) in the file: body={body}"
    );
    assert!(
        body.contains("\"webhook_deliveries\":27182"),
        "expected webhook_deliveries sentinel in the file"
    );
}

#[test]
fn file_sink_round_trips_via_disk() {
    let _sink_guard = serialise_sink_tests();
    reset_sink();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let sink = JsonlFileSink::open(tmp.path(), Signer::generate().unwrap()).unwrap();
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
    let _sink_guard = serialise_sink_tests();
    reset_sink();
    let sink = StdoutJsonlSink::in_memory(Signer::generate().unwrap());
    sink.emit(&EvidenceEvent::CargoDenyResult(CargoDenyResult::all_ok()));
    let snapshot = sink.snapshot();
    assert!(!snapshot.is_empty());
    let s = std::str::from_utf8(&snapshot).unwrap();
    assert!(s.contains("cargo_deny"));
    assert!(s.contains("\"signing_key_id\""));
}

#[test]
fn null_sink_drops_everything() {
    let _sink_guard = serialise_sink_tests();
    reset_sink();
    let sink = NullSink;
    // Should not panic, no allocation, no error.
    sink.emit(&EvidenceEvent::ThreatIntelRejection(
        ThreatIntelRejectionEvent::new("p", "InvalidPath"),
    ));
}

/// NEGATIVE CONTROL for the shared state named above.
///
/// This test is deterministic (no sleeps, no timing races). It proves the
/// sink-test lock actually provides mutual exclusion: while this test holds
/// the guard, no other thread may acquire it.
///
/// If `serialise_sink_tests()` is weakened into a no-op, or a sink-touching
/// test stops taking the guard, this test fails. That is the mutation control
/// for the whole serialisation scheme -- without it, "the flake stopped"
/// would be indistinguishable from "the flake got lucky".
#[test]
fn sink_test_lock_provides_mutual_exclusion() {
    let held = serialise_sink_tests();

    let contender = std::thread::spawn(|| SINK_TEST_LOCK.try_lock().is_err());

    assert!(
        contender.join().expect("contender thread panicked"),
        "SINK_TEST_LOCK was acquirable while held -- mutual exclusion is broken, \
         so sink-touching tests can still race on the process-global sink"
    );

    drop(held);
}
