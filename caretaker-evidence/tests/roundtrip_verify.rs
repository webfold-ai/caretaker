//! End-to-end verification round-trip.
//!
//! 1. Generate a signer.
//! 2. Emit a JSONL audit log via `JsonlFileSink`.
//! 3. Export the public key as PEM and lay it out in `keys/<id>.pem`.
//! 4. Drive the `Verifier` against the file, asserting no errors.

use caretaker_evidence::verify::{parse_pem, public_key_to_pem, Verifier};
use caretaker_evidence::{EventSink, EvidenceEvent, JsonlFileSink, ReconcileTickResult, Signer};

#[test]
fn end_to_end_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let log_path = tmp.path().join("audit.jsonl");
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir_all(&keys_dir).unwrap();

    let signer = Signer::generate().unwrap();
    let pk_id = signer.signing_key_id().to_owned();

    // Step 2: emit the audit log on disk.
    let sink = JsonlFileSink::open(&log_path, signer.clone()).expect("open");
    for i in 0..3u32 {
        sink.emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(i, i, 0)));
    }
    drop(sink);

    // Step 3: write the public key as PEM (key id is the file stem).
    let pem = public_key_to_pem(&signer.public_key());
    let key_path = keys_dir.join(format!("{pk_id}.pem"));
    std::fs::write(&key_path, &pem).unwrap();

    // Sanity: loader can find the key and the PEM is byte-identical.
    let pubkeys = Verifier::load_pubkeys_from_dir(&keys_dir).unwrap();
    assert_eq!(pubkeys.len(), 1, "loader must find exactly one PEM");
    let loaded = parse_pem(&std::fs::read(&key_path).unwrap()).expect("the PEM we just wrote must parse");
    assert_eq!(loaded, signer.public_key());

    // Step 4: verify.
    let verifier = Verifier::new(pubkeys);
    let report = verifier.verify_file(&log_path).expect("verify_file");
    assert!(report.is_clean(), "audit log must verify clean: {report}");
    assert_eq!(report.lines_inspected, 3);
    assert_eq!(report.lines_verified, 3);
    assert!(report.observed_key_ids.contains(&pk_id));
}

#[test]
fn tampered_event_fails_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let log_path = tmp.path().join("audit.jsonl");
    let keys_dir = tmp.path().join("keys");
    std::fs::create_dir_all(&keys_dir).unwrap();

    let signer = Signer::generate().unwrap();
    let pk_id = signer.signing_key_id().to_owned();

    let sink = JsonlFileSink::open(&log_path, signer.clone()).expect("open");
    sink.emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(0, 0, 1)));
    drop(sink);

    // Re-export the public key so the verifier trusts it.
    std::fs::write(
        keys_dir.join(format!("{pk_id}.pem")),
        public_key_to_pem(&signer.public_key()),
    )
    .unwrap();

    let original = std::fs::read_to_string(&log_path).unwrap();
    let tampered = original.replacen("\"duration_ms\":1", "\"duration_ms\":99", 1);
    std::fs::write(&log_path, tampered).unwrap();

    let pubkeys = Verifier::load_pubkeys_from_dir(&keys_dir).unwrap();
    let verifier = Verifier::new(pubkeys);
    let report = verifier.verify_file(&log_path).expect("verify_file");
    assert!(!report.is_clean(), "tampered log must NOT verify clean");
    assert!(report
        .errors
        .iter()
        .any(|e| matches!(e, caretaker_evidence::verify::VerifyError::BadSignature { .. })));
}
