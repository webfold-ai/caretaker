//! Integration tests for the forgemark → evidence projection.
//!
//! Fixture: `tests/fixtures/forgemark-github-branch-2026-10-05.json`,
//! a real measured run taken on 2026-10-05 with forgemark built from
//! `https://github.com/entireio/forgemark` (branch strategy, sweep
//! `1,4`, 30s windows, 5s warmup, against the throwaway private repo
//! `example/forgemark-throwaway`). Every number asserted below is read
//! out of that document, not invented.
//!
//! The negative controls are the load-bearing tests here: each one fails
//! if the corresponding validation is removed from
//! `caretaker_evidence::forgemark`, so the fail-closed posture cannot
//! quietly regress.

use caretaker_evidence::forgemark::{self, ForgemarkError, ResultDoc};
use caretaker_evidence::{EvidenceEvent, ForgeBenchResult};
use chrono::{TimeZone, Utc};
use std::process::Command;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/forgemark-github-branch-2026-10-05.json"
);

fn ts() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 5, 6, 0, 0).unwrap()
}

fn fixture_raw() -> String {
    std::fs::read_to_string(FIXTURE).expect("fixture readable")
}

fn script_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("parent of crate root")
        .join("benchmarks/forgemark_evidence.sh")
}

#[test]
fn measured_fixture_projects_one_event_per_concurrency_level() {
    let events = forgemark::events_from_json(&fixture_raw(), ts(), "81f240d").expect("projects");
    assert_eq!(events.len(), 2, "one event per measured level");

    let c1 = &events[0];
    assert_eq!(c1.concurrency, 1);
    assert_eq!(c1.target, "https://github.com");
    assert_eq!(c1.strategy, "branch");
    assert_eq!(c1.run_id, "fmdlwovyx1gxc9");
    assert_eq!(c1.commit, "81f240d");
    assert_eq!(c1.commit_files, "1-10 x 2048B");
    assert_eq!(c1.window_sec, 30.0);
    assert!((c1.ops_per_sec - 0.7666666666666667).abs() < 1e-9);
    assert!((c1.p50_ms - 1200.383748).abs() < 1e-6);
    assert!((c1.p99_ms - 1397.026156).abs() < 1e-6);
    assert_eq!(c1.attempts, 23);
    assert_eq!(c1.ok, 23);
    assert_eq!(c1.cas_failures, 0);
    assert_eq!(c1.errors, 0);
    assert!(c1.top_errors.is_empty(), "a clean level carries no errors");

    let c4 = &events[1];
    assert_eq!(c4.concurrency, 4);
    assert!((c4.ops_per_sec - 1.9333333333333333).abs() < 1e-9);
    assert_eq!(c4.attempts, 99);
    assert_eq!(c4.ok, 58);
    assert_eq!(c4.errors, 41);
    assert_eq!(
        c4.top_errors[0].message, "push: command error on <ref> failed",
        "errors are recorded most-frequent-first"
    );
    assert_eq!(c4.top_errors[0].count, 35);
}

#[test]
fn projection_round_trips_through_the_evidence_event_wire_format() {
    let events = forgemark::events_from_json(&fixture_raw(), ts(), "81f240d").expect("projects");
    let event = EvidenceEvent::ForgeBench(events[0].clone());
    assert_eq!(event.kind_label(), "forge_bench");

    let signed = caretaker_evidence::Signer::generate().unwrap().sign(&event);
    let line = serde_json::to_string(&signed).expect("serialises");
    let back: caretaker_evidence::SignedEvidence = serde_json::from_str(&line).expect("parses");
    match back.event {
        EvidenceEvent::ForgeBench(r) => {
            assert_eq!(r.run_id, "fmdlwovyx1gxc9");
            assert_eq!(r.concurrency, 1);
        }
        other => panic!("wrong variant: {}", other.kind_label()),
    }
}

// ---------------------------------------------------------------------
// Negative controls
// ---------------------------------------------------------------------

/// NEGATIVE CONTROL: a level with zero concurrency is not a
/// measurement. Removing `validate_level`'s concurrency check makes this
/// fail (the doc would project an event instead of erroring).
#[test]
fn rejects_level_with_zero_concurrency() {
    let raw = fixture_raw().replace("\"concurrency\": 1,", "\"concurrency\": 0,");
    assert_ne!(raw, fixture_raw(), "fixture changed shape");
    match forgemark::events_from_json(&raw, ts(), "81f240d") {
        Err(ForgemarkError::InvalidLevel { level, .. }) => assert_eq!(level, 0),
        other => panic!("expected InvalidLevel(0), got {other:?}"),
    }
}

/// NEGATIVE CONTROL: a negative ops/s would be quoted as a forge
/// ceiling. Removing the rate check makes this fail.
#[test]
fn rejects_level_with_negative_throughput() {
    let raw = fixture_raw().replace("\"ops_per_sec\": 0.7666666666666667,", "\"ops_per_sec\": -1.0,");
    assert_ne!(raw, fixture_raw(), "fixture changed shape");
    match forgemark::events_from_json(&raw, ts(), "81f240d") {
        Err(ForgemarkError::InvalidLevel { level, reason }) => {
            assert_eq!(level, 0);
            assert!(reason.contains("ops_per_sec"), "reason was {reason}");
        }
        other => panic!("expected InvalidLevel(0), got {other:?}"),
    }
}

/// NEGATIVE CONTROL: a document with a `run_id` but no measured levels
/// must not produce an empty, quotable event set. Removing the
/// `events.is_empty()` guard makes this fail.
#[test]
fn rejects_document_with_no_measured_levels() {
    let raw = r#"{"run_id":"r1","strategy":"branch","target":"https://github.com","levels":[]}"#;
    assert!(matches!(
        forgemark::events_from_json(raw, ts(), "c"),
        Err(ForgemarkError::NoLevels)
    ));
}

/// NEGATIVE CONTROL: credentials in the target mean a hand-edited or
/// tampered document (forgemark authenticates out of band). The
/// rejection must also not echo the secret into the error.
#[test]
fn rejects_target_carrying_credentials_without_echoing_them() {
    let raw = fixture_raw().replace(
        "\"target\": \"https://github.com\"",
        "\"target\": \"https://x-access-token:ghp_SUPERSECRETVALUE@github.com\"",
    );
    assert_ne!(raw, fixture_raw(), "fixture changed shape");
    match forgemark::events_from_json(&raw, ts(), "81f240d") {
        Err(e) => {
            let msg = e.to_string();
            assert!(msg.contains("bare http(s) origin"), "unexpected error: {msg}");
            assert!(
                !msg.contains("ghp_SUPERSECRETVALUE"),
                "error must not echo the credential: {msg}"
            );
        }
        Ok(events) => panic!("accepted a credential-bearing target: {events:?}"),
    }
}

/// NEGATIVE CONTROL: an error message that smuggles a credential in a
/// URL is dropped, not recorded. Removing `safe_error_message` makes
/// this fail.
#[test]
fn drops_error_message_carrying_a_credential_url() {
    // The fixture writes `<ref>` as the JSON escape `<ref>`; match the
    // bytes on disk, not the decoded text.
    let raw = fixture_raw().replace(
        "\"message\": \"push: command error on \\u003cref\\u003e failed\"",
        "\"message\": \"push: https://user:tok_live_LEAKED@github.com/x failed\"",
    );
    assert_ne!(raw, fixture_raw(), "fixture changed shape");
    let events = forgemark::events_from_json(&raw, ts(), "81f240d").expect("still projects");
    let json = serde_json::to_string(&events[1]).expect("serialises");
    assert!(
        !json.contains("tok_live_LEAKED"),
        "credential leaked into the evidence event: {json}"
    );
}

/// The server-written shape (`format: 2`, multi-target) normalises to
/// the same event shape. Dropping the `targets` branch of the
/// normaliser makes this fail.
#[test]
fn format_two_multitarget_doc_projects_per_target() {
    let raw = r#"{
      "format": 2, "run_id": "srv1", "strategy": "branch",
      "targets": [
        {"name": "https://github.com", "label": "github", "levels": [
          {"concurrency": 1, "strategy": "branch", "repos": 1, "window_sec": 30,
           "pushes": 10, "ok": 10, "ops_per_sec": 0.333, "p50_ms": 1.0,
           "p95_ms": 2.0, "p99_ms": 3.0, "max_ms": 4.0}]},
        {"name": "https://git.internal", "label": "self-hosted", "levels": [
          {"concurrency": 1, "strategy": "branch", "repos": 1, "window_sec": 30,
           "pushes": 20, "ok": 20, "ops_per_sec": 0.666, "p50_ms": 1.0,
           "p95_ms": 2.0, "p99_ms": 3.0, "max_ms": 4.0},
          {"concurrency": 2, "strategy": "branch", "repos": 1, "window_sec": 30,
           "pushes": 30, "ok": 30, "ops_per_sec": 1.0, "p50_ms": 1.0,
           "p95_ms": 2.0, "p99_ms": 3.0, "max_ms": 4.0}]}
      ]}"#;
    let events = forgemark::events_from_json(raw, ts(), "c").expect("projects");
    assert_eq!(events.len(), 3, "two targets, three levels total");
    assert_eq!(events[0].target, "https://github.com");
    assert_eq!(events[0].target_label.as_deref(), Some("github"));
    assert_eq!(events[1].target, "https://git.internal");
    assert_eq!(events[1].target_label.as_deref(), Some("self-hosted"));
    assert_eq!(events[2].concurrency, 2);
    assert!((events[2].ops_per_sec - 1.0).abs() < 1e-9);
}

#[test]
fn format_two_docs_are_parsed_into_the_result_doc_type() {
    let raw = r#"{"format":2,"run_id":"r","strategy":"clone","targets":[]}"#;
    let doc: ResultDoc = serde_json::from_str(raw).expect("parses");
    assert_eq!(doc.format, 2);
    assert_eq!(doc.strategy, "clone");
}

// ---------------------------------------------------------------------
// The shell producer must agree with the Rust projection
// ---------------------------------------------------------------------

/// `benchmarks/forgemark_evidence.sh --ingest` emits the same event
/// shape as the Rust projection, field for field. The auditor's stream
/// is written by the script; the daemon's is written by Rust; a drift
/// between them is invisible at runtime, so it is pinned here.
#[test]
fn script_output_parses_as_forge_bench_events_and_matches_rust() {
    let out = Command::new("bash")
        .arg(script_path())
        .arg("--ingest")
        .arg(FIXTURE)
        .output()
        .expect("bash available");
    assert!(
        out.status.success(),
        "ingest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let script_lines: Vec<ForgeBenchResult> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("line not a ForgeBenchResult: {e}\n{l}")))
        .collect();
    assert_eq!(script_lines.len(), 2);

    let rust_lines = forgemark::events_from_json(&fixture_raw(), ts(), "ignored").expect("projects");
    assert_eq!(script_lines.len(), rust_lines.len());
    for (s, r) in script_lines.iter().zip(&rust_lines) {
        assert_eq!(s.run_id, r.run_id);
        assert_eq!(s.target, r.target);
        assert_eq!(s.strategy, r.strategy);
        assert_eq!(s.concurrency, r.concurrency);
        assert!((s.ops_per_sec - r.ops_per_sec).abs() < 1e-9);
        assert!((s.p95_ms - r.p95_ms).abs() < 1e-6);
        assert_eq!(s.ok, r.ok);
        assert_eq!(s.errors, r.errors);
        assert_eq!(s.top_errors.len(), r.top_errors.len());
    }

    // Every line carries the `kind` tag the auditor's jq queries use.
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["kind"], "forge_bench");
    }
}

/// NEGATIVE CONTROL: the shell producer fails closed on a
/// credential-bearing target too. Removing the target check in
/// `ingest()` makes this fail.
#[test]
fn script_refuses_a_credential_bearing_target() {
    let dir = tempfile::tempdir().expect("tempdir");
    let doc = dir.path().join("forgemark-tampered.json");
    let raw = fixture_raw().replace(
        "\"target\": \"https://github.com\"",
        "\"target\": \"https://x-access-token:ghp_LEAKED@github.com\"",
    );
    std::fs::write(&doc, raw).expect("write tampered doc");

    let out = Command::new("bash")
        .arg(script_path())
        .arg("--ingest")
        .arg(&doc)
        .output()
        .expect("bash available");
    assert!(
        !out.status.success(),
        "script accepted a credential-bearing target"
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(stdout.trim().is_empty(), "no events may be emitted: {stdout}");
    assert!(
        !stdout.contains("ghp_LEAKED"),
        "script must not echo the credential"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("bare http(s) origin"),
        "script must say why"
    );
}

/// The script's `--help` is grep-able documentation of the knobs it
/// reads; a silent knob rename would leave operators guessing.
#[test]
fn script_help_documents_every_env_knob_it_reads() {
    let text = std::fs::read_to_string(script_path()).expect("script readable");
    let help = Command::new("bash")
        .arg(script_path())
        .arg("--help")
        .output()
        .expect("bash available");
    assert!(help.status.success());
    let help = String::from_utf8_lossy(&help.stdout);
    for knob in [
        "FM_REMOTE",
        "FM_REPOS",
        "FM_STRATEGY",
        "FM_CONCURRENCY",
        "FM_DURATION",
        "FM_WARMUP",
        "FM_BRANCH_PREFIX",
        "FM_TOKEN_FILE",
        "FM_OUT",
        "CARETAKER_FORGEMARK_RESULTS_DIR",
        "CARETAKER_EVIDENCE_FILE",
    ] {
        assert!(
            text.contains(&format!("${{{knob}")) || text.contains(&format!("{knob}=")),
            "script must read {knob}"
        );
        assert!(help.contains(knob), "--help must document {knob}");
    }
}
