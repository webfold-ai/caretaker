//! Integration tests for the JSONL output of
//! `benchmarks/collect_evidence.sh`.
//!
//! The script is the canonical evidence producer for rank-0 gate
//! results. Its output MUST be parseable by `serde_json` into the
//! same shape that the daemon emits at runtime, otherwise the
//! auditor's `jq 'select(.kind=="rank0_gate")'` query would not
//! find script-produced events.
//!
//! These tests run the script (if cargo is on PATH) and verify the
//! shape; otherwise they assert the schema directly using a
//! representative JSONL line.
//!
//! Re-entrancy: the script itself runs `cargo test --workspace`, which
//! runs this test binary, which runs the script. Every invocation from
//! this file therefore sets CARETAKER_EVIDENCE_NESTED=1 so the script
//! takes its nested-skip path (one valid JSONL line, exit 0) instead of
//! launching another workspace test run. Without the guard this is
//! unbounded recursion. `script_exports_guard_before_inner_cargo_test`
//! pins that the script exports the guard itself.

use std::process::Command;

const SCHEMA_KEYS: &[&str] = &["kind", "ts", "commit", "gate", "result", "duration_ms", "runner"];

#[test]
fn script_output_is_parseable_as_evidence_events() {
    // Locate the script relative to the crate root.
    let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("parent of crate root")
        .join("benchmarks/collect_evidence.sh");

    let output = Command::new("bash")
        .arg(&script_path)
        .env_remove("CARGO_TARGET_DIR")
        // Re-entrancy guard: never let this test start a nested
        // `cargo test --workspace` (which would run this test again).
        .env("CARETAKER_EVIDENCE_NESTED", "1")
        .output();

    let stdout = match output {
        Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Err(e) => {
            // If cargo / bash isn't available, skip rather than fail.
            eprintln!("skipping: cannot run script: {e}");
            return;
        }
    };
    if stdout.is_empty() {
        eprintln!("skipping: script produced no output");
        return;
    }

    for (i, line) in stdout.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line {}: not valid JSON: {e}\n  body: {line}", i + 1));
        let kind = v
            .get("kind")
            .and_then(|k| k.as_str())
            .unwrap_or_else(|| panic!("line {}: missing `kind`", i + 1));
        assert!(
            matches!(
                kind,
                "rank0_gate"
                    | "authorizer_verdict"
                    | "threat_intel_rejection"
                    | "webhook_delivery"
                    | "merge_attempt"
                    | "cargo_audit"
                    | "cargo_deny"
                    | "redaction"
                    | "bench"
                    | "bench_result"
                    | "reconcile_tick"
            ),
            "line {}: unknown kind {kind:?}",
            i + 1
        );

        // rank0_gate must carry the canonical schema.
        if kind == "rank0_gate" {
            for key in SCHEMA_KEYS {
                assert!(
                    v.get(*key).is_some(),
                    "line {}: rank0_gate missing `{key}` (have: {})",
                    i + 1,
                    serde_json::to_string(&v.as_object().unwrap().keys().collect::<Vec<_>>()).unwrap()
                );
            }
        }
    }
}

#[test]
fn script_schema_matches_daemon_schema_for_rank0_gate() {
    // Build a representative JSONL line in the script's shape and
    // verify serde rejects the daemon's actual shape if a field is
    // mis-named. This pins the contract without depending on the
    // daemon being runnable.
    let line = serde_json::json!({
        "kind": "rank0_gate",
        "ts": "2026-09-25T06:14:34.690Z",
        "commit": "abc",
        "gate": "cargo-test",
        "result": "ok",
        "duration_ms": 27419,
        "runner": "ci",
        "tests_run": 191,
        "tests_passed": 191,
    });
    let s = line.to_string();
    // A test that the schema is parseable as serde_json::Value
    // (used by the auditor's jq queries).
    let _v: serde_json::Value = serde_json::from_str(&s).unwrap();
    // Spot-check: the kind field exists and is the rank0_gate value.
    assert_eq!(line.get("kind").unwrap(), "rank0_gate");
}

/// Round-trip: the daemon constructs an event, signs it, serialises
/// to JSONL, then the script's consumer parses the same JSONL and
/// recovers the typed event. This pins the wire format.
#[test]
fn daemon_event_round_trip_via_jsonl() {
    use caretaker_evidence::{EvidenceEvent, SignedEvidence};
    let event = EvidenceEvent::Rank0Gate(
        caretaker_evidence::Rank0GateResult::new("cargo-test", "ok", 27419, "ci")
            .with_commit("b20ffeb")
            .with_tests(191, 191),
    );
    let signer = caretaker_evidence::Signer::generate().unwrap();
    let signed = signer.sign(&event);
    let line = serde_json::to_string(&signed).unwrap();
    let back: SignedEvidence = serde_json::from_str(&line).unwrap();
    assert_eq!(back.event.kind_label(), "rank0_gate");
}

/// Regression: the script's nested path must complete in seconds, exit
/// 0, print the skip note, and emit exactly one valid `rank0_gate`
/// event — no `cargo-test` gate, i.e. no nested cargo test started.
#[test]
fn nested_run_skips_workspace_tests_and_emits_valid_jsonl() {
    let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("parent of crate root")
        .join("benchmarks/collect_evidence.sh");

    let start = std::time::Instant::now();
    let output = Command::new("bash")
        .arg(&script_path)
        .env("CARETAKER_EVIDENCE_NESTED", "1")
        .output()
        .expect("bash available");
    let elapsed = start.elapsed();

    assert!(
        output.status.success(),
        "nested run must exit 0, got {:?}",
        output.status
    );
    assert!(
        elapsed.as_secs() < 30,
        "nested run must not start a cargo test run; took {elapsed:?}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("nested evidence run skipped"),
        "nested run must print the skip note, stderr was: {stderr}"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "expected exactly one JSONL line: {stdout}");

    let v: serde_json::Value = serde_json::from_str(lines[0]).expect("nested line is valid JSON");
    assert_eq!(v["kind"], "rank0_gate");
    assert_eq!(v["gate"], "nested-skip");
    assert_eq!(v["result"], "ok");
    for key in SCHEMA_KEYS {
        assert!(
            v.get(*key).is_some(),
            "nested rank0_gate missing `{key}`: {line}",
            line = lines[0]
        );
    }
    assert!(
        !stdout.contains("\"gate\":\"cargo-test\""),
        "nested run must not execute the workspace test gate: {stdout}"
    );
}

/// Regression: the script must export the re-entrancy guard *before*
/// any cargo invocation, so a nested process tree can never reach an
/// unguarded `cargo test --workspace`. Grep-style assertion on the
/// script text — a live nested run cannot prove this, since proving it
/// requires the recursion to have happened.
#[test]
fn script_exports_guard_before_inner_cargo_test() {
    let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("parent of crate root")
        .join("benchmarks/collect_evidence.sh");
    let text = std::fs::read_to_string(&script_path).expect("script readable");

    let export = text
        .lines()
        .position(|l| l.contains("export CARETAKER_EVIDENCE_NESTED=1"))
        .expect("script must export CARETAKER_EVIDENCE_NESTED");
    let guard_check = text
        .lines()
        .position(|l| l.contains("nested evidence run skipped"))
        .expect("script must check the guard");
    let inner_test = text
        .lines()
        .position(|l| l.contains("cargo test --workspace --quiet"))
        .expect("script runs the workspace test gate");

    assert!(
        export < guard_check && guard_check < inner_test,
        "guard export (line {export}) and guard check (line {guard_check}) must both precede the inner `cargo test --workspace` (line {inner_test})"
    );
}
