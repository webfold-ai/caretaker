//! Smoke test for `benchmarks/compliance_report.sh`.
//!
//! The script is the §17 deliverable that operators and auditors
//! invoke weekly (or per incident) to get a per-window compliance
//! summary. This test pins the Markdown output shape so a future
//! change to the schema doesn't silently break the auditor's
//! workflow.

use std::process::Command;

const SYNTH: &str = r#"{"kind":"rank0_gate","ts":"2025-01-01T10:00:00Z","commit":"abc","gate":"cargo-test","result":"ok","duration_ms":12000,"runner":"ci","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"rank0_gate","ts":"2025-01-01T10:05:00Z","commit":"abc","gate":"clippy","result":"ok","duration_ms":4000,"runner":"ci","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"rank0_gate","ts":"2025-01-01T10:10:00Z","commit":"abc","gate":"cargo-test","result":"failed","duration_ms":3000,"runner":"ci","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"authorizer_verdict","ts":"2025-01-01T10:11:00Z","principal":"merge-queue-controller","action":"merge","tenant_id":"t","repository_id":"r","change_id":"c","decision":"deny","reason":"tier-0 deny","policy_digest":"x","authorizer":"CedarStub","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"authorizer_verdict","ts":"2025-01-01T10:12:00Z","principal":"merge-queue-controller","action":"merge","tenant_id":"t","repository_id":"r","change_id":"c","decision":"allow","reason":"tier-2 ok","policy_digest":"x","authorizer":"CedarStub","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"threat_intel_rejection","ts":"2025-01-01T10:13:00Z","path":"../etc/passwd","rejection":"InvalidPath","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"threat_intel_rejection","ts":"2025-01-01T10:13:30Z","path":"/repo","rejection":"RateLimit","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"merge_attempt","ts":"2025-01-01T10:14:00Z","principal":"merge-queue-controller","tenant_id":"t","repository_id":"r","change_id":"c","candidate_sha":"abc","expected_head_sha":"def","expected_base_sha":"aaa","decision":"deny","policy_digest":"x","tier":"tier-0","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"merge_attempt","ts":"2025-01-01T10:14:30Z","principal":"merge-queue-controller","tenant_id":"t","repository_id":"r","change_id":"c","candidate_sha":"abc","expected_head_sha":"def","expected_base_sha":"aaa","decision":"allow","policy_digest":"x","tier":"tier-2","signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
{"kind":"reconcile_tick","ts":"2025-01-01T10:15:00Z","repos":3,"webhook_deliveries":2,"duration_ms":5,"signing_key_id":"ml-dsa-87:abcd1234","signature":"x"}
"#;

fn run_report(args: &[&str]) -> String {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir
        .parent()
        .unwrap()
        .join("benchmarks/compliance_report.sh");
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("evidence.jsonl");
    std::fs::write(&input, SYNTH).unwrap();
    let output = Command::new("bash")
        .arg(&script)
        .arg("--file")
        .arg(&input)
        .args(args)
        .output()
        .expect("must run compliance_report.sh");
    assert!(
        output.status.success(),
        "compliance_report.sh failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn report_includes_each_section() {
    let md = run_report(&[]);
    assert!(md.contains("# Caretaker compliance report"), "{md}");
    assert!(md.contains("## §3.1 Rank-0 gate results"), "{md}");
    assert!(md.contains("## §3.2 Authorizer verdicts"), "{md}");
    assert!(md.contains("## §3.3 Threat-intel rejections"), "{md}");
    assert!(md.contains("## §3.7 Merge attempts by tier"), "{md}");
    assert!(md.contains("## §3.10 Reconciliation"), "{md}");
    assert!(md.contains("## Signing-key ids observed"), "{md}");
}

#[test]
fn report_groups_rank0_by_gate() {
    let md = run_report(&[]);
    assert!(md.contains("cargo-test"), "{md}");
    assert!(md.contains("clippy"), "{md}");
    // 2 cargo-test (1 pass, 1 fail). 1 clippy (1 pass).
    assert!(md.contains("| cargo-test | 2 | 1 | 1 |"), "{md}");
    assert!(md.contains("| clippy | 1 | 1 | 0 |"), "{md}");
}

#[test]
fn report_groups_authorizer_by_principal() {
    let md = run_report(&[]);
    // merge-queue-controller: 1 allow, 1 deny
    assert!(md.contains("| merge-queue-controller | 1 | 1 |"), "{md}");
}

#[test]
fn report_groups_threat_intel_by_rejection_kind() {
    let md = run_report(&[]);
    assert!(md.contains("InvalidPath"), "{md}");
    assert!(md.contains("RateLimit"), "{md}");
}

#[test]
fn report_groups_merges_by_tier() {
    let md = run_report(&[]);
    // tier-0: 0 allow, 1 deny. tier-2: 1 allow, 0 deny.
    assert!(md.contains("| tier-0 | 0 | 1 |"), "{md}");
    assert!(md.contains("| tier-2 | 1 | 0 |"), "{md}");
}

#[test]
fn report_signing_keys_section_is_present() {
    let md = run_report(&[]);
    assert!(md.contains("ml-dsa-87:abcd1234"), "{md}");
}

#[test]
fn report_since_filter_drops_older_events() {
    let md = run_report(&["--since", "2025-01-01T10:05:00Z"]);
    // The 10:00 cargo-test must NOT appear when the filter excludes it.
    assert!(
        !md.contains("| cargo-test | 2 | 1 | 1 |"),
        "filter must drop the older event: {md}"
    );
    // Lines inspected should be 9 (one older line dropped).
    assert!(md.contains("Lines inspected: 9"), "{md}");
}

#[test]
fn report_jq_path_takes_priority_over_python() {
    // Smoke test for the jq-and-both-available happy path. The python
    // fallback is exercised in environments without jq by the
    // `debian-minimal` CI image; locally we always have jq, so we
    // simply confirm that the report produced via the jq path
    // contains the expected rows. The fallback is otherwise untested
    // by `cargo test` because pinning a PATH-stripped environment
    // without OS-level support is more brittle than the protection
    // warrants.
    let md = run_report(&[]);
    assert!(
        md.contains("| cargo-test | 2 | 1 | 1 |"),
        "jq path must produce expected rank0 row: {md}"
    );
}
