//! `caretakerctl model_check` — process-level tests over the real binary.
//!
//! These drive the actual `caretakerctl` binary (`CARGO_BIN_EXE_caretakerctl`), so they cannot
//! be unit tests: the gate is a subprocess tree (the parent spawns one hidden
//! `__model-check-run` child per machine — everystate allows one check per process). CI's
//! `cargo test --workspace --lib` does not run this file; `scripts/check-full-suite.sh` and the
//! rank-0 gate run it (see docs/FEATURES.md, "What CI's test job runs, and what it does not").

use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// Run `caretakerctl model_check …` and return (exit code, stdout).
fn model_check(args: &[&str], workdir: &std::path::Path) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .args(["model-check"])
        .args(args)
        .current_dir(workdir)
        .output()
        .expect("caretakerctl ran");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// Every emitted projection of one machine, byte for byte, so a second run can be compared.
fn emitted_files(out: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut stack = vec![out.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("directory readable") {
            let path = entry.expect("entry readable").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.push((
                    path.strip_prefix(out).expect("inside out").display().to_string(),
                    fs::read(&path).expect("file readable"),
                ));
            }
        }
    }
    files.sort();
    files
}

#[test]
fn model_check_passes_over_every_registered_machine() {
    let workdir = tempfile::tempdir().expect("tempdir");
    let out = workdir.path().join("model-check");
    let (code, stdout) = model_check(&["--out", out.to_str().unwrap()], workdir.path());
    assert_eq!(
        code, 0,
        "model_check must pass over the registered machines; stdout:\n{stdout}"
    );
    for machine in ["verify_gate", "merge_candidate", "remediation"] {
        assert!(
            stdout.contains(&format!("{machine}: passed")),
            "no pass line for {machine}: {stdout}"
        );
        let receipt = fs::read_to_string(out.join(format!("{machine}-receipt.json"))).expect("receipt");
        assert!(
            receipt.contains("\"verdict\": \"passed\""),
            "receipt verdict: {receipt}"
        );
        assert!(
            receipt.contains("\"spec_digest\": \"sha256:"),
            "receipt digest: {receipt}"
        );
        // The receipt names the invariants it established.
        assert!(
            receipt.contains("\"invariants\""),
            "receipt invariants: {receipt}"
        );
    }
    // The verify-gate receipt carries the derived + declared invariant list.
    let receipt = fs::read_to_string(out.join("verify_gate-receipt.json")).expect("receipt");
    assert!(receipt.contains("\"TypeOK\""), "receipt: {receipt}");
    assert!(receipt.contains("\"TerminalSticky\""), "receipt: {receipt}");
    // The checker is named.
    assert!(receipt.contains("everystate"), "receipt checker: {receipt}");
}

#[test]
fn two_runs_emit_byte_identical_specs_diagrams_and_receipts() {
    let workdir = tempfile::tempdir().expect("tempdir");
    let out = workdir.path().join("model-check");
    let (code, _) = model_check(&["--out", out.to_str().unwrap()], workdir.path());
    assert_eq!(code, 0);
    // Same output directory twice: the projections and the receipts must be byte-identical
    // (the receipt embeds the spec path, so a second directory would differ by path alone).
    let (code, _) = model_check(&["--out", out.to_str().unwrap()], workdir.path());
    assert_eq!(code, 0);
    let first_files = emitted_files(&out);
    let second_files = emitted_files(&out);
    assert_eq!(
        first_files.len(),
        second_files.len(),
        "the same machines emitted a different file count"
    );
    for ((name, first_bytes), (_, second_bytes)) in first_files.iter().zip(second_files.iter()) {
        assert_eq!(
            first_bytes, second_bytes,
            "{name} is not byte-identical across two runs of the same input"
        );
    }
    assert!(first_files
        .iter()
        .any(|(name, _)| name.ends_with("VerifyGate.mermaid")));
    assert!(first_files
        .iter()
        .any(|(name, _)| name.ends_with("VerifyGate.dot")));
}

#[test]
fn emit_only_writes_projections_and_checks_nothing() {
    let workdir = tempfile::tempdir().expect("tempdir");
    let out = workdir.path().join("model-check");
    let (code, stdout) = model_check(&["--out", out.to_str().unwrap(), "--emit-only"], workdir.path());
    assert_eq!(code, 0, "{stdout}");
    assert!(
        stdout.contains("emit-only: 3 module(s) written, nothing checked"),
        "{stdout}"
    );
    assert!(
        !out.join("verify_gate-receipt.json").exists(),
        "no receipts in emit-only"
    );
    assert!(out.join("verify_gate/VerifyGate.tla").exists());
    assert!(out.join("verify_gate/VerifyGate.cfg").exists());
    let tla = fs::read_to_string(out.join("verify_gate/VerifyGate.tla")).expect("spec");
    assert!(tla.contains("MODULE VerifyGate"));
}

#[test]
fn an_unknown_machine_name_is_a_usage_error() {
    let workdir = tempfile::tempdir().expect("tempdir");
    let out = workdir.path().join("model-check");
    let (code, _) = model_check(
        &["--out", out.to_str().unwrap(), "--machine", "no_such_machine"],
        workdir.path(),
    );
    assert_ne!(code, 0, "an unknown machine name must not pass");
}

/// The mutation face of the DoD: break the emitted spec (let a terminal state transition away)
/// and the same gate must go red — non-zero exit, verdict `violated`, the violated invariant
/// named.
#[test]
fn a_mutated_spec_makes_the_gate_fail() {
    let workdir = tempfile::tempdir().expect("tempdir");
    let out = workdir.path().join("model-check");
    let (code, _) = model_check(
        &["--out", out.to_str().unwrap(), "--machine", "verify_gate"],
        workdir.path(),
    );
    assert_eq!(code, 0);

    // Mutate: `Passed` is terminal (TerminalSticky); add a step out of it. The new action's
    // definition must precede its use in Next (everystate resolves definitions in one pass).
    let spec = fs::read_to_string(out.join("verify_gate/VerifyGate.tla")).expect("spec");
    let mutated = spec
        .replace(
            "Next ==\n",
            "ViolationStep == /\\ state = \"Passed\"\n            /\\ state' = \"Running\"\n            /\\ prev' = \"Passed\"\n\nNext ==\n",
        )
        .replace(
            "    \\/ ReportInfrastructureError\n",
            "    \\/ ReportInfrastructureError\n    \\/ ViolationStep\n",
        );
    assert_ne!(spec, mutated, "the mutation edited nothing");
    let mutated_dir = workdir.path().join("mutated");
    fs::create_dir_all(&mutated_dir).expect("mutated dir");
    fs::write(mutated_dir.join("VerifyGate.tla"), mutated).expect("mutated spec");
    fs::write(
        mutated_dir.join("VerifyGate.cfg"),
        "SPECIFICATION Spec\nINVARIANT TypeOK\nINVARIANT TerminalSticky\nCHECK_DEADLOCK FALSE\n",
    )
    .expect("mutated cfg");

    let (code, stdout) = model_check(
        &[
            "--out",
            workdir.path().join("mutated-out").to_str().unwrap(),
            "--spec",
            mutated_dir.join("VerifyGate.tla").to_str().unwrap(),
        ],
        workdir.path(),
    );
    assert_ne!(code, 0, "a mutated spec must fail the gate; stdout:\n{stdout}");
    let receipt_path: PathBuf = workdir.path().join("mutated-out").join("spec-receipt.json");
    let receipt = fs::read_to_string(&receipt_path).expect("mutated receipt");
    assert!(
        receipt.contains("\"verdict\": \"violated\""),
        "receipt: {receipt}"
    );
    assert!(
        receipt.contains("TerminalSticky"),
        "the violated invariant is named: {receipt}"
    );
}
