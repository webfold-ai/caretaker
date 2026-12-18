//! `caretakerctl verify --json-out` (Orca item 365): the object shape the design pins.
//!
//! `docs/design/verify-evidence-fields.md` section 6: one object with `profile`, `head`, a
//! `summary` that gains `skipped`, and `gates`, each gate carrying `proves`, `does_not_prove`,
//! `next_safe_step` and `skip_reason` (null for a non-skip).

use std::process::Command;

fn git(dir: &std::path::Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("running git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn json_out_carries_the_four_fields_and_the_summary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-q"]);
    git(
        root,
        &[
            "-c",
            "user.email=caretaker@example.invalid",
            "-c",
            "user.name=caretaker",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "base",
        ],
    );
    std::fs::create_dir_all(root.join(".caretaker")).expect("mkdir .caretaker");
    std::fs::write(
        root.join(".caretaker/review-loop.json"),
        include_str!("fixtures/review-loop-clean.json"),
    )
    .expect("write review-loop record");

    let out_json = root.join("out.json");
    let out = Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .current_dir(root)
        .args([
            "verify",
            "--workdir",
            ".",
            "--profile",
            "review-loop",
            "--json-out",
        ])
        .arg(&out_json)
        .output()
        .expect("running caretakerctl");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");

    // The human report carries the four fields too.
    for label in ["proves:", "does not prove:", "next safe step:"] {
        assert!(stdout.contains(label), "{label} missing from:\n{stdout}");
    }
    assert!(!stdout.contains("skip reason:"), "no skip expected:\n{stdout}");

    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).expect("read out.json"))
            .expect("out.json is JSON");
    let obj = v.as_object().expect("an object, not a bare array");
    assert_eq!(obj["profile"], "review-loop");
    assert_eq!(obj["head"].as_str().map(str::len), Some(40));
    assert_eq!(obj["summary"]["skipped"], 0);
    assert_eq!(obj["summary"]["failed"], 0);
    assert_eq!(obj["summary"]["passed"], 1);

    let gates = obj["gates"].as_array().expect("gates array");
    assert_eq!(gates.len(), 1);
    let gate = gates[0].as_object().expect("gate object");
    for key in [
        "kind",
        "status",
        "summary",
        "proves",
        "does_not_prove",
        "next_safe_step",
        "skip_reason",
    ] {
        assert!(gate.contains_key(key), "{key} missing from gate {gate:?}");
    }
    assert!(gate["skip_reason"].is_null());
    for key in ["proves", "does_not_prove", "next_safe_step"] {
        assert!(
            !gate[key].as_str().unwrap_or_default().trim().is_empty(),
            "{key} is empty"
        );
    }
}
