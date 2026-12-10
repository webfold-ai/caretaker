//! The `caretakerctl webfold-ml` wiring: the real binary over a synthetic PR, both in
//! directory mode and in the git-revision mode a CI job uses.

use std::path::Path;
use std::process::Command;

fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

const GATE: &str = r#"
name: cli-wiring
triggers:
  paths: [corpus/]
evals:
  - {name: rows, metric: docs, direction: higher, tolerance: 0.01}
"#;

fn corpus(labels: &[&str]) -> String {
    labels
        .iter()
        .enumerate()
        .map(|(i, label)| format!("{{\"id\":{i},\"label\":\"{label}\"}}\n"))
        .collect()
}

fn ctl(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .args(args)
        .output()
        .expect("the caretakerctl binary runs")
}

#[test]
fn a_dir_pair_regression_exits_one_and_prints_the_finding_as_json() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let head = dir.path().join("head");
    write(&base.join("corpus/data.jsonl"), &corpus(&["a", "b", "a", "b"]));
    write(&head.join("corpus/data.jsonl"), &corpus(&["a", "a", "a", "a"]));
    write(&head.join("webfold-ml.yaml"), GATE);

    let out = ctl(&[
        "webfold-ml",
        "--base-dir",
        base.to_str().unwrap(),
        "--head-dir",
        head.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["exit_code"], 1);
    assert_eq!(report["gate"], "cli-wiring");
    let finding = &report["findings"][0];
    assert_eq!(finding["gate"], true);
    assert_eq!(finding["face"], "corpus");
    assert!(finding["category"].as_str().unwrap().starts_with("webfold-ml:"));
    assert!(finding["fingerprint"].as_str().unwrap().len() == 64);
    assert_eq!(finding["start_line"], 1);

    // The control: the same trees with the same labels.
    write(&head.join("corpus/data.jsonl"), &corpus(&["a", "b", "a", "b"]));
    let out = ctl(&[
        "webfold-ml",
        "--base-dir",
        base.to_str().unwrap(),
        "--head-dir",
        head.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("No regression."));
}

#[test]
fn a_git_revision_pair_is_read_without_a_second_checkout() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["-c", "user.email=test@example.com", "-c", "user.name=test"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q"]);
    write(&repo.join("corpus/data.jsonl"), &corpus(&["a", "b", "a", "b"]));
    write(&repo.join("webfold-ml.yaml"), GATE);
    git(&["add", "-A"]);
    git(&["commit", "-qm", "base"]);
    let base = git(&["rev-parse", "HEAD"]);
    write(&repo.join("corpus/data.jsonl"), &corpus(&["b", "b", "b", "b"]));
    git(&["add", "-A"]);
    git(&["commit", "-qm", "head"]);
    let head = git(&["rev-parse", "HEAD"]);

    let out = ctl(&[
        "webfold-ml",
        "--repo",
        repo.to_str().unwrap(),
        "--base",
        &base,
        "--head",
        &head,
        "--comment",
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let comment = String::from_utf8_lossy(&out.stdout);
    assert!(comment.starts_with("<!-- webfold-ml -->"));
    assert!(comment.contains("| corpus |"));
    assert!(comment.contains("The gate failed"));
}
