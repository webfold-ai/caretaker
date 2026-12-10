//! The wiring test: a synthetic base/head pair raises the REGRESSION finding, an unchanged
//! pair does not, and the faces the declaration does not trigger are not checked.
//!
//! This is the test the gate is wired by: it drives the same [`caretaker_ml::run`] the
//! `caretakerctl webfold-ml` subcommand calls, over real files on disk, and reads the finding
//! back through its caretaker fields.

use std::path::Path;

use caretaker_ml::{run, DirPair, MetricSet};

const GATE: &str = r#"
name: wiring
triggers:
  paths: [corpus/, models/]
evals:
  - {name: rows, metric: docs, direction: higher, tolerance: 0.01}
"#;

fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

fn jsonl(rows: impl Iterator<Item = (i64, f64, &'static str)>) -> String {
    rows.map(|(id, price, label)| format!("{{\"id\":{id},\"price\":{price},\"label\":\"{label}\"}}\n"))
        .collect()
}

struct Trees {
    _dir: tempfile::TempDir,
    base: std::path::PathBuf,
    head: std::path::PathBuf,
}

fn base_price(i: i64) -> f64 {
    1_000.0 + (i * 10) as f64
}

fn default_base() -> String {
    jsonl((0..100).map(|i| (i, base_price(i), if i % 2 == 0 { "a" } else { "b" })))
}

fn trees_with(base_rows: &str, head_rows: String) -> Trees {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let head = dir.path().join("head");
    write(&base.join("corpus/data.jsonl"), base_rows);
    write(&head.join("corpus/data.jsonl"), &head_rows);
    write(&head.join("webfold-ml.yaml"), GATE);
    Trees {
        _dir: dir,
        base,
        head,
    }
}

fn trees(head_rows: String) -> Trees {
    trees_with(&default_base(), head_rows)
}

#[test]
fn a_changed_corpus_face_past_tolerance_raises_the_finding() {
    // The label distribution moves from half a / half b to all a: TV ~ 0.5, over 0.25.
    let t = trees(jsonl((0..100).map(|i| (i, base_price(i), "a"))));
    let report = run(
        &DirPair::new(&t.base, &t.head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        None,
        None,
    )
    .unwrap();
    assert_eq!(report.exit_code, 1);
    assert!(report.failed());
    let drift = report
        .findings
        .iter()
        .find(|f| f.metric == "column:label.drift")
        .expect("the label drift finding");
    assert!(drift.gate);
    assert_eq!(drift.face, "corpus");
    assert_eq!(drift.review.category, "webfold-ml:corpus");
    assert!(drift.review.explanation.contains("0.25"));
    assert_eq!(drift.review.start_line, 1);
    assert_eq!(drift.review.path.as_str(), "corpus/data.jsonl");
    assert!(!drift.review.fingerprint.is_empty());
    // The suite ran, and carries its own verdict.
    let face = &report.faces[0];
    assert_eq!(face.suite_outcomes, 1);
    assert_eq!(face.suite_status, "failed");
    assert!(face.drifted_columns.contains(&"label".to_string()));
}

#[test]
fn an_unchanged_pair_has_no_finding_and_exits_zero() {
    // The same rows in the other order: the bytes differ, the profile does not (it is order-free).
    let rows = jsonl(
        (0..100)
            .rev()
            .map(|i| (i, base_price(i), if i % 2 == 0 { "a" } else { "b" })),
    );
    let t = trees_with(&default_base(), rows);
    let report = run(
        &DirPair::new(&t.base, &t.head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        None,
        None,
    )
    .unwrap();
    assert_eq!(report.exit_code, 0);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.faces.len(), 1);
    assert_eq!(report.faces[0].suite_status, "completed");
    assert!(
        report.faces[0].max_distance < 1e-9,
        "the same rows are no distance: {}",
        report.faces[0].max_distance
    );
}

#[test]
fn a_metric_past_its_default_two_percent_is_a_finding_even_inside_the_drift_threshold() {
    // Every price 3 % higher: the shape barely moves (TV under 0.25), the mean moves 3 %.
    // A wide numeric range, so a 3 % shift of the mean is ~3 % of the histogram range too.
    let t =
        trees(jsonl((0..100).map(|i| {
            (i, base_price(i) * 1.03, if i % 2 == 0 { "a" } else { "b" })
        })));
    let report = run(
        &DirPair::new(&t.base, &t.head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        None,
        None,
    )
    .unwrap();
    let face = &report.faces[0];
    assert!(
        face.max_distance < 0.25,
        "the drift is inside the threshold: {}",
        face.max_distance
    );
    let mean = report
        .findings
        .iter()
        .find(|f| f.metric == "column:price.mean")
        .expect("the mean finding");
    assert!((mean.delta.unwrap() - 0.03).abs() < 1e-9);
    assert!(mean.tolerance <= 0.02 + f64::EPSILON);
    assert_eq!(report.exit_code, 1);

    // With a recorded history that tolerates 10 %, the same pair is clean. The history is a
    // repository-relative path read from the head tree, like the declaration.
    write(
        &t.head.join(".caretaker/webfold-ml-history.json"),
        r#"{"metrics": {"column:price.mean": 0.10}}"#,
    );
    let report = run(
        &DirPair::new(&t.base, &t.head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        None,
        None,
    )
    .unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.exit_code, 0);
}

#[test]
fn a_path_outside_the_trigger_is_not_checked() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let head = dir.path().join("head");
    write(&base.join("docs/notes.txt"), "one\n");
    write(&head.join("docs/notes.txt"), "one\ntwo\n");
    write(&head.join("webfold-ml.yaml"), GATE);
    let report = run(
        &DirPair::new(&base, &head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        None,
        None,
    )
    .unwrap();
    assert!(report.faces.is_empty());
    assert!(report.findings.is_empty());
    assert_eq!(report.exit_code, 0);
}

#[test]
fn a_binary_model_face_is_reported_not_profiled_and_not_a_false_pass() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let head = dir.path().join("head");
    std::fs::create_dir_all(base.join("models")).unwrap();
    std::fs::create_dir_all(head.join("models")).unwrap();
    std::fs::write(base.join("models/weights.safetensors"), [0x80, 0x81, 0x82]).unwrap();
    std::fs::write(head.join("models/weights.safetensors"), [0xff, 0xfe, 0x00, 0x01]).unwrap();
    write(&head.join("webfold-ml.yaml"), GATE);
    let report = run(
        &DirPair::new(&base, &head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        None,
        None,
    )
    .unwrap();
    assert_eq!(report.unprofiled.len(), 2, "neither side is text");
    assert!(report.unprofiled.iter().all(|u| u.opaque));
    assert!(
        report.findings.is_empty(),
        "an opaque binary face is reported, not failed: {:?}",
        report.findings
    );
}

#[test]
fn a_broken_structured_face_fails_closed() {
    let t = trees("{\"id\": 1, not json}\n".to_string());
    let report = run(
        &DirPair::new(&t.base, &t.head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        None,
        None,
    )
    .unwrap();
    assert_eq!(report.exit_code, 1);
    assert!(report.findings.iter().any(|f| f.metric == "parse"));
}

#[test]
fn the_declared_evals_are_compared_when_metrics_are_supplied() {
    let rows = jsonl((0..5).map(|i| (i, 1.0, "a")));
    let t = trees_with(&rows, rows.clone());
    let base = MetricSet::parse(r#"{"docs": 100}"#).unwrap();
    let head = MetricSet::parse(r#"{"docs": 90}"#).unwrap();
    let report = run(
        &DirPair::new(&t.base, &t.head),
        "webfold-ml.yaml",
        ".caretaker/webfold-ml-history.json",
        Some(&base),
        Some(&head),
    )
    .unwrap();
    assert_eq!(report.evals.len(), 1);
    assert_eq!(report.evals[0].verdict, "REGRESSION");
    assert_eq!(report.exit_code, 1);
}
