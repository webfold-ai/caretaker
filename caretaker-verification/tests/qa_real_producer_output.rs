//! Parses output captured from the real `ptyktos-qa` binary (see
//! `tests/fixtures/ptyktos-qa/README.md`), so the adapter is checked against
//! what the producer actually writes, not only against hand-written JSON.

use caretaker_domain::{A11yLevel, A11ySeverity, VisualStatus};
use caretaker_verification::qa::{parse_report, IngestOptions, ManifestIndex, ReportFormat};

const REPORT: &[u8] = include_bytes!("fixtures/ptyktos-qa/report.json");
const MANIFEST: &[u8] = include_bytes!("fixtures/ptyktos-qa/manifest.json");

#[test]
fn real_ptyktos_qa_report_normalises() {
    let manifest = ManifestIndex::parse(MANIFEST).unwrap();
    assert!(!manifest.is_empty());
    let opts = IngestOptions {
        manifest: Some(manifest),
        ..IngestOptions::default()
    };
    let report = parse_report(REPORT, ReportFormat::Auto, &opts).unwrap();

    assert_eq!(report.producer, "ptyktos-qa");
    assert_eq!(report.branch.as_ref().unwrap().as_str(), "feat/x");
    assert_eq!(report.visual.len(), 2);

    let a = report
        .visual
        .iter()
        .find(|v| v.target.name.as_str() == "site/a")
        .unwrap();
    assert_eq!(a.status, VisualStatus::Changed);
    assert_eq!(a.baseline_branch.as_ref().unwrap().as_str(), "main");
    assert_eq!(a.target.viewport.width, 300);
    let changed = a.changed.as_ref().unwrap();
    assert_eq!(changed.changed_pixels, 8400);
    assert_eq!(changed.region_count, 1);
    assert!(a.current_blake3.is_some() && a.baseline_blake3.is_some());
    assert_ne!(a.current_blake3, a.baseline_blake3);
    // File hashes come from the evidence manifest.
    assert!(a.diff_image.as_ref().unwrap().blake3.is_some());
    assert!(a.current_image.as_ref().unwrap().blake3.is_some());

    let b = report
        .visual
        .iter()
        .find(|v| v.target.name.as_str() == "site/b")
        .unwrap();
    assert_eq!(b.status, VisualStatus::Passed);

    // The WCAG violation the producer's own audit found on site/a.
    assert_eq!(report.a11y.len(), 1);
    let f = &report.a11y[0];
    assert_eq!(f.sc.as_str(), "1.1.1");
    assert_eq!(f.level, A11yLevel::A);
    assert_eq!(f.severity, A11ySeverity::Critical);
    assert_eq!(f.target.as_ref().unwrap().as_str(), "site/a");
}
