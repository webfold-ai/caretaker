//! Offline fixture tests for the CISA vulnrichment reader (item 781 F2).
//!
//! The fixtures are frozen real CVE records from cisagov/vulnrichment
//! (CC0-1.0), snapshot 2026-12-22; provenance and per-file shapes are in
//! `tests/fixtures/vulnrichment/NOTICE`. No test reaches the network.

use std::path::PathBuf;

use caretaker_datasource::vulnrichment::{
    parse_jsonl, parse_record, CveState, SsvcAutomatable, SsvcExploitation, SsvcTechnicalImpact,
};
use caretaker_datasource::CveId;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vulnrichment")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_dir().join(name)).unwrap()
}

/// A fixture record as one compact JSONL line.
fn one_line(name: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(&fixture(name)).unwrap();
    serde_json::to_string(&value).unwrap()
}

fn id(raw: &str) -> CveId {
    raw.parse().unwrap()
}

#[test]
fn reads_a_real_ssvc_decision() {
    let entry = parse_record(&fixture("CVE-2026-106004.json")).unwrap();
    assert_eq!(entry.cve_id, id("CVE-2026-106004"));
    assert_eq!(entry.state, Some(CveState::Published));
    assert_eq!(entry.exploitation(), Some(SsvcExploitation::None));
    assert!(!entry.is_exploited());
    assert!(!entry.is_kev());
    let ssvc = entry.ssvc.unwrap();
    assert_eq!(ssvc.automatable, Some(SsvcAutomatable::Yes));
    assert_eq!(ssvc.technical_impact, Some(SsvcTechnicalImpact::Partial));
    assert_eq!(ssvc.version.as_deref(), Some("2.0.3"));
    assert_eq!(entry.cwes, vec!["CWE-284".to_owned()]);
}

#[test]
fn reads_a_real_poc_decision() {
    let entry = parse_record(&fixture("CVE-2024-25522.json")).unwrap();
    assert_eq!(entry.exploitation(), Some(SsvcExploitation::Poc));
    assert!(entry.is_exploited());
    assert!(!entry.is_kev());
    assert_eq!(entry.cwes, vec!["CWE-89".to_owned()]);
}

#[test]
fn reads_a_real_ssvc_record_without_cwe() {
    let entry = parse_record(&fixture("CVE-2020-1002.json")).unwrap();
    assert_eq!(entry.exploitation(), Some(SsvcExploitation::None));
    assert_eq!(entry.ssvc.unwrap().automatable, Some(SsvcAutomatable::No));
    assert!(entry.cwes.is_empty());
    assert!(entry.kev.is_none());
}

#[test]
fn reads_real_kev_membership() {
    let entry = parse_record(&fixture("CVE-2024-4947.json")).unwrap();
    assert!(entry.is_kev());
    assert_eq!(entry.exploitation(), Some(SsvcExploitation::Active));
    assert!(entry.is_exploited());
    let kev = entry.kev.unwrap();
    assert_eq!(kev.date_added, chrono::NaiveDate::from_ymd_opt(2024, 5, 20));
    assert!(kev.reference.is_some());
    assert_eq!(entry.cwes, vec!["CWE-843".to_owned()]);
    assert!(!entry.cvss.is_empty());
}

#[test]
fn reads_a_second_real_kev_record() {
    let entry = parse_record(&fixture("CVE-2015-5119.json")).unwrap();
    assert!(entry.is_kev());
    assert_eq!(entry.exploitation(), Some(SsvcExploitation::Active));
    assert_eq!(
        entry.kev.as_ref().unwrap().date_added,
        chrono::NaiveDate::from_ymd_opt(2022, 3, 3)
    );
}

#[test]
fn reads_a_real_record_with_neither_ssvc_nor_kev() {
    let entry = parse_record(&fixture("CVE-2024-7999.json")).unwrap();
    assert_eq!(entry.state, Some(CveState::Rejected));
    assert!(entry.ssvc.is_none());
    assert!(entry.kev.is_none());
    assert!(!entry.is_exploited());
    assert!(entry.cwes.is_empty());
    assert!(entry.cvss.is_empty());
    assert!(entry.epss.is_none());
}

#[test]
fn a_jsonl_batch_skips_malformed_lines_and_keeps_going() {
    let malformed = fixture("malformed.jsonl");
    let bad_lines = malformed.lines().filter(|l| !l.trim().is_empty()).count();
    assert_eq!(bad_lines, 8);

    // bad lines first, then a good record, then more bad lines: the batch
    // must survive each one and still return the record after them.
    let feed = format!(
        "{malformed}\n{}\nnot json either\n",
        one_line("CVE-2024-4947.json")
    );
    let batch = parse_jsonl(&feed);
    assert_eq!(batch.records.len(), 1);
    assert_eq!(batch.skipped.len(), bad_lines + 1);
    assert_eq!(batch.records[0].cve_id, id("CVE-2024-4947"));
    // The skipped entries carry the real line numbers.
    assert_eq!(batch.skipped[0].line, 1);
    assert!(batch.skipped.iter().all(|s| !s.reason.is_empty()));
}

#[test]
fn the_query_face_answers_one_and_a_batch() {
    let feed = format!(
        "{}\n{}\n{}\n",
        one_line("CVE-2024-4947.json"),
        one_line("CVE-2026-106004.json"),
        one_line("CVE-2024-7999.json")
    );
    let index = parse_jsonl(&feed).into_index();
    assert_eq!(index.len(), 3);

    let kev = id("CVE-2024-4947");
    let missing = id("CVE-1999-0001");
    assert!(index.query(&kev).unwrap().is_kev());
    assert!(index.query(&missing).is_none());

    let batch = index.query_batch(&[missing, kev.clone(), id("CVE-2026-106004")]);
    assert!(batch[0].is_none());
    assert!(batch[1].unwrap().is_kev());
    assert_eq!(batch[2].unwrap().exploitation(), Some(SsvcExploitation::None));

    assert_eq!(index.kev_entries().count(), 1);
    assert_eq!(index.exploited_entries().count(), 1);
}

#[test]
fn a_later_line_for_the_same_cve_wins() {
    let first = one_line("CVE-2024-4947.json");
    let second = one_line("CVE-2026-106004.json").replace("CVE-2026-106004", "CVE-2024-4947");
    let index = parse_jsonl(&format!("{first}\n{second}\n")).into_index();
    assert_eq!(index.len(), 1);
    assert!(!index.query(&id("CVE-2024-4947")).unwrap().is_kev());
}
