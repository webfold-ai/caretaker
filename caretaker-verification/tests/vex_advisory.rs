//! The dependency-advisory gate: a VEX statement flips a verdict only for its exact product,
//! red first and green only where the statement clears the advisory.

use caretaker_datasource::vex::{VexDocument, VexStore, VexTrust};
use caretaker_domain::{
    digest::Digest,
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceStatus},
    identifier::{GitSha, PatchId, RepositoryId},
};
use caretaker_verification::gates::advisory::{decide, AdvisoryFinding};
use caretaker_verification::{ProfileCommand, VerificationProfile, Verifier};

fn subject() -> EvaluationSubject {
    EvaluationSubject {
        repository_id: RepositoryId::generate(),
        head_sha: GitSha::new("4fe2b0c"),
        base_sha: GitSha::new("3c5e8ca"),
        patch_id: PatchId::generate(),
        policy_digest: Digest::sha256_hex("policy"),
        profile_digest: Digest::sha256_hex("profile"),
        environment: None,
    }
}

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("vex-advisory-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

/// One OpenVEX document with the given `(vulnerability, product purl, status)` statements.
fn openvex(id: &str, statements: &[(&str, &str, &str)]) -> String {
    let statements: Vec<serde_json::Value> = statements
        .iter()
        .map(|(vuln, product, status)| {
            serde_json::json!({
                "vulnerability": { "name": vuln },
                "products": [{ "@id": product }],
                "status": status
            })
        })
        .collect();
    serde_json::json!({ "@id": id, "author": "test", "statements": statements }).to_string()
}

/// A finding tuple: `(package, version, advisory id, aliases)`.
type Finding<'a> = (&'a str, &'a str, &'a str, &'a [&'a str]);

/// Run the gate over one scenario: `statements` become VEX documents, `findings` the advisory
/// report.
async fn run(statements: &[(&str, &str, &str)], findings: &[Finding<'_>]) -> Vec<Evidence> {
    let dir = fixture();
    let vexhub = dir.path().join(".vex");
    std::fs::create_dir_all(&vexhub).unwrap();
    let mut index = Vec::new();
    for (i, statement) in statements.iter().enumerate() {
        let file = format!("doc-{i}.json");
        std::fs::write(
            vexhub.join(&file),
            openvex(&format!("https://vex.example/statements/doc-{i}"), &[*statement]),
        )
        .unwrap();
        index.push(serde_json::json!({
            "file": file,
            "source_url": format!("https://vex.example/doc-{i}.json"),
            "retrieved_at": "2026-01-01T00:00:00Z"
        }));
    }
    std::fs::write(
        vexhub.join("index.json"),
        serde_json::json!({ "documents": index }).to_string(),
    )
    .unwrap();
    let advisories: Vec<serde_json::Value> = findings
        .iter()
        .map(|(package, version, advisory, aliases)| {
            serde_json::json!({
                "package": package,
                "version": version,
                "advisory": advisory,
                "aliases": aliases,
                "severity": "high"
            })
        })
        .collect();
    let report = dir.path().join("advisories.json");
    std::fs::write(
        &report,
        serde_json::json!({ "advisories": advisories }).to_string(),
    )
    .unwrap();
    let profile = VerificationProfile {
        id: caretaker_domain::ProfileId::new("vex-test".to_owned()),
        description: "advisory + VEX".to_owned(),
        commands: vec![ProfileCommand::DependencyAdvisories {
            advisories: Some(report.to_string_lossy().into_owned()),
            vexhub: Some(vexhub.to_string_lossy().into_owned()),
            feeds: vec!["https://vex.example".to_owned()],
        }],
    };
    Verifier::default()
        .run_profile(&subject(), &profile, dir.path())
        .await
        .unwrap()
}

const PRODUCT: &str = "pkg:cargo/demo-crate@1.2.3";
const ADVISORY: &str = "RUSTSEC-2026-0001";
const CVE: &str = "CVE-2026-0001";

fn finding<'a>(version: &'a str, aliases: &'a [&'a str]) -> Finding<'a> {
    ("demo-crate", version, ADVISORY, aliases)
}

#[tokio::test]
async fn red_then_green_per_status_class() {
    for (status, clears) in [
        ("not_affected", true),
        ("fixed", true),
        ("affected", false),
        ("under_investigation", false),
    ] {
        // Red first: the statement absent keeps the advisory.
        let rows = run(&[], &[finding("1.2.3", &[CVE])]).await;
        assert_eq!(rows.len(), 1, "{status}: one row per advisory");
        assert_eq!(rows[0].status, EvidenceStatus::Failed, "{status}: absent");
        assert_eq!(rows[0].labels.get("vex_status").map(String::as_str), Some("none"));

        // Then the statement: it flips the verdict only when it clears.
        let rows = run(&[(CVE, PRODUCT, status)], &[finding("1.2.3", &[CVE])]).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].labels.get("vex_status").map(String::as_str), Some(status));
        let expected = if clears {
            EvidenceStatus::Passed
        } else {
            EvidenceStatus::Failed
        };
        assert_eq!(rows[0].status, expected, "{status}");
        assert!(rows[0].summary.contains(status), "{}", rows[0].summary);
    }
}

#[tokio::test]
async fn a_vex_for_a_different_version_never_applies() {
    // The statement names 1.2.2; the advisory is for 1.2.3.
    let rows = run(
        &[(CVE, "pkg:cargo/demo-crate@1.2.2", "not_affected")],
        &[finding("1.2.3", &[CVE])],
    )
    .await;
    assert_eq!(rows[0].status, EvidenceStatus::Failed);
    assert_eq!(rows[0].labels.get("vex_status").map(String::as_str), Some("none"));
    assert!(!rows[0].labels.contains_key("vex_digest"));

    // The same statement does apply at 1.2.2: the version is what decided it.
    let rows = run(
        &[(CVE, "pkg:cargo/demo-crate@1.2.2", "not_affected")],
        &[finding("1.2.2", &[CVE])],
    )
    .await;
    assert_eq!(rows[0].status, EvidenceStatus::Passed);
}

#[tokio::test]
async fn a_vex_for_a_different_crate_never_applies() {
    let rows = run(
        &[(CVE, "pkg:cargo/other-crate@1.2.3", "not_affected")],
        &[finding("1.2.3", &[CVE])],
    )
    .await;
    assert_eq!(rows[0].status, EvidenceStatus::Failed);
    assert_eq!(rows[0].labels.get("vex_status").map(String::as_str), Some("none"));
}

#[tokio::test]
async fn a_cleared_row_records_the_feed_the_document_and_the_digest() {
    let rows = run(&[(CVE, PRODUCT, "not_affected")], &[finding("1.2.3", &[CVE])]).await;
    let row = &rows[0];
    assert_eq!(row.status, EvidenceStatus::Passed);
    assert_eq!(
        row.labels.get("vex_source").map(String::as_str),
        Some("vex.example/doc-0.json")
    );
    assert_eq!(
        row.labels.get("vex_document").map(String::as_str),
        Some("vex.example/statements/doc-0")
    );
    assert_eq!(
        row.labels.get("vex_status").map(String::as_str),
        Some("not_affected")
    );
    assert_eq!(row.labels.get("purl").map(String::as_str), Some(PRODUCT));
    let digest = row.labels.get("vex_digest").expect("the digest is recorded");
    assert_eq!(digest.len(), 64);
    assert_eq!(row.artifacts.len(), 1);
    assert_eq!(row.artifacts[0].kind, "vex-document");
}

#[tokio::test]
async fn the_alias_of_an_advisory_is_matched() {
    // The VEX names the CVE; the advisory is the RUSTSEC id with the CVE as an alias.
    let rows = run(&[(CVE, PRODUCT, "fixed")], &[finding("1.2.3", &[CVE])]).await;
    assert_eq!(rows[0].status, EvidenceStatus::Passed);
}

#[tokio::test]
async fn a_missing_or_malformed_input_is_a_failure_not_a_pass() {
    let dir = fixture();
    let profile = VerificationProfile {
        id: caretaker_domain::ProfileId::new("vex-missing".to_owned()),
        description: "missing input".to_owned(),
        commands: vec![ProfileCommand::DependencyAdvisories {
            advisories: Some(dir.path().join("absent.json").to_string_lossy().into_owned()),
            vexhub: Some(dir.path().join(".vex").to_string_lossy().into_owned()),
            feeds: vec!["https://vex.example".to_owned()],
        }],
    };
    let rows = Verifier::default()
        .run_profile(&subject(), &profile, dir.path())
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, EvidenceStatus::Failed);
    assert!(!rows[0].status.counts_as_passed());

    std::fs::write(dir.path().join("bad.json"), "{ not a report }").unwrap();
    let profile = VerificationProfile {
        id: caretaker_domain::ProfileId::new("vex-bad".to_owned()),
        description: "malformed input".to_owned(),
        commands: vec![ProfileCommand::DependencyAdvisories {
            advisories: Some(dir.path().join("bad.json").to_string_lossy().into_owned()),
            vexhub: Some(dir.path().join(".vex").to_string_lossy().into_owned()),
            feeds: vec!["https://vex.example".to_owned()],
        }],
    };
    let rows = Verifier::default()
        .run_profile(&subject(), &profile, dir.path())
        .await
        .unwrap();
    assert_eq!(rows[0].status, EvidenceStatus::Failed);
}

#[tokio::test]
async fn no_advisories_is_skipped_never_a_pass_by_absence() {
    let rows = run(&[], &[]).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, EvidenceStatus::Skipped);
    assert!(!rows[0].status.counts_as_passed());
    assert!(rows[0].summary.contains("SKIPPED"), "{}", rows[0].summary);

    // A feed with statements but no advisory to judge is still a skip.
    let rows = run(&[(CVE, PRODUCT, "not_affected")], &[]).await;
    assert_eq!(rows[0].status, EvidenceStatus::Skipped);
}

#[tokio::test]
async fn a_malformed_vex_document_fails_the_gate() {
    let dir = fixture();
    let vexhub = dir.path().join(".vex");
    std::fs::create_dir_all(&vexhub).unwrap();
    std::fs::write(vexhub.join("broken.json"), "{ not vex }").unwrap();
    std::fs::write(
        vexhub.join("index.json"),
        r#"{"documents":[{"file":"broken.json","source_url":"https://vex.example/broken.json"}]}"#,
    )
    .unwrap();
    let report = dir.path().join("advisories.json");
    std::fs::write(
        &report,
        r#"[{"package":"demo-crate","version":"1.2.3","advisory":"RUSTSEC-2026-0001"}]"#,
    )
    .unwrap();
    let profile = VerificationProfile {
        id: caretaker_domain::ProfileId::new("vex-broken-doc".to_owned()),
        description: "broken VEX document".to_owned(),
        commands: vec![ProfileCommand::DependencyAdvisories {
            advisories: Some(report.to_string_lossy().into_owned()),
            vexhub: Some(vexhub.to_string_lossy().into_owned()),
            feeds: vec!["https://vex.example".to_owned()],
        }],
    };
    let rows = Verifier::default()
        .run_profile(&subject(), &profile, dir.path())
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, EvidenceStatus::Failed);
}

#[tokio::test]
async fn the_execute_path_folds_the_rows() {
    // `execute` (the single-row contract) summarises the per-advisory rows; `execute_all` is
    // what `run_profile` uses. Both go through the same decision.
    use caretaker_cargo::runner::CargoRunner;
    use caretaker_verification::gates::advisory::DependencyAdvisoryDriver;
    use caretaker_verification::Driver;

    let dir = fixture();
    let vexhub = dir.path().join(".vex");
    std::fs::create_dir_all(&vexhub).unwrap();
    std::fs::write(
        vexhub.join("a.json"),
        openvex(
            "https://vex.example/statements/a",
            &[(CVE, PRODUCT, "not_affected")],
        ),
    )
    .unwrap();
    std::fs::write(
        vexhub.join("index.json"),
        r#"{"documents":[{"file":"a.json","source_url":"https://vex.example/a.json"}]}"#,
    )
    .unwrap();
    let report = dir.path().join("advisories.json");
    std::fs::write(
        &report,
        r#"[{"package":"demo-crate","version":"1.2.3","advisory":"RUSTSEC-2026-0001","aliases":["CVE-2026-0001"]}]"#,
    )
    .unwrap();
    let driver = DependencyAdvisoryDriver::new(
        Some(report.to_string_lossy().into_owned()),
        Some(vexhub.to_string_lossy().into_owned()),
        vec!["https://vex.example".to_owned()],
    );
    let row = driver
        .execute(&subject(), &CargoRunner::new(Default::default()), dir.path())
        .await
        .unwrap();
    assert_eq!(row.status, EvidenceStatus::Passed);
    assert!(row.summary.contains("1 cleared, 0 standing"), "{}", row.summary);
}

#[tokio::test]
async fn an_untrusted_origin_never_clears_an_advisory_at_decision_time() {
    // Defence in depth: a store built by hand (bypassing the loader's trust check) still
    // cannot clear an advisory - `decide` checks the statement's origin again.
    let mut store = VexStore::new();
    let raw = openvex(
        "https://foreign.example/statements/1",
        &[(CVE, PRODUCT, "not_affected")],
    );
    store.add_document(
        &VexDocument::from_json(&raw, "https://foreign.example/doc.json", "2026-01-01T00:00:00Z").unwrap(),
    );
    let finding = AdvisoryFinding {
        package: "demo-crate".to_owned(),
        version: "1.2.3".to_owned(),
        advisory: ADVISORY.to_owned(),
        aliases: vec![CVE.to_owned()],
        purl: None,
        severity: None,
        title: None,
    };
    let product = finding.product().unwrap();
    let trust = VexTrust::new(&["https://vex.example"]).unwrap();
    let verdict = decide(&finding, &product, &store, &trust);
    assert_eq!(verdict.status, EvidenceStatus::Failed);
    assert_eq!(verdict.trusted, Some(false));
    assert!(
        verdict.summary.contains("untrusted origin"),
        "{}",
        verdict.summary
    );

    // The same statement from a trusted origin does clear it.
    let mut store = VexStore::new();
    store.add_document(
        &VexDocument::from_json(&raw, "https://vex.example/doc.json", "2026-01-01T00:00:00Z").unwrap(),
    );
    assert_eq!(
        decide(&finding, &product, &store, &trust).status,
        EvidenceStatus::Passed
    );

    // With no pinned origin nothing clears, even from the store's own origin.
    let verdict = decide(&finding, &product, &store, &VexTrust::default());
    assert_eq!(verdict.status, EvidenceStatus::Failed);
}

#[tokio::test]
async fn no_feed_configured_with_advisories_never_clears_them() {
    let dir = fixture();
    let vexhub = dir.path().join(".vex");
    std::fs::create_dir_all(&vexhub).unwrap();
    std::fs::write(
        vexhub.join("a.json"),
        openvex(
            "https://vex.example/statements/a",
            &[(CVE, PRODUCT, "not_affected")],
        ),
    )
    .unwrap();
    std::fs::write(
        vexhub.join("index.json"),
        r#"{"documents":[{"file":"a.json","source_url":"https://vex.example/a.json"}]}"#,
    )
    .unwrap();
    let report = dir.path().join("advisories.json");
    std::fs::write(
        &report,
        r#"[{"package":"demo-crate","version":"1.2.3","advisory":"RUSTSEC-2026-0001","aliases":["CVE-2026-0001"]}]"#,
    )
    .unwrap();
    let profile = VerificationProfile {
        id: caretaker_domain::ProfileId::new("vex-no-feed".to_owned()),
        description: "no feed origin".to_owned(),
        commands: vec![ProfileCommand::DependencyAdvisories {
            advisories: Some(report.to_string_lossy().into_owned()),
            vexhub: Some(vexhub.to_string_lossy().into_owned()),
            feeds: Vec::new(),
        }],
    };
    let rows = Verifier::default()
        .run_profile(&subject(), &profile, dir.path())
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, EvidenceStatus::Failed);
    assert!(
        rows[0].summary.contains("no VEX feed origin"),
        "{}",
        rows[0].summary
    );
}

#[test]
fn the_profile_command_round_trips_as_json() {
    let command = ProfileCommand::DependencyAdvisories {
        advisories: Some(".caretaker/advisories.json".to_owned()),
        vexhub: Some(".vex".to_owned()),
        feeds: vec!["https://vex.example".to_owned()],
    };
    let json = serde_json::to_string(&command).unwrap();
    assert!(json.contains("dependency_advisories"), "{json}");
    assert_eq!(serde_json::from_str::<ProfileCommand>(&json).unwrap(), command);
}
