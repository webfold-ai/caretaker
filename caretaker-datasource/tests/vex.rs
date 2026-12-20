//! The VEX store: OpenVEX and CSAF documents parse to the same statements, the product PURL is
//! the identity (a different version never matches), and the local store is deterministic.

use std::path::Path;

use caretaker_datasource::vex::{
    CrawlerConfig, Purl, VexDocument, VexResolution, VexStatus, VexStore, VexTrust,
};

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vex")
}

fn trust() -> VexTrust {
    VexTrust::new(&["https://vex.example"]).unwrap()
}

fn store() -> VexStore {
    VexStore::load_dir(&fixtures(), &trust()).unwrap()
}

fn product(version: &str) -> Purl {
    Purl::cargo("demo-crate", version)
}

#[test]
fn openvex_and_csaf_parse_to_the_same_statement_shape() {
    let raw = std::fs::read_to_string(fixtures().join("openvex-not-affected.json")).unwrap();
    let openvex = VexDocument::from_json(&raw, "https://vex.example/a.json", "2026-01-01T00:00:00Z").unwrap();
    assert_eq!(openvex.statements.len(), 1);
    let statement = &openvex.statements[0];
    assert_eq!(statement.vulnerability, "CVE-2026-0001");
    assert_eq!(statement.status, VexStatus::NotAffected);
    assert_eq!(statement.purl, "pkg:cargo/demo-crate@1.2.3");
    assert_eq!(
        statement.document_id,
        "https://vex.example/demo-crate-not-affected.openvex.json"
    );
    assert_eq!(
        statement.justification.as_deref(),
        Some("vulnerable_code_not_present")
    );
    assert_eq!(statement.document_digest.len(), 64);

    let raw = std::fs::read_to_string(fixtures().join("csaf-fixed.json")).unwrap();
    let csaf = VexDocument::from_json(&raw, "https://vex.example/b.json", "2026-01-01T00:00:00Z").unwrap();
    assert_eq!(csaf.id, "DEMO-VEX-2026-0002");
    assert_eq!(csaf.statements.len(), 1);
    assert_eq!(csaf.statements[0].vulnerability, "CVE-2026-0002");
    assert_eq!(csaf.statements[0].status, VexStatus::Fixed);
    assert_eq!(csaf.statements[0].purl, "pkg:cargo/demo-crate@1.2.3");
}

#[test]
fn the_digest_is_of_the_document_and_stable() {
    let raw = std::fs::read_to_string(fixtures().join("csaf-fixed.json")).unwrap();
    let a = VexDocument::from_json(&raw, "https://vex.example/b.json", "t").unwrap();
    let b = VexDocument::from_json(&raw, "https://elsewhere.example/c.json", "other").unwrap();
    // The digest is content, not provenance.
    assert_eq!(a.digest, b.digest);
    assert_eq!(a.statements[0].document_digest, a.digest);
}

#[test]
fn a_clearing_statement_clears_only_its_own_product() {
    let store = store();
    assert!(matches!(
        store.resolve(&product("1.2.3"), &["CVE-2026-0001"]),
        VexResolution::Cleared(_)
    ));
    // The store's index records the feed, so a statement can be traced to where it came from.
    match store.resolve(&product("1.2.3"), &["CVE-2026-0001"]) {
        VexResolution::Cleared(statement) => {
            assert_eq!(
                statement.source_url,
                "https://vex.example/demo-crate-not-affected.openvex.json"
            );
            assert_eq!(statement.retrieved_at, "2026-01-01T00:00:00Z");
        }
        other => panic!("expected Cleared, got {other:?}"),
    }
    assert!(matches!(
        store.resolve(&product("1.2.3"), &["CVE-2026-0002"]),
        VexResolution::Cleared(_)
    ));
    // The 1.2.2 statement names CVE-2026-0003: it never applies to 1.2.3 ...
    assert_eq!(
        store.resolve(&product("1.2.3"), &["CVE-2026-0003"]),
        VexResolution::None
    );
    // ... and it does apply to 1.2.2, which proves the version is what decided it.
    assert!(matches!(
        store.resolve(&product("1.2.2"), &["CVE-2026-0003"]),
        VexResolution::Cleared(_)
    ));
    // A different crate is a different product.
    assert_eq!(
        store.resolve(&Purl::cargo("other-crate", "1.2.3"), &["CVE-2026-0001"]),
        VexResolution::None
    );
    // An advisory alias is matched, not only the statement's own id.
    assert!(matches!(
        store.resolve(&product("1.2.3"), &["RUSTSEC-2026-0001", "CVE-2026-0001"]),
        VexResolution::Cleared(_)
    ));
}

#[test]
fn a_clearing_statement_does_not_out_vote_an_affected_one() {
    let mut store = VexStore::new();
    for (status, id) in [("not_affected", "doc-a"), ("affected", "doc-b")] {
        let raw = format!(
            r#"{{"@id":"{id}","statements":[{{"vulnerability":{{"name":"CVE-2026-0009"}},"products":[{{"@id":"pkg:cargo/demo-crate@1.2.3"}}],"status":"{status}"}}]}}"#
        );
        store.add_document(&VexDocument::from_json(&raw, "https://vex.example/x.json", "t").unwrap());
    }
    match store.resolve(&product("1.2.3"), &["CVE-2026-0009"]) {
        VexResolution::NotCleared(statement) => assert_eq!(statement.status, VexStatus::Affected),
        other => panic!("expected NotCleared, got {other:?}"),
    }
}

#[test]
fn an_unknown_status_or_a_non_vex_document_is_refused() {
    assert!(VexStatus::parse("exploited").is_err());
    assert!(VexDocument::from_json("{}", "https://vex.example/a.json", "t").is_err());
    assert!(VexDocument::from_json("not json", "https://vex.example/a.json", "t").is_err());
}

#[test]
fn a_missing_store_is_empty_and_a_broken_document_fails_the_load() {
    let missing = VexStore::load_dir(Path::new("/nonexistent/vex"), &trust()).unwrap();
    assert!(missing.is_empty());

    let dir = tempfile::Builder::new().prefix("vex-").tempdir().unwrap();
    std::fs::write(dir.path().join("broken.json"), "{ not a vex document }").unwrap();
    std::fs::write(
        dir.path().join("index.json"),
        r#"{"documents":[{"file":"broken.json","source_url":"https://vex.example/broken.json"}]}"#,
    )
    .unwrap();
    assert!(VexStore::load_dir(dir.path(), &trust()).is_err());
}

#[test]
fn a_document_from_an_untrusted_origin_never_enters_the_store() {
    let dir = tempfile::Builder::new().prefix("vex-").tempdir().unwrap();
    std::fs::write(
        dir.path().join("foreign.json"),
        r#"{"@id":"x","statements":[{"vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":"pkg:cargo/demo-crate@1.2.3"}],"status":"not_affected"}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("index.json"),
        r#"{"documents":[{"file":"foreign.json","source_url":"https://foreign.example/vex.json"}]}"#,
    )
    .unwrap();
    let err = VexStore::load_dir(dir.path(), &trust()).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("foreign.json"), "{message}");
    assert!(message.contains("foreign.example"), "{message}");
}

#[test]
fn an_empty_trust_anchor_trusts_nothing() {
    let trust = VexTrust::default();
    assert!(trust.is_empty());
    let url = url::Url::parse("https://vex.example/a.json").unwrap();
    assert!(!trust.allows(&url));
    assert!(trust.check(&url).is_err());
}

#[test]
fn the_crawler_config_reads_the_purls_and_the_feed_origins() {
    let config = CrawlerConfig::load(&fixtures().join("crawler.yaml")).unwrap();
    assert_eq!(config.products().unwrap(), vec![product("1.2.3")]);
    assert_eq!(config.feeds, vec!["https://vex.example".to_owned()]);
}
