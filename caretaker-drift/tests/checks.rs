//! One test per finding code. Each builds a minimal repository that is clean,
//! then introduces exactly one defect, so a failure names the check rather than
//! "the audit is broken".

use caretaker_drift::{audit, check_metadata, load_allow, DriftConfig, Severity};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(p, body).unwrap();
}

/// A repository that passes every check.
fn clean(name: &str) -> (TempDir, DriftConfig) {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "README.md", &format!("# {name}\n\nWhat it is.\n"));
    write(dir.path(), "LICENSE", "Apache-2.0\n");
    write(dir.path(), "SECURITY.md", "# Security policy\n");
    write(
        dir.path(),
        "Cargo.toml",
        &format!("[package]\nname = \"{name}\"\n"),
    );
    (dir, DriftConfig::new(name, "webfold-ai"))
}

fn codes(findings: &[caretaker_drift::Finding]) -> Vec<&'static str> {
    findings.iter().map(|f| f.code).collect()
}

#[test]
fn a_clean_repository_reports_nothing() {
    let (dir, cfg) = clean("statfold");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "a clean repository must produce no findings, got {findings:#?}"
    );
}

#[test]
fn drift001_retired_name() {
    let (dir, cfg) = clean("statfold");
    write(dir.path(), "src/lib.rs", "use hashtrinity::Table;\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT001"]);
    assert_eq!(findings[0].path, "src/lib.rs");
    assert_eq!(findings[0].line, Some(1));
    assert!(findings[0].detail.contains("hashtrinity"));
}

#[test]
fn drift001_distinguishes_amazon_credentials_from_retired_crate_references() {
    let (dir, cfg) = clean("statfold");
    let rules = "third_party/conduit-redact/src/vendor_rules.rs";
    write(
        dir.path(),
        rules,
        "aws-amazon-bedrock-api-key-long-lived\nbedrock-api-key-\nbedrock-api-key- use bedrock::Client;\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT001"]);
    assert_eq!(findings[0].line, Some(3));
    write(dir.path(), "src/lib.rs", "bedrock-api-key-\n");
    assert_eq!(audit(dir.path(), &cfg).unwrap().len(), 2);
}

#[test]
fn drift001_is_skipped_for_an_allowlisted_file() {
    let (dir, cfg) = clean("statfold");
    write(dir.path(), "docs/MIGRATION.md", "we moved off bedrock in 2026\n");
    write(
        dir.path(),
        "drift-allow.txt",
        "# historical note\ndocs/MIGRATION.md\n",
    );
    let mut cfg = cfg;
    cfg.allow = load_allow(dir.path()).unwrap();
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "an allowlisted file must be skipped: {findings:#?}"
    );
}

#[test]
fn drift001_does_not_scan_build_output() {
    let (dir, cfg) = clean("statfold");
    write(dir.path(), "target/debug/generated.rs", "hashtrinity\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(findings.is_empty(), "target/ must not be walked: {findings:#?}");
}

#[test]
fn drift002_readme_title_is_not_the_repository_name() {
    let (dir, mut cfg) = clean("talon");
    write(dir.path(), "README.md", "# wrong-title\n\nWhat it is.\n");
    cfg.repo_name = "talon".into();
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT002"]);
    assert!(
        findings[0].detail.contains("wrong-title"),
        "{:?}",
        findings[0].detail
    );
}

#[test]
fn drift002_accepts_a_subtitle_after_an_em_dash() {
    let (dir, cfg) = clean("verdict");
    write(dir.path(), "README.md", "# verdict — tim\n\nWhat it is.\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(findings.is_empty(), "the subject is verdict: {findings:#?}");
}

#[test]
fn drift003_badge_points_at_another_org() {
    let (dir, cfg) = clean("talon");
    write(
        dir.path(),
        "README.md",
        "# talon\n\n[![CI](https://github.com/Ptyktos/talon/actions/workflows/ci.yml/badge.svg)](x)\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT003"]);
    assert!(
        findings[0].detail.contains("Ptyktos/talon"),
        "{:?}",
        findings[0].detail
    );
}

#[test]
fn drift003_badge_for_this_repository_passes() {
    let (dir, cfg) = clean("talon");
    write(
        dir.path(),
        "README.md",
        "# talon\n\n[![CI](https://github.com/webfold-ai/talon/actions/workflows/ci.yml/badge.svg)](x)\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(findings.is_empty(), "{findings:#?}");
}

#[test]
fn drift004_vendored_crate_that_has_its_own_repository() {
    let (dir, cfg) = clean("autofold");
    write(
        dir.path(),
        "guardfold/Cargo.toml",
        "[package]\nname = \"guardfold\"\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT004"]);
    assert!(findings[0].detail.contains("guardfold"));
}

#[test]
fn drift004_the_root_package_is_not_a_vendored_copy() {
    let (dir, cfg) = clean("guardfold");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "the root package is the crate: {findings:#?}"
    );
}

#[test]
fn drift005_path_dependency_outside_the_checkout() {
    let (dir, cfg) = clean("webfold-coding-agent");
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"webfold-coding-agent\"\n\n[dependencies]\ncaretaker-emit = { path = \"../caretaker-emit\" }\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT005"]);
    assert!(findings[0].detail.contains("../caretaker-emit"));
}

#[test]
fn drift005_a_path_inside_the_workspace_is_fine() {
    let (dir, cfg) = clean("webfold");
    write(
        dir.path(),
        "crates/computer-gateway/Cargo.toml",
        "[package]\nname = \"computer-gateway\"\n\n[dependencies]\ncomputer-session = { path = \"../computer-session\" }\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "one workspace, path is correct here: {findings:#?}"
    );
}

#[test]
fn drift006_scratch_file_at_the_root() {
    let (dir, cfg) = clean("iotadb");
    write(dir.path(), "REPORT_G14.md", "# internal\n");
    write(dir.path(), "run-build-q1.sh", "cargo build\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT006", "DRIFT006"]);
    assert_eq!(findings[0].severity, Severity::Warn);
}

#[test]
fn drift006_ci_workflow_outside_github() {
    let (dir, cfg) = clean("caretaker");
    write(
        dir.path(),
        "codspeed.yml",
        "jobs:\n  bench:\n    runs-on: ubuntu-latest\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT006"]);
}

#[test]
fn drift007_missing_license_and_security_policy() {
    let (dir, mut cfg) = clean("statfold");
    fs::remove_file(dir.path().join("LICENSE")).unwrap();
    fs::remove_file(dir.path().join("SECURITY.md")).unwrap();
    cfg.repo_name = "statfold".into();
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT007", "DRIFT007"]);
    let errors: Vec<_> = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .collect();
    assert_eq!(
        errors.len(),
        1,
        "a missing LICENSE is an error, a missing SECURITY.md a warning"
    );
}

#[test]
fn an_empty_repository_name_is_refused_rather_than_passing_vacuously() {
    let (dir, _) = clean("statfold");
    let cfg = DriftConfig::new("", "webfold-ai");
    assert!(audit(dir.path(), &cfg).is_err());
}

#[test]
fn drift008_description_and_topics() {
    assert_eq!(check_metadata(None, &[], "iotadb").len(), 2);
    assert_eq!(
        check_metadata(Some("IotaDB"), &["rust".into()], "iotadb").len(),
        1
    );
    assert_eq!(
        check_metadata(
            Some("A Rust-native data store engine with five faces."),
            &["rust".into()],
            "iotadb"
        )
        .len(),
        0
    );
    assert_eq!(
        check_metadata(Some("Short."), &["rust".into()], "iotadb")[0].severity,
        Severity::Warn
    );
}

#[test]
fn drift001_is_case_sensitive_so_the_aws_product_is_not_drift() {
    let (dir, cfg) = clean("ptyktos-qa");
    write(
        dir.path(),
        "src/gateway.rs",
        "//! Speaks OpenAI, Anthropic and Amazon Bedrock.\npub struct BedrockConverseRequest {}\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "Amazon Bedrock is a product, not our retired crate: {findings:#?}"
    );
}

#[test]
fn drift001_still_catches_the_lower_case_crate_path() {
    let (dir, cfg) = clean("webfold");
    write(dir.path(), "src/x.rs", "use bedrock::Client;\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT001"]);
}

#[test]
fn drift001_can_be_suppressed_on_the_line_itself() {
    let (dir, cfg) = clean("webfold");
    write(
        dir.path(),
        "src/x.rs",
        "// One apeiron for the graph: apeiron::map::hashtrinity::Table is the map. drift-allow: DRIFT001\n",
    );
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "a live module path may be exempted inline: {findings:#?}"
    );
}

#[test]
fn drift004_the_repositorys_own_crate_in_a_subdirectory_is_not_a_copy() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "README.md", "# caretaker\n");
    write(dir.path(), "LICENSE", "Apache-2.0\n");
    write(dir.path(), "SECURITY.md", "# Security policy\n");
    write(
        dir.path(),
        "caretaker/Cargo.toml",
        "[package]\nname = \"caretaker\"\n",
    );
    let cfg = DriftConfig::new("caretaker", "webfold-ai");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "the repo's own crate is not a vendored copy: {findings:#?}"
    );
}

#[test]
fn drift007_accepts_the_policy_in_its_documented_home() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "README.md", "# caretaker\n");
    write(dir.path(), "LICENSE", "Apache-2.0\n");
    write(dir.path(), "docs/security-policy.md", "# Security\n");
    let cfg = DriftConfig::new("caretaker", "webfold-ai");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "docs/security-policy.md is a policy: {findings:#?}"
    );
}

#[test]
fn drift004_can_be_exempted_in_writing() {
    let (dir, mut cfg) = clean("webfold");
    write(
        dir.path(),
        "third_party/transport/Cargo.toml",
        "[package]\nname = \"transport\"\n",
    );
    cfg.allow.insert("third_party/transport/Cargo.toml".into());
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(
        findings.is_empty(),
        "a written exemption suppresses the vendored-copy finding: {findings:#?}"
    );
}

#[test]
fn drift001_a_live_name_is_not_flagged_and_a_retired_one_is_with_its_successor() {
    // `iotadb` is a live repository: naming it is not drift.
    let (dir, cfg) = clean("caretaker");
    write(dir.path(), "src/a.rs", "use iotadb::Client;\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert!(findings.is_empty(), "iotadb is live, not retired: {findings:#?}");

    // `webtrainer` is retired; the finding says what replaced it.
    write(dir.path(), "src/b.rs", "use webtrainer::Trainer;\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    assert_eq!(codes(&findings), vec!["DRIFT001"]);
    assert_eq!(findings[0].path, "src/b.rs");
    assert!(
        findings[0].detail.contains("webtrainer"),
        "{}",
        findings[0].detail
    );
    assert!(
        findings[0].detail.contains("omnigenous"),
        "{}",
        findings[0].detail
    );

    // A name with no successor still reports without one.
    write(dir.path(), "src/c.rs", "use hashtrinity::Table;\n");
    let findings = audit(dir.path(), &cfg).unwrap();
    let c = findings.iter().find(|f| f.path == "src/c.rs").unwrap();
    assert!(!c.detail.contains("(now"), "{}", c.detail);
}
