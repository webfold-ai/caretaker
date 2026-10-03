//! Tier policy, fleet reporting, and evidence-contract tests.

use caretaker_ossf::assets::RepoIdentity;
use caretaker_ossf::{CompliancePlan, SsdlcTier};

fn identity() -> RepoIdentity {
    RepoIdentity::new(
        "example-org/example-service",
        "example-service",
        "example_service::fig::import",
        "@example-org/caretakers @example-org/owners",
    )
}

#[test]
fn tier0_keeps_two_reviews() {
    let mut plan = CompliancePlan::rust_service(&identity()).unwrap();
    plan.apply_tier(SsdlcTier::Tier0);
    assert_eq!(plan.ruleset_name, "default branch protection (OpenSSF)");
    let pr = plan.ruleset["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .unwrap()
        .clone();
    assert_eq!(pr["parameters"]["required_approving_review_count"], 2);
    // Tier-0 keeps the two-eyes rule: scheduled jobs stay.
    assert!(plan.files.iter().any(|f| f.content.contains("cron:")));
    assert_eq!(SsdlcTier::Tier0.profile_name(), "ossf-full");
}

#[test]
fn tier3_drops_one_review_and_cron() {
    let mut plan = CompliancePlan::rust_service(&identity()).unwrap();
    plan.apply_tier(SsdlcTier::Tier3);
    let pr = plan.ruleset["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .unwrap()
        .clone();
    assert_eq!(pr["parameters"]["required_approving_review_count"], 1);
    assert!(
        !plan.files.iter().any(|f| f.content.contains("cron:")),
        "tier-3 must not schedule nightly fuzz minutes"
    );
    // All other rules survive the schedule strip.
    let types: Vec<&str> = plan.ruleset["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["type"].as_str())
        .collect();
    assert!(types.contains(&"required_status_checks"));
    assert!(types.contains(&"deletion"));
}

#[test]
fn tier2_keeps_schedules_but_one_review() {
    let mut plan = CompliancePlan::rust_service(&identity()).unwrap();
    plan.apply_tier(SsdlcTier::Tier2);
    assert!(plan.files.iter().any(|f| f.content.contains("cron:")));
    let pr = plan.ruleset["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .unwrap()
        .clone();
    assert_eq!(pr["parameters"]["required_approving_review_count"], 1);
}

#[test]
fn tier_profile_names() {
    assert_eq!(SsdlcTier::Tier1.profile_name(), "ossf-full");
    assert_eq!(SsdlcTier::Tier2.profile_name(), "ossf-core");
    assert_eq!(SsdlcTier::Tier3.profile_name(), "ossf-core");
}

#[test]
fn evidence_event_carries_no_secret_material() {
    use caretaker_evidence::EvidenceEvent;
    use caretaker_ossf::evidence::from_apply;

    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let summary = caretaker_ossf::AppliedSummary {
        files_written: vec![".github/workflows/ci.yml".to_owned()],
        files_unchanged: vec![".github/dependabot.yml".to_owned()],
        branch: Some("caretaker/ossf-scorecard-abcd".to_owned()),
        change_url: Some("https://github.com/x/y/pull/1".to_owned()),
        ruleset_upserted: true,
    };
    let event = from_apply("github", "x/y", "ossf-full", &summary, &plan);
    let evidence = EvidenceEvent::OssfCompliance(event);
    assert_eq!(evidence.kind_label(), "ossf_compliance");
    let json = serde_json::to_string(&evidence).unwrap();
    // The evidence contract: paths + decisions only. No template
    // content, no tokens, no owner handles beyond the repo path.
    assert!(!json.contains("actions/checkout"));
    assert!(!json.contains("Bearer"));
    assert!(json.contains(".github/workflows/ci.yml"));
}

#[test]
fn report_markdown_renders() {
    use caretaker_ossf::{FileState, FleetReport, RepoCompliance, RulesetState};
    let report = FleetReport {
        measured_at: "2026-09-28T00:00:00Z".to_owned(),
        repos: vec![RepoCompliance {
            repository: "acme/widget".to_owned(),
            files: vec![
                (".github/workflows/ci.yml".to_owned(), FileState::Compliant),
                (".github/CODEOWNERS".to_owned(), FileState::Missing),
            ],
            ruleset: Some(RulesetState::Drifted),
            scorecard: None,
        }],
    };
    let md = report.to_markdown();
    assert!(md.contains("acme/widget"));
    assert!(md.contains("1/2"));
    assert!(md.contains("drifted"));
}
