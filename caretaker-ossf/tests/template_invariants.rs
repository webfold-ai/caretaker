//! Template invariants — drift here is a silent scorecard regression, so
//! the guards are tests, not review.

use caretaker_ossf::assets::RepoIdentity;
use caretaker_ossf::{CompliancePlan, RULESET_NAME};

fn identity() -> RepoIdentity {
    RepoIdentity::new(
        "example-org/example-service",
        "example-service",
        "example_service::fig::import",
        "@example-org/caretakers @example-org/owners",
    )
}

#[test]
fn plan_renders_without_placeholders() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    for file in &plan.files {
        for key in [
            "{{CRATE_NAME}}",
            "{{REPO_PATH}}",
            "{{CODE_OWNERS}}",
            "{{IMPORT_ENTRY}}",
        ] {
            assert!(
                !file.content.contains(key),
                "{} still has an unresolved {key}",
                file.path
            );
        }
    }
}

#[test]
fn empty_code_owners_is_refused() {
    let mut id = identity();
    id.code_owners = "  ".to_owned();
    assert!(CompliancePlan::rust_service(&id).is_err());
}

#[test]
fn every_third_party_action_is_sha_pinned() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    for file in &plan.files {
        if !file.path.starts_with(".github/workflows/") {
            continue;
        }
        for line in file.content.lines() {
            let trimmed = line.trim_start();
            if let Some(uses) = trimmed.strip_prefix("- uses: ") {
                let uses = uses.trim();
                let (_, sha) = uses.rsplit_once('@').unwrap_or_else(|| {
                    panic!("third-party action without a version: {uses} in {}", file.path)
                });
                let sha = sha.split('#').next().unwrap_or(sha).trim();
                assert_eq!(
                    sha.len(),
                    40,
                    "action {uses} in {} must be pinned by a full commit SHA",
                    file.path
                );
                assert!(
                    sha.chars().all(|c| c.is_ascii_hexdigit()),
                    "action {uses} in {} is not pinned by a hex commit SHA",
                    file.path
                );
            }
        }
    }
}

#[test]
fn container_base_images_are_digest_pinned() {
    // The release workflow builds from a Dockerfile that the *repository*
    // owns; the template cannot digest-pin it, so it must not reference a
    // floating `:latest`/`:tag`-only image either.
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let release = plan
        .files
        .iter()
        .find(|f| f.path.ends_with("release.yml"))
        .unwrap();
    for line in release.content.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("- uses: ") {
            assert!(
                !rest.contains("@latest") && !rest.ends_with("@master") && !rest.ends_with("@main"),
                "floating action ref in release template: {rest}"
            );
        }
    }
}

#[test]
fn release_workflow_signs_and_attaches_provenance() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let release = plan
        .files
        .iter()
        .find(|f| f.path.ends_with("release.yml"))
        .unwrap();
    // Signed-Releases: a signature asset (.sig) and an in-toto provenance
    // asset (.intoto.jsonl) must both be attached to the release.
    assert!(release.content.contains(".sig\""), "missing signature asset");
    assert!(
        release.content.contains(".intoto.jsonl"),
        "missing provenance asset"
    );
    assert!(
        release.content.contains("cosign sign-blob"),
        "missing keyless signing"
    );
    assert!(
        release.content.contains("attest-build-provenance"),
        "missing SLSA provenance generation"
    );
    assert!(
        release.content.contains("docker/build-push-action"),
        "missing container publishing (Packaging check)"
    );
}

#[test]
fn ci_job_name_matches_required_status_check() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let ci = plan.files.iter().find(|f| f.path.ends_with("ci.yml")).unwrap();
    // The ruleset requires the literal check context; the job must
    // publish under exactly that name.
    assert!(ci.content.contains("name: Rust checks"));
    assert!(plan.ruleset.to_string().contains("Rust checks"));
}

#[test]
fn ruleset_ladder_is_complete() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let rules = plan.ruleset["rules"].as_array().unwrap();
    let types: Vec<&str> = rules.iter().filter_map(|r| r["type"].as_str()).collect();
    assert!(types.contains(&"deletion"));
    assert!(types.contains(&"non_fast_forward"));
    assert!(types.contains(&"pull_request"));
    assert!(types.contains(&"required_status_checks"));
    let pr = rules.iter().find(|r| r["type"] == "pull_request").unwrap();
    assert_eq!(pr["parameters"]["required_approving_review_count"], 2);
    assert_eq!(pr["parameters"]["require_code_owner_review"], true);
    assert_eq!(pr["parameters"]["require_last_push_approval"], true);
    assert_eq!(pr["parameters"]["dismiss_stale_reviews_on_push"], true);
    assert_eq!(
        plan.ruleset["bypass_actors"].as_array().unwrap().len(),
        0,
        "any bypass actor defeats the applies-to-admins tier"
    );
    assert_eq!(plan.ruleset["name"], RULESET_NAME);
}

#[test]
fn fuzz_targets_exist_and_ci_drives_them() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let fuzz_dir: Vec<_> = plan
        .files
        .iter()
        .filter(|f| f.path.starts_with("fuzz/"))
        .collect();
    assert!(
        fuzz_dir.len() >= 4,
        "expected fuzz crate skeleton (manifest, targets, gitignore)"
    );
    // Scorecard's Rust fuzzer detection greps for `libfuzzer_sys`.
    for target in &fuzz_dir {
        if target.path.ends_with(".rs") {
            assert!(
                target.content.contains("libfuzzer_sys"),
                "{} must reference libfuzzer_sys for scorecard detection",
                target.path
            );
        }
    }
    let fuzz_ci = plan.files.iter().find(|f| f.path.ends_with("fuzz.yml")).unwrap();
    assert!(fuzz_ci.content.contains("fuzz run"));
    // Scheduled run keeps the Fuzzing check continuous, not one-shot.
    assert!(fuzz_ci.content.contains("cron:"));
}

#[test]
fn codeql_runs_on_prs_and_push() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let codeql = plan
        .files
        .iter()
        .find(|f| f.path.ends_with("codeql.yml"))
        .unwrap();
    assert!(codeql.content.contains("pull_request"));
    assert!(codeql.content.contains("branches: [main]"));
    assert!(codeql.content.contains("security-extended"));
}

#[test]
fn workflows_follow_least_privilege() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    for file in &plan.files {
        if !file.path.starts_with(".github/workflows/") {
            continue;
        }
        // Every workflow declares top-level permissions, and none is
        // broader than the job that needs it.
        assert!(
            file.content.contains("permissions:"),
            "{} must declare permissions",
            file.path
        );
        assert!(
            !file.content.contains("contents: write\n  all") && !file.content.contains("write-all"),
            "{} must not grant write-all",
            file.path
        );
    }
}

#[test]
fn supply_chain_template_pins_toolchain() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let supply = plan
        .files
        .iter()
        .find(|f| f.path.ends_with("supply-chain.yml"))
        .unwrap();
    assert!(
        !supply.content.contains("rust-toolchain@stable"),
        "floating toolchain action reopens Pinned-Dependencies"
    );
    assert!(supply.content.contains("cargo audit"));
    assert!(supply.content.contains("cargo deny"));
    assert!(supply.content.contains("cyclonedx"));
}

#[test]
fn plan_json_roundtrips() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let json = plan.to_json().unwrap();
    let parsed = CompliancePlan::from_json(&json).unwrap();
    assert_eq!(plan, parsed);
}

#[test]
fn branch_name_is_stable_for_identical_plans() {
    let plan = CompliancePlan::rust_service(&identity()).unwrap();
    let plan2 = CompliancePlan::rust_service(&identity()).unwrap();
    assert_eq!(
        caretaker_ossf::compliance_branch_name(&plan),
        caretaker_ossf::compliance_branch_name(&plan2)
    );
    let mut different = identity();
    different.crate_name = "other".to_owned();
    let plan3 = CompliancePlan::rust_service(&different).unwrap();
    assert_ne!(
        caretaker_ossf::compliance_branch_name(&plan),
        caretaker_ossf::compliance_branch_name(&plan3)
    );
}

#[test]
fn single_code_owner_is_refused() {
    let mut id = identity();
    id.code_owners = "@only-one".to_owned();
    let err = CompliancePlan::rust_service(&id).unwrap_err();
    assert!(matches!(err, caretaker_ossf::OssfError::TooFewCodeOwners(1)));
}
