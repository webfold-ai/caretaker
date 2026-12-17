//! The sample round trip (the fourth thing T3's done-means asks for), on a fixture repository inside
//! caretaker's own test tree: pull request → check → merge → sign → apply → receipt → read back, one step
//! receipt per stage, with the digests. The receipts are printed; run with `--nocapture` to keep them.
//!
//! The negative controls live in the crate's unit tests (`src/apply.rs`), where CI's `--lib` run executes
//! them; this is the positive path, end to end.

#[path = "common/fixture.rs"]
mod fixture;

use caretaker_domain::harness_policy::{artefact_digest, ReceiptOutcome, ReviewBasis, StepStatus};
use caretaker_harness_policy::{apply, check, load, show, sign};

use fixture::{Fixture, POLICY};

#[test]
fn the_sample_round_trip_on_a_fixture_repository() {
    let fx = Fixture::new();
    let base = artefact_digest(fx.artefact().as_bytes());
    let mut stages: Vec<(String, String, String, String)> = Vec::new();
    fn record(
        stages: &mut Vec<(String, String, String, String)>,
        stage: &str,
        status: &str,
        digest: String,
        detail: String,
    ) {
        stages.push((stage.to_owned(), status.to_owned(), digest, detail));
    }

    // 1. A pull request: a branch with one commit that changes the artefact.
    fx.git(&["checkout", "-q", "-b", "change-1"]);
    let proposed = fx.changed(1);
    fx.write_artefact(&proposed);
    fx.git(&["add", POLICY]);
    fx.git(&[
        "commit",
        "-q",
        "-m",
        "feat(policy): move the measured date (sample round trip)",
    ]);
    let head = fx.head();
    let proposed_digest = artefact_digest(proposed.as_bytes());
    record(
        &mut stages,
        "pull-request",
        "ok",
        head.to_string(),
        format!("branch change-1 at {head}; artefact {proposed_digest}"),
    );
    assert_ne!(proposed_digest, base);

    // 2. The check, on the pull request's bytes.
    let report = check::check(&proposed, POLICY);
    assert!(report.ok, "{:#?}", report.findings);
    record(
        &mut stages,
        "check",
        "ok",
        proposed_digest.to_string(),
        format!(
            "{} checks ran, {} findings",
            report.checks.len(),
            report.findings.len()
        ),
    );

    // 3. The merge: a merge commit on main.
    fx.git(&["checkout", "-q", "main"]);
    fx.git(&[
        "merge",
        "--no-ff",
        "-q",
        "-m",
        "Merge pull request #1 from someone/change-1",
        "change-1",
    ]);
    let merge = fx.head();
    record(
        &mut stages,
        "merge",
        "ok",
        merge.to_string(),
        "a merge commit of pull request #1".to_owned(),
    );

    // 4. The sign.
    let signed = sign(&fx.paths, &fx.actor, &fx.signer, &fx.forge_head()).unwrap();
    assert_eq!(signed.outcome, ReceiptOutcome::Signed);
    assert_eq!(
        signed.review.as_ref().map(|r| r.basis),
        Some(ReviewBasis::PullRequestApproval)
    );
    assert_eq!(signed.policy_digest.as_ref(), Some(&proposed_digest));
    record(
        &mut stages,
        "sign",
        "ok",
        signed.record_digest.clone().unwrap().to_string(),
        format!("key {}", signed.signing_key_id.as_deref().unwrap_or("-")),
    );

    // 5. The apply.
    let applied = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted, &fx.forge_head()).unwrap();
    assert_eq!(applied.outcome, ReceiptOutcome::Applied);
    assert_eq!(applied.policy_digest, Some(proposed_digest.clone()));
    record(
        &mut stages,
        "apply",
        "ok",
        applied.record_digest.clone().unwrap().to_string(),
        format!("policy {proposed_digest}"),
    );

    // 6. The receipt: every stage a step, every step a status.
    assert!(
        applied.steps.iter().all(|s| s.status == StepStatus::Ok),
        "{:?}",
        applied.steps
    );
    record(
        &mut stages,
        "receipt",
        "ok",
        applied.receipt_id.to_string(),
        format!(
            "{} steps: {}",
            applied.steps.len(),
            applied
                .steps
                .iter()
                .map(|s| s.stage.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );

    // 7. The read back: the chain, and the document by digest.
    let shown = show(&fx.paths, &applied.receipt_id, &fx.trusted).unwrap();
    assert!(shown.ok, "{:?}", shown.defects);
    let loaded = load(&fx.paths, &proposed_digest, &fx.trusted).unwrap();
    assert_eq!(loaded.policy_digest, proposed_digest);
    record(
        &mut stages,
        "read-back",
        "ok",
        loaded.record_digest.to_string(),
        format!(
            "chain of {} links verified; {proposed_digest} in force since {}",
            shown.chain.links.len(),
            loaded.applied_at
        ),
    );

    for (stage, status, digest, detail) in &stages {
        println!("stage {stage:<13} {status:<6} {digest}  {detail}");
    }
    println!("{}", serde_json::to_string_pretty(&applied).unwrap());
    println!("{}", serde_json::to_string_pretty(&shown.chain).unwrap());
}
