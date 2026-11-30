//! End to end: ingest the real `webfold-qa` report, persist the run and the
//! baseline candidates, let a human decide, re-evaluate, promote on merge.

use std::collections::BTreeMap;

use chrono::{NaiveDate, TimeZone, Utc};

use caretaker_domain::{
    BaselineDecision, BaselineStatus, BranchName, ChangeId, Digest, EvaluationSubject, GitSha, HumanId,
    PatchId, QaKind, QaRepository, QaVerdict, RepositoryId,
};
use caretaker_verification::qa::{
    run_qa_check, AcquisitionMode, BaselineDecisions, ProducerAllowlist, QaCheckConfig, QaCheckContext,
    QaGatePolicy, ReportFormat, SuppressionSet,
};

struct Fx<'a> {
    subject: &'a EvaluationSubject,
    change: &'a ChangeId,
    branch: &'a BranchName,
    workdir: &'a std::path::Path,
    allow: &'a ProducerAllowlist,
    env: &'a BTreeMap<String, String>,
    policy: &'a QaGatePolicy,
    supp: &'a SuppressionSet,
    now: chrono::DateTime<Utc>,
}

impl<'a> Fx<'a> {
    fn ctx<'b>(&'b self, dec: &'b BaselineDecisions) -> QaCheckContext<'b> {
        QaCheckContext {
            subject: self.subject,
            change_id: Some(self.change),
            branch: self.branch,
            workdir: self.workdir,
            allowlist: self.allow,
            env: self.env,
            policy: self.policy,
            suppressions: self.supp,
            decisions: dec,
            today: NaiveDate::from_ymd_opt(2026, 10, 9).unwrap(),
            now: self.now,
        }
    }
}

fn cfg(kind: QaKind) -> QaCheckConfig {
    QaCheckConfig {
        kind,
        mode: AcquisitionMode::Ingest,
        report: "report.json".into(),
        format: ReportFormat::Auto,
        manifest: Some("manifest.json".into()),
        executable: None,
        args: vec![],
        timeout_secs: None,
        env: vec![],
        ok_exit_codes: None,
        report_url: Some("https://ci.example/run/9/report.html".into()),
        producer_version: None,
    }
}

#[tokio::test]
async fn ingest_persist_human_accept_reevaluate_promote() {
    let dir = tempfile::tempdir().unwrap();
    for f in ["report.json", "manifest.json"] {
        std::fs::copy(format!("tests/fixtures/webfold-qa/{f}"), dir.path().join(f)).unwrap();
    }
    let repo = RepositoryId::from_stable_key("github/acme/web");
    let change = ChangeId::from_stable_key("tenant|github/acme/web|42");
    let subject = EvaluationSubject {
        repository_id: repo.clone(),
        head_sha: GitSha::new("abcdef0"),
        base_sha: GitSha::new("1234567"),
        patch_id: PatchId::generate(),
        policy_digest: Digest::sha256_hex("p"),
        profile_digest: Digest::sha256_hex("q"),
        environment: None,
    };
    let branch = BranchName::new("feat/x");
    let allow = ProducerAllowlist::new();
    let env = BTreeMap::new();
    let policy = QaGatePolicy::default();
    let supp = SuppressionSet::default();
    let now = Utc.with_ymd_and_hms(2026, 10, 9, 12, 0, 0).unwrap();

    let fx = Fx {
        subject: &subject,
        change: &change,
        branch: &branch,
        workdir: dir.path(),
        allow: &allow,
        env: &env,
        policy: &policy,
        supp: &supp,
        now,
    };

    // 1. first evaluation: one changed target, nobody decided -> Failed, one pending candidate.
    let store = QaRepository::in_memory();
    let none = BaselineDecisions::new();
    let first = run_qa_check(&cfg(QaKind::VisualRegression), &fx.ctx(&none))
        .await
        .unwrap();
    assert_eq!(first.run.verdict, QaVerdict::Failed);
    assert_eq!(first.run.verdict.native_state(), "failure");
    store.record_run(&first.run).unwrap();
    store.record_visual(&first.visual_records).unwrap();
    store.record_candidates(&first.candidates).unwrap();
    assert_eq!(store.pending_for_change(&change).unwrap().len(), 1);

    // 2. an agent proposes: recorded, but the verdict does not move.
    let cand = &first.candidates[0];
    store
        .propose_baseline(
            &cand.id,
            caretaker_domain::authorize::Principal::AgentProposer,
            now,
            Some("intended"),
        )
        .unwrap();
    let mut decisions = BaselineDecisions::new();
    for b in store.baselines_for_change(&change).unwrap() {
        decisions.insert(&b.target, b.content.as_str(), b.status);
    }
    let proposed = run_qa_check(&cfg(QaKind::VisualRegression), &fx.ctx(&decisions))
        .await
        .unwrap();
    assert_eq!(
        proposed.run.verdict,
        QaVerdict::Failed,
        "an agent proposal is not a decision"
    );

    // 3. a human accepts: re-evaluation of the same report/policy passes (same run id, new verdict).
    store
        .decide_baseline(
            &cand.id,
            BaselineDecision::Accept,
            HumanId::new("alice").unwrap(),
            now,
            Some("intended redesign"),
        )
        .unwrap();
    let mut decisions = BaselineDecisions::new();
    for b in store.baselines_for_change(&change).unwrap() {
        decisions.insert(&b.target, b.content.as_str(), b.status);
    }
    assert_eq!(
        decisions.get(&cand.target, cand.content.as_str()),
        Some(BaselineStatus::Accepted)
    );
    let second = run_qa_check(&cfg(QaKind::VisualRegression), &fx.ctx(&decisions))
        .await
        .unwrap();
    assert_eq!(second.run.verdict, QaVerdict::Passed);
    assert_eq!(second.run.id, first.run.id);
    store.record_run(&second.run).unwrap();
    assert_eq!(
        store.get_run(&first.run.id).unwrap().unwrap().verdict,
        QaVerdict::Passed
    );

    // 4. the a11y finding in the same report gates independently of visual baselines.
    let a11y = run_qa_check(&cfg(QaKind::AccessibilityAudit), &fx.ctx(&decisions))
        .await
        .unwrap();
    assert_eq!(a11y.run.verdict, QaVerdict::Failed);
    store.record_run(&a11y.run).unwrap();
    store
        .record_a11y_findings(&a11y.run.id, &a11y.evaluation.a11y)
        .unwrap();
    assert_eq!(store.a11y_for_run(&a11y.run.id).unwrap().len(), 1);

    // 5. merge: the accepted baseline is promoted to the default branch.
    let main = BranchName::new("main");
    let promoted = store
        .promote_accepted(&change, &main, now, Some(&GitSha::new("aaa1111")))
        .unwrap();
    assert_eq!(promoted.len(), 1);
    let current = store
        .current_baseline(&repo, &main, &cand.target)
        .unwrap()
        .unwrap();
    assert_eq!(current.content, cand.content);
    assert_eq!(current.decided_by, Some(HumanId::new("alice").unwrap()));

    // 6. a later PR is compared against the baseline in effect at *its* merge-base: with the
    // promoted commit in effect the expected hash is the accepted one; a producer that used
    // the pre-redesign baseline is flagged as drifted (Errored), not trusted.
    let in_effect = store.baselines_as_of(&repo, &main, |_| true).unwrap();
    assert_eq!(in_effect.len(), 1);
    let mut later = BaselineDecisions::new();
    later.set_expected_baseline(&in_effect[0].target, in_effect[0].content.as_str());
    let drifted = run_qa_check(&cfg(QaKind::VisualRegression), &fx.ctx(&later))
        .await
        .unwrap();
    assert_eq!(drifted.run.verdict, QaVerdict::Errored);
    assert!(drifted
        .evaluation
        .reasons
        .iter()
        .any(|r| r.contains("merge-base")));
}
