//! Running one QA check end to end: acquire a report (ingest a CI-produced
//! file, or run an allowlisted producer), normalise it, evaluate it against
//! policy, and produce the records to persist and publish.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;
use tracing::{instrument, warn};

use caretaker_domain::evidence::{
    ArtifactRef, Conclusion, Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity,
};
use caretaker_domain::{
    BaselineRecord, BaselineStatus, BranchName, ChangeId, Digest, EvaluationSubject, EvidenceId, ProfileId,
    QaKind, QaRun, QaRunReport, QaVerdict, QaVisualRecord, VisualStatus,
};

use super::gate::{evaluate, BaselineDecisions, QaEvaluation, QaGatePolicy, SuppressionSet, VisualOutcome};
use super::ingest::{parse_report, IngestError, IngestOptions, ManifestIndex, ReportFormat};
use super::producer::{
    read_report_file, resolve_in_workdir, run_producer, ExecutableId, ProducerAllowlist, ProducerError,
    ProducerRequest, DEFAULT_OUTPUT_CAP, DEFAULT_TIMEOUT,
};

#[derive(Debug, Error)]
pub enum QaError {
    #[error("invalid QA check configuration: {0}")]
    Config(String),

    #[error(transparent)]
    Producer(#[from] ProducerError),

    #[error(transparent)]
    Ingest(#[from] IngestError),
}

/// How the report is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcquisitionMode {
    /// Read a report file CI already produced.
    Ingest,
    /// Run the configured, allowlisted producer, then read its report.
    Run,
}

/// One configured QA check (`[[check]]` in the checks file).
///
/// ```toml
/// [[check]]
/// kind = "visual_regression"
/// mode = "run"
/// executable = "webfold-qa"            # id in the OPERATOR allowlist
/// args = ["visual", "run", "--config", "qa.toml"]
/// timeout_secs = 600
/// report = "qa/output/report.json"     # relative to the checkout
/// manifest = "qa/output/manifest.json"
/// format = "webfold_qa"
///
/// [[check]]
/// kind = "web_security_scan"
/// mode = "ingest"                      # CI ran sangsec-scan --web
/// report = "sangsec.sarif"
/// format = "sarif"
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QaCheckConfig {
    pub kind: QaKind,
    pub mode: AcquisitionMode,
    /// Report file, relative to the checkout (no `..`, no symlink escape).
    pub report: String,
    #[serde(default)]
    pub format: ReportFormat,
    /// Optional `webfold-qa` evidence manifest, relative to the checkout.
    #[serde(default)]
    pub manifest: Option<String>,
    /// Run mode only: id of an operator-allowlisted executable.
    #[serde(default)]
    pub executable: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Run mode only: environment variable names to pass through.
    #[serde(default)]
    pub env: Vec<String>,
    /// Run mode only: exit codes that mean "a report was produced".
    #[serde(default)]
    pub ok_exit_codes: Option<Vec<i32>>,
    /// Link to the human-readable report (CI artifact URL).
    #[serde(default)]
    pub report_url: Option<String>,
    /// Producer version when the report does not carry one.
    #[serde(default)]
    pub producer_version: Option<String>,
}

impl QaCheckConfig {
    #[instrument(skip(self), fields(kind = %self.kind), err)]
    pub fn validate(&self) -> Result<(), QaError> {
        let bad = |m: &str| Err(QaError::Config(format!("{}: {m}", self.kind)));
        if self.report.trim().is_empty() {
            return bad("`report` is required");
        }
        match self.mode {
            AcquisitionMode::Ingest => {
                if self.executable.is_some()
                    || !self.args.is_empty()
                    || self.timeout_secs.is_some()
                    || !self.env.is_empty()
                    || self.ok_exit_codes.is_some()
                {
                    return bad("`executable`, `args`, `timeout_secs`, `env` and `ok_exit_codes` apply to mode = \"run\" only");
                }
            }
            AcquisitionMode::Run => {
                let Some(id) = &self.executable else {
                    return bad("mode = \"run\" requires `executable`");
                };
                ExecutableId::parse(id)?;
                if self.timeout_secs == Some(0) {
                    return bad("`timeout_secs` must be positive");
                }
            }
        }
        Ok(())
    }
}

/// The `qa-checks.toml` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QaChecksFile {
    #[serde(default = "one")]
    pub version: u32,
    #[serde(default, rename = "check")]
    pub checks: Vec<QaCheckConfig>,
}

fn one() -> u32 {
    1
}

impl QaChecksFile {
    #[instrument(skip(src), err)]
    pub fn from_toml(src: &str) -> Result<Self, QaError> {
        let file: QaChecksFile = toml::from_str(src).map_err(|e| QaError::Config(e.to_string()))?;
        if file.version != 1 {
            return Err(QaError::Config(format!(
                "unsupported checks file version {} (supported: 1)",
                file.version
            )));
        }
        for c in &file.checks {
            c.validate()?;
        }
        Ok(file)
    }
}

/// Everything a check needs besides its own configuration.
#[derive(Debug, Clone)]
pub struct QaCheckContext<'a> {
    /// head/base (merge-base)/policy of the change being evaluated.
    pub subject: &'a EvaluationSubject,
    pub change_id: Option<&'a ChangeId>,
    /// Branch of the change (PR source branch).
    pub branch: &'a BranchName,
    /// The checkout the producer runs in / the report is read from.
    pub workdir: &'a Path,
    pub allowlist: &'a ProducerAllowlist,
    /// Values for allowlisted environment variable names.
    pub env: &'a BTreeMap<String, String>,
    pub policy: &'a QaGatePolicy,
    pub suppressions: &'a SuppressionSet,
    pub decisions: &'a BaselineDecisions,
    pub today: NaiveDate,
    pub now: DateTime<Utc>,
}

/// The result of one check: what to persist and what to publish.
#[derive(Debug, Clone, PartialEq)]
pub struct QaCheckOutcome {
    pub run: QaRun,
    pub evaluation: QaEvaluation,
    pub report: QaRunReport,
    pub visual_records: Vec<QaVisualRecord>,
    /// Pending baseline candidates for changed/new targets on this branch.
    pub candidates: Vec<BaselineRecord>,
}

/// Digest of the effective policy: gate policy plus suppressions.
pub fn effective_policy_digest(policy: &QaGatePolicy, suppressions: &SuppressionSet) -> Digest {
    let mut h = sha2::Sha256::new();
    h.update(serde_json::to_vec(policy).unwrap_or_default());
    h.update([0x1f]);
    h.update(serde_json::to_vec(suppressions).unwrap_or_default());
    Digest::sha256_hex(&hex::encode(h.finalize()))
}

fn sha256_digest(bytes: &[u8]) -> Digest {
    Digest::sha256_hex(&hex::encode(sha2::Sha256::digest(bytes)))
}

/// Acquire the raw report bytes (and the optional manifest).
async fn acquire(
    cfg: &QaCheckConfig,
    ctx: &QaCheckContext<'_>,
) -> Result<(Vec<u8>, Option<ManifestIndex>), QaError> {
    if cfg.mode == AcquisitionMode::Run {
        let id = cfg
            .executable
            .as_deref()
            .ok_or_else(|| QaError::Config("run mode requires `executable`".to_owned()))?;
        let mut req =
            ProducerRequest::new(ExecutableId::parse(id)?, cfg.args.clone(), ctx.workdir.to_owned());
        req.timeout = cfg.timeout_secs.map_or(DEFAULT_TIMEOUT, Duration::from_secs);
        req.env = cfg.env.clone();
        req.stdout_cap = DEFAULT_OUTPUT_CAP;
        req.stderr_cap = DEFAULT_OUTPUT_CAP;
        if let Some(codes) = &cfg.ok_exit_codes {
            req.ok_exit_codes = codes.clone();
        }
        let out = run_producer(ctx.allowlist, &req, ctx.env).await?;
        if out.stdout_truncated || out.stderr_truncated {
            warn!(executable = id, "producer output was truncated at the size cap");
        }
    }
    let report_path = resolve_in_workdir(ctx.workdir, &cfg.report)?;
    let bytes = read_report_file(&report_path)?;
    let manifest = match &cfg.manifest {
        Some(rel) => {
            let p: PathBuf = resolve_in_workdir(ctx.workdir, rel)?;
            Some(ManifestIndex::parse(&read_report_file(&p)?)?)
        }
        None => None,
    };
    Ok((bytes, manifest))
}

/// Run one check. Errors mean the check could not produce a verdict; use
/// [`run_qa_check_failing_closed`] to turn those into an `Errored` outcome.
#[instrument(skip(cfg, ctx), fields(kind = %cfg.kind, mode = ?cfg.mode), err)]
pub async fn run_qa_check(cfg: &QaCheckConfig, ctx: &QaCheckContext<'_>) -> Result<QaCheckOutcome, QaError> {
    cfg.validate()?;
    let (bytes, manifest) = acquire(cfg, ctx).await?;
    let opts = IngestOptions {
        producer_version: cfg.producer_version.clone(),
        branch: Some(ctx.branch.clone()),
        report_url: cfg.report_url.clone(),
        manifest,
    };
    let report = parse_report(&bytes, cfg.format, &opts)?;
    Ok(outcome_from_report(cfg.kind, report, sha256_digest(&bytes), ctx))
}

/// Like [`run_qa_check`], but any failure becomes an `Errored` outcome so
/// the required forge check still gets a (failing-closed) status and the
/// failure is recorded.
pub async fn run_qa_check_failing_closed(cfg: &QaCheckConfig, ctx: &QaCheckContext<'_>) -> QaCheckOutcome {
    match run_qa_check(cfg, ctx).await {
        Ok(outcome) => outcome,
        Err(err) => {
            warn!(kind = %cfg.kind, error = %err, "QA check failed; publishing an error status");
            errored_outcome(cfg, &err, ctx)
        }
    }
}

/// Build the `Errored` outcome for a check that could not run.
pub fn errored_outcome(cfg: &QaCheckConfig, err: &QaError, ctx: &QaCheckContext<'_>) -> QaCheckOutcome {
    let report = QaRunReport {
        schema_version: caretaker_domain::SchemaVersion::CURRENT,
        producer: cfg.executable.clone().unwrap_or_else(|| "unknown".to_owned()),
        producer_version: cfg
            .producer_version
            .clone()
            .unwrap_or_else(|| "unknown".to_owned()),
        generated_at: None,
        branch: Some(ctx.branch.clone()),
        targets: Vec::new(),
        visual: Vec::new(),
        a11y: Vec::new(),
        security: Vec::new(),
        report_url: cfg.report_url.clone(),
        warnings: Vec::new(),
    };
    let message = err.to_string();
    let evaluation = QaEvaluation {
        kind: cfg.kind,
        verdict: QaVerdict::Errored,
        summary: caretaker_domain::QaSummary {
            headline: Some(message.chars().take(100).collect()),
            ..Default::default()
        },
        reasons: vec![message.clone()],
        warnings: Vec::new(),
        visual: Vec::new(),
        a11y: Vec::new(),
        security: Vec::new(),
    };
    let report_digest = sha256_digest(message.as_bytes());
    let run = make_run(cfg.kind, &report, report_digest, &evaluation, ctx);
    QaCheckOutcome {
        run,
        evaluation,
        report,
        visual_records: Vec::new(),
        candidates: Vec::new(),
    }
}

fn make_run(
    kind: QaKind,
    report: &QaRunReport,
    report_digest: Digest,
    evaluation: &QaEvaluation,
    ctx: &QaCheckContext<'_>,
) -> QaRun {
    let policy_digest = effective_policy_digest(ctx.policy, ctx.suppressions);
    QaRun {
        id: QaRun::stable_id(
            &ctx.subject.repository_id,
            &ctx.subject.head_sha,
            kind,
            &report_digest,
            &policy_digest,
        ),
        repository_id: ctx.subject.repository_id.clone(),
        change_id: ctx.change_id.cloned(),
        kind,
        branch: ctx.branch.clone(),
        head_sha: ctx.subject.head_sha.clone(),
        base_sha: Some(ctx.subject.base_sha.clone()),
        producer: report.producer.clone(),
        producer_version: report.producer_version.clone(),
        schema_version: report.schema_version,
        report_digest,
        report_url: report.report_url.clone(),
        policy_digest,
        verdict: evaluation.verdict,
        summary: evaluation.summary.clone(),
        started_at: ctx.now,
        completed_at: ctx.now,
    }
}

/// Evaluate an already-normalised report and derive the persistence records.
pub fn outcome_from_report(
    kind: QaKind,
    report: QaRunReport,
    report_digest: Digest,
    ctx: &QaCheckContext<'_>,
) -> QaCheckOutcome {
    let evaluation = evaluate(
        kind,
        &report,
        ctx.policy,
        ctx.suppressions,
        ctx.decisions,
        ctx.today,
    );
    let run = make_run(kind, &report, report_digest, &evaluation, ctx);

    let mut visual_records = Vec::new();
    let mut candidates = Vec::new();
    if kind == QaKind::VisualRegression {
        for entry in &evaluation.visual {
            let result = &entry.result;
            let snapshot_id = QaVisualRecord::snapshot_id_for(&run.id, &result.target);
            visual_records.push(QaVisualRecord {
                run_id: run.id.clone(),
                snapshot_id: snapshot_id.clone(),
                result: result.clone(),
            });
            let wants_candidate = matches!(
                result.status,
                VisualStatus::Changed | VisualStatus::New | VisualStatus::Accepted
            ) && entry.outcome != VisualOutcome::Error;
            if let (true, Some(content)) = (wants_candidate, result.current_blake3.clone()) {
                let (width, height) = result.current_size.map_or(
                    (result.target.viewport.width, result.target.viewport.height),
                    |s| (s.width, s.height),
                );
                candidates.push(BaselineRecord {
                    id: BaselineRecord::stable_id(&run.repository_id, &run.branch, &result.target, &content),
                    repository_id: run.repository_id.clone(),
                    branch: run.branch.clone(),
                    target: result.target.clone(),
                    content,
                    width,
                    height,
                    snapshot_id,
                    status: BaselineStatus::Pending,
                    proposed_by: None,
                    proposed_at: None,
                    decided_by: None,
                    decided_at: None,
                    reason: None,
                    replaces: result.baseline_blake3.clone(),
                    source_run: Some(run.id.clone()),
                    change_id: run.change_id.clone(),
                    promoted_from: None,
                    promoted_sha: None,
                    created_at: ctx.now,
                });
            }
        }
    }
    QaCheckOutcome {
        run,
        evaluation,
        report,
        visual_records,
        candidates,
    }
}

/// Map an evaluation onto the generic `Evidence` record.
pub fn evidence_for(outcome: &QaCheckOutcome, subject: &EvaluationSubject) -> Evidence {
    let run = &outcome.run;
    let (kind, producer_name) = match run.kind {
        QaKind::VisualRegression => (EvidenceKind::VisualRegression, "caretaker-qa-visual"),
        QaKind::AccessibilityAudit => (EvidenceKind::AccessibilityAudit, "caretaker-qa-a11y"),
        QaKind::WebSecurityScan => (EvidenceKind::WebSecurityScan, "caretaker-qa-web-security"),
    };
    let (status, conclusion) = match run.verdict {
        QaVerdict::Passed => (EvidenceStatus::Passed, Some(Conclusion::Success)),
        QaVerdict::Failed => (EvidenceStatus::Failed, Some(Conclusion::Failure)),
        QaVerdict::AwaitingReview => (EvidenceStatus::Pending, Some(Conclusion::ActionRequired)),
        QaVerdict::Errored => (EvidenceStatus::InfrastructureError, None),
    };
    Evidence {
        id: EvidenceId::generate(),
        subject: subject.clone(),
        producer: ProducerIdentity {
            name: producer_name.to_owned(),
            version: Some(run.producer_version.clone()),
            config_digest: Some(run.policy_digest.clone()),
        },
        profile_id: ProfileId::new("caretaker-qa"),
        kind,
        status,
        conclusion,
        started_at: run.started_at,
        completed_at: Some(run.completed_at),
        artifacts: vec![ArtifactRef {
            kind: format!("{}-report", run.producer),
            digest: run.report_digest.clone(),
            storage_uri: run.report_url.clone(),
            content_type: Some("application/json".to_owned()),
        }],
        summary: outcome.evaluation.status_description(),
        details_url: run.report_url.as_deref().and_then(|u| url::Url::parse(u).ok()),
        attestation: None,
        labels: BTreeMap::from([
            ("qa.kind".to_owned(), run.kind.to_string()),
            ("qa.producer".to_owned(), run.producer.clone()),
            ("qa.run".to_owned(), run.id.to_string()),
        ]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::{GitSha, PatchId, RepositoryId};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    use crate::qa::producer::ExecutableSpec;

    fn subject() -> EvaluationSubject {
        EvaluationSubject {
            repository_id: RepositoryId::from_stable_key("github/acme/web"),
            head_sha: GitSha::new("abcdef1"),
            base_sha: GitSha::new("1234567"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("p"),
            profile_digest: Digest::sha256_hex("q"),
            environment: None,
        }
    }

    fn h(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn pq_json() -> serde_json::Value {
        json!({
            "version": 1, "branch": "feat/x", "summary": {"total": 2},
            "items": [
                {"id": "a", "name": "home", "viewport": {"name": "d", "width": 1280, "height": 720},
                 "theme": "light", "locale": "en-US", "status": "failed",
                 "baseline_blake3": h('a'), "current_blake3": h('b'),
                 "diff": {"diff_pixels": 12, "diff_percentage": 0.1, "regions": [], "current_size": [1280, 900]},
                 "files": {"current": "shots/home.png"}},
                {"id": "b", "name": "about", "viewport": {"name": "d", "width": 1280, "height": 720},
                 "theme": "light", "locale": "en-US", "status": "passed",
                 "baseline_blake3": h('c'), "current_blake3": h('c'), "files": {}}
            ]
        })
    }

    struct Fx {
        dir: tempfile::TempDir,
        subject: EvaluationSubject,
        branch: BranchName,
        allow: ProducerAllowlist,
        env: BTreeMap<String, String>,
        policy: QaGatePolicy,
        supp: SuppressionSet,
        dec: BaselineDecisions,
    }

    impl Fx {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                subject: subject(),
                branch: BranchName::new("feat/x"),
                allow: ProducerAllowlist::new(),
                env: BTreeMap::new(),
                policy: QaGatePolicy::default(),
                supp: SuppressionSet::default(),
                dec: BaselineDecisions::new(),
            }
        }

        fn ctx(&self) -> QaCheckContext<'_> {
            QaCheckContext {
                subject: &self.subject,
                change_id: None,
                branch: &self.branch,
                workdir: self.dir.path(),
                allowlist: &self.allow,
                env: &self.env,
                policy: &self.policy,
                suppressions: &self.supp,
                decisions: &self.dec,
                today: NaiveDate::from_ymd_opt(2026, 10, 9).unwrap(),
                now: Utc::now(),
            }
        }
    }

    fn ingest_cfg(kind: QaKind, report: &str) -> QaCheckConfig {
        QaCheckConfig {
            kind,
            mode: AcquisitionMode::Ingest,
            report: report.to_owned(),
            format: ReportFormat::Auto,
            manifest: None,
            executable: None,
            args: vec![],
            timeout_secs: None,
            env: vec![],
            ok_exit_codes: None,
            report_url: Some("https://ci.example/run/1/report.html".to_owned()),
            producer_version: Some("0.2.0".to_owned()),
        }
    }

    #[tokio::test]
    async fn ingest_mode_end_to_end_produces_run_candidates_and_evidence() {
        let fx = Fx::new();
        std::fs::write(
            fx.dir.path().join("report.json"),
            serde_json::to_vec(&pq_json()).unwrap(),
        )
        .unwrap();
        let cfg = ingest_cfg(QaKind::VisualRegression, "report.json");
        let out = run_qa_check(&cfg, &fx.ctx()).await.unwrap();

        assert_eq!(out.run.kind, QaKind::VisualRegression);
        assert_eq!(out.run.verdict, QaVerdict::Failed);
        assert_eq!(out.run.producer_version, "0.2.0");
        assert_eq!(out.run.base_sha.as_ref().unwrap().as_str(), "1234567");
        assert_eq!(
            out.run.report_url.as_deref(),
            Some("https://ci.example/run/1/report.html")
        );
        assert_eq!(out.visual_records.len(), 2);
        // Only the changed target yields a pending candidate on the PR branch, sized from the report.
        assert_eq!(out.candidates.len(), 1);
        let c = &out.candidates[0];
        assert_eq!(c.status, BaselineStatus::Pending);
        assert_eq!(c.branch, fx.branch);
        assert_eq!(c.replaces.as_ref().unwrap().as_str(), h('a'));
        assert_eq!((c.width, c.height), (1280, 900));
        assert!(c.decided_by.is_none());

        let ev = evidence_for(&out, &fx.subject);
        assert_eq!(ev.kind, EvidenceKind::VisualRegression);
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert!(ev.details_url.is_some());
        assert_eq!(ev.artifacts[0].digest, out.run.report_digest);

        // Same report + same policy + same head => same run id (idempotent persistence).
        let again = run_qa_check(&cfg, &fx.ctx()).await.unwrap();
        assert_eq!(again.run.id, out.run.id);
        assert_eq!(again.candidates[0].id, c.id);
    }

    #[tokio::test]
    async fn a_human_decision_flips_the_verdict_on_re_evaluation() {
        let mut fx = Fx::new();
        std::fs::write(
            fx.dir.path().join("report.json"),
            serde_json::to_vec(&pq_json()).unwrap(),
        )
        .unwrap();
        let cfg = ingest_cfg(QaKind::VisualRegression, "report.json");
        let before = run_qa_check(&cfg, &fx.ctx()).await.unwrap();
        assert_eq!(before.run.verdict, QaVerdict::Failed);

        fx.dec.insert(
            &before.candidates[0].target,
            before.candidates[0].content.as_str(),
            BaselineStatus::Accepted,
        );
        let after = run_qa_check(&cfg, &fx.ctx()).await.unwrap();
        assert_eq!(after.run.verdict, QaVerdict::Passed);
        // Same report and policy: same run id, new verdict (an upsert, not a new run).
        assert_eq!(after.run.id, before.run.id);
    }

    #[tokio::test]
    async fn a11y_and_security_checks_read_the_same_webfold_report() {
        let fx = Fx::new();
        let mut r = pq_json();
        r["items"][0]["a11y"] = json!({"violations": [
            {"rule": "WCAG-1.1.1", "severity": "Critical", "description": "no alt", "snippet": "<img>", "selector": "img"},
            {"rule": "SEC-REVERSE-TABNABBING", "severity": "Warning", "description": "rel", "snippet": "<a>", "selector": "a"}
        ]});
        std::fs::write(fx.dir.path().join("report.json"), serde_json::to_vec(&r).unwrap()).unwrap();
        let a = run_qa_check(&ingest_cfg(QaKind::AccessibilityAudit, "report.json"), &fx.ctx())
            .await
            .unwrap();
        assert_eq!(a.run.verdict, QaVerdict::Failed);
        assert_eq!(a.run.summary.gating_findings, 1);
        assert!(a.candidates.is_empty());
        let s = run_qa_check(&ingest_cfg(QaKind::WebSecurityScan, "report.json"), &fx.ctx())
            .await
            .unwrap();
        // medium < default high threshold
        assert_eq!(s.run.verdict, QaVerdict::Passed);
        assert_eq!(s.run.summary.security_findings, 1);
        assert_ne!(a.run.id, s.run.id);
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[tokio::test]
    async fn run_mode_runs_the_allowlisted_producer_then_reads_its_report() {
        let mut fx = Fx::new();
        let bin_dir = tempfile::tempdir().unwrap();
        let report = serde_json::to_string(&pq_json()).unwrap();
        let bin = script(
            bin_dir.path(),
            "webfold-qa",
            &format!("mkdir -p qa/output && cat > qa/output/report.json <<'EOF'\n{report}\nEOF\nexit 1"),
        );
        fx.allow
            .insert(
                ExecutableId::parse("webfold-qa").unwrap(),
                ExecutableSpec {
                    path: bin,
                    arg_prefixes: vec![vec!["visual".into(), "run".into()]],
                    env: vec![],
                    max_timeout_secs: None,
                },
            )
            .unwrap();
        let mut cfg = ingest_cfg(QaKind::VisualRegression, "qa/output/report.json");
        cfg.mode = AcquisitionMode::Run;
        cfg.executable = Some("webfold-qa".into());
        cfg.args = vec!["visual".into(), "run".into(), "--config".into(), "qa.toml".into()];
        cfg.timeout_secs = Some(30);

        let mut out = None;
        for _ in 0..20 {
            match run_qa_check(&cfg, &fx.ctx()).await {
                Err(QaError::Producer(ProducerError::Spawn { source, .. }))
                    if source.raw_os_error() == Some(26) =>
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                other => {
                    out = Some(other);
                    break;
                }
            }
        }
        let out = out.unwrap().unwrap();
        assert_eq!(out.run.verdict, QaVerdict::Failed);
        assert_eq!(out.visual_records.len(), 2);
    }

    #[tokio::test]
    async fn failures_fail_closed_to_an_errored_outcome() {
        let fx = Fx::new();
        // Missing report.
        let cfg = ingest_cfg(QaKind::WebSecurityScan, "nope.json");
        assert!(run_qa_check(&cfg, &fx.ctx()).await.is_err());
        let out = run_qa_check_failing_closed(&cfg, &fx.ctx()).await;
        assert_eq!(out.run.verdict, QaVerdict::Errored);
        assert_eq!(out.run.verdict.native_state(), "error");
        assert!(out.evaluation.reasons[0].contains("nope.json"));
        assert_eq!(
            evidence_for(&out, &fx.subject).status,
            EvidenceStatus::InfrastructureError
        );

        // Unknown schema major.
        std::fs::write(
            fx.dir.path().join("v2.json"),
            br#"{"version": 2, "summary": {}, "items": []}"#,
        )
        .unwrap();
        let out =
            run_qa_check_failing_closed(&ingest_cfg(QaKind::VisualRegression, "v2.json"), &fx.ctx()).await;
        assert_eq!(out.run.verdict, QaVerdict::Errored);
        assert!(out.evaluation.reasons[0].contains("unsupported"));

        // Run mode with an executable that is not allowlisted.
        let mut cfg = ingest_cfg(QaKind::VisualRegression, "r.json");
        cfg.mode = AcquisitionMode::Run;
        cfg.executable = Some("evil".into());
        cfg.args = vec!["x".into()];
        let out = run_qa_check_failing_closed(&cfg, &fx.ctx()).await;
        assert_eq!(out.run.verdict, QaVerdict::Errored);
        assert!(out.evaluation.reasons[0].contains("allowlist"));
    }

    #[test]
    fn config_validation_and_toml() {
        let file = QaChecksFile::from_toml(
            r#"
            version = 1
            [[check]]
            kind = "visual_regression"
            mode = "run"
            executable = "webfold-qa"
            args = ["visual", "run"]
            report = "qa/output/report.json"
            format = "webfold_qa"
            manifest = "qa/output/manifest.json"

            [[check]]
            kind = "web_security_scan"
            mode = "ingest"
            report = "sangsec.sarif"
            format = "sarif"
            "#,
        )
        .unwrap();
        assert_eq!(file.checks.len(), 2);
        assert_eq!(file.checks[0].format, ReportFormat::WebfoldQa);

        for bad in [
            // run without executable
            "[[check]]\nkind=\"visual_regression\"\nmode=\"run\"\nreport=\"r\"\n",
            // ingest with run-only keys
            "[[check]]\nkind=\"visual_regression\"\nmode=\"ingest\"\nreport=\"r\"\nargs=[\"x\"]\n",
            // unknown key
            "[[check]]\nkind=\"visual_regression\"\nmode=\"ingest\"\nreport=\"r\"\nshell=\"sh -c\"\n",
            // bad executable id
            "[[check]]\nkind=\"visual_regression\"\nmode=\"run\"\nreport=\"r\"\nexecutable=\"../../bin/sh\"\n",
            // zero timeout
            "[[check]]\nkind=\"visual_regression\"\nmode=\"run\"\nreport=\"r\"\nexecutable=\"t\"\ntimeout_secs=0\n",
            "version = 3\n",
        ] {
            assert!(QaChecksFile::from_toml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn effective_policy_digest_changes_with_suppressions() {
        let p = QaGatePolicy::default();
        let a = effective_policy_digest(&p, &SuppressionSet::default());
        let s = SuppressionSet::from_toml(
            "[[suppression]]\nkind=\"web_security_scan\"\nrule=\"r\"\nexpires=\"2027-01-01\"\nreason=\"x\"\n",
        )
        .unwrap();
        assert_ne!(a, effective_policy_digest(&p, &s));
        assert_eq!(a, effective_policy_digest(&p, &SuppressionSet::default()));
    }
}
