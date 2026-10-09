//! Typed access to the persisted QA data.
//!
//! `QaRepository` converts between the typed shapes in [`crate::qa`] and the
//! column-shaped rows owned by `caretaker-evidence` (which also owns every
//! SQL statement; this module contains none). All writes are idempotent:
//! stable ids are derived from content, so replaying a report or a decision
//! never duplicates rows and never resets a decision.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use thiserror::Error;
use tracing::instrument;

use caretaker_evidence::qa_store::{
    BaselineFilter, InMemoryQaRowStore, InsertOutcome, QaBaselineRow, QaFindingRow, QaPublicationRow,
    QaRetention, QaRowStore, QaRunRow, QaStoreError, QaVisualRow, RetentionReport, UpdateOutcome,
};

use crate::authorize::Principal;
use crate::digest::Digest;
use crate::identifier::{
    BaselineId, BranchName, ChangeId, GitSha, HumanId, QaFindingId, QaRunId, RepositoryId,
};
use crate::qa::{
    A11yFinding, BaselineDecision, BaselineError, BaselineRecord, BaselineStatus, Blake3Hash, QaKind,
    QaPublication, QaRun, QaSummary, QaVerdict, QaVisualRecord, SchemaVersion, SecurityFinding, TargetKey,
};

/// Errors from the typed repository.
#[derive(Debug, Error)]
pub enum QaRepoError {
    #[error(transparent)]
    Store(#[from] QaStoreError),

    #[error(transparent)]
    Baseline(#[from] BaselineError),

    #[error("baseline {0} not found")]
    BaselineNotFound(BaselineId),

    #[error("baseline {id} was already {status} by {decided_by}")]
    DecidedByAnother {
        id: BaselineId,
        status: String,
        decided_by: String,
    },

    #[error("stored row is corrupt: {0}")]
    Corrupt(String),
}

fn corrupt(what: &str, detail: impl std::fmt::Display) -> QaRepoError {
    QaRepoError::Corrupt(format!("{what}: {detail}"))
}

/// What `record_candidates` did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CandidateWrite {
    pub inserted: usize,
    pub already_present: usize,
}

/// Typed facade over a [`QaRowStore`].
#[derive(Clone)]
pub struct QaRepository {
    store: Arc<dyn QaRowStore>,
}

impl std::fmt::Debug for QaRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QaRepository").finish_non_exhaustive()
    }
}

impl Default for QaRepository {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl QaRepository {
    pub fn new(store: Arc<dyn QaRowStore>) -> Self {
        Self { store }
    }

    pub fn in_memory() -> Self {
        Self::new(Arc::new(InMemoryQaRowStore::new()))
    }

    // ---- writes -----------------------------------------------------------

    /// Insert or update a run (same id = same report + policy + head).
    #[instrument(skip(self, run), fields(run = %run.id), err)]
    pub fn record_run(&self, run: &QaRun) -> Result<(), QaRepoError> {
        self.store.upsert_run(run_to_row(run)?)?;
        Ok(())
    }

    #[instrument(skip(self, records), fields(records = records.len()), err)]
    pub fn record_visual(&self, records: &[QaVisualRecord]) -> Result<(), QaRepoError> {
        for r in records {
            self.store.upsert_visual(visual_to_row(r)?)?;
        }
        Ok(())
    }

    #[instrument(skip(self, findings), fields(run = %run_id, findings = findings.len()), err)]
    pub fn record_a11y_findings(
        &self,
        run_id: &QaRunId,
        findings: &[A11yFinding],
    ) -> Result<(), QaRepoError> {
        let rows = findings
            .iter()
            .map(|f| {
                Ok(QaFindingRow {
                    id: QaFindingId::from_stable_key(&format!("{run_id}|a11y|{}", f.fingerprint()))
                        .to_string(),
                    run_id: run_id.to_string(),
                    kind: QaKind::AccessibilityAudit.as_str().to_owned(),
                    rule: f.rule.to_string(),
                    severity: Some(f.severity.as_str().to_owned()),
                    sc: Some(f.sc.to_string()),
                    level: Some(f.level.as_str().to_owned()),
                    location: f.selector.clone(),
                    message: Some(f.message.clone()),
                    fingerprint: f.fingerprint(),
                    suppressed: f.suppression.is_some(),
                    suppression_reason: f.suppression.as_ref().map(|s| s.reason.clone()),
                    suppression_expires: f.suppression.as_ref().map(|s| s.expires),
                    body: serde_json::to_value(f).map_err(|e| corrupt("a11y finding", e))?,
                })
            })
            .collect::<Result<Vec<_>, QaRepoError>>()?;
        self.store.upsert_findings(rows)?;
        Ok(())
    }

    #[instrument(skip(self, findings), fields(run = %run_id, findings = findings.len()), err)]
    pub fn record_security_findings(
        &self,
        run_id: &QaRunId,
        findings: &[SecurityFinding],
    ) -> Result<(), QaRepoError> {
        let rows = findings
            .iter()
            .map(|f| {
                Ok(QaFindingRow {
                    id: QaFindingId::from_stable_key(&format!("{run_id}|security|{}", f.fingerprint()))
                        .to_string(),
                    run_id: run_id.to_string(),
                    kind: QaKind::WebSecurityScan.as_str().to_owned(),
                    rule: f.rule.to_string(),
                    severity: f.severity.map(|s| s.as_str().to_owned()),
                    sc: None,
                    level: None,
                    location: Some(f.location.clone()),
                    message: f.title.clone().or_else(|| f.evidence.clone()),
                    fingerprint: f.fingerprint(),
                    suppressed: f.suppression.is_some(),
                    suppression_reason: f.suppression.as_ref().map(|s| s.reason.clone()),
                    suppression_expires: f.suppression.as_ref().map(|s| s.expires),
                    body: serde_json::to_value(f).map_err(|e| corrupt("security finding", e))?,
                })
            })
            .collect::<Result<Vec<_>, QaRepoError>>()?;
        self.store.upsert_findings(rows)?;
        Ok(())
    }

    /// Insert baseline candidates. An existing row (and any decision on it)
    /// is never overwritten.
    #[instrument(skip(self, candidates), fields(candidates = candidates.len()), err)]
    pub fn record_candidates(&self, candidates: &[BaselineRecord]) -> Result<CandidateWrite, QaRepoError> {
        let mut out = CandidateWrite::default();
        for c in candidates {
            match self.store.insert_baseline(baseline_to_row(c))? {
                InsertOutcome::Inserted => out.inserted += 1,
                InsertOutcome::AlreadyPresent => out.already_present += 1,
            }
        }
        Ok(out)
    }

    /// An agent or service proposes acceptance. Recorded with the proposer;
    /// the baseline stays undecided and still needs a human.
    #[instrument(skip(self), err)]
    pub fn propose_baseline(
        &self,
        id: &BaselineId,
        by: Principal,
        at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> Result<BaselineRecord, QaRepoError> {
        let mut record = self.require_baseline(id)?;
        record.propose(by, at, reason.map(str::to_owned))?;
        match self.store.record_proposal(id.as_str(), by.as_str(), at, reason)? {
            UpdateOutcome::Applied => {}
            UpdateOutcome::NotFound => return Err(QaRepoError::BaselineNotFound(id.clone())),
            UpdateOutcome::AlreadyDecided { status, .. } => {
                return Err(BaselineError::AlreadyDecided {
                    id: id.clone(),
                    status: BaselineStatus::parse(&status).unwrap_or(BaselineStatus::Accepted),
                }
                .into())
            }
        }
        self.require_baseline(id)
    }

    /// Record a human decision. Idempotent for the same decision by the same
    /// human; any other attempt on a decided baseline is an error.
    ///
    /// Authorization (`caretaker-policy::baseline`) is the caller's job and
    /// must happen first; this method only accepts a [`HumanId`], so a
    /// service principal cannot even be expressed.
    #[instrument(skip(self), err)]
    pub fn decide_baseline(
        &self,
        id: &BaselineId,
        decision: BaselineDecision,
        by: HumanId,
        at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> Result<BaselineRecord, QaRepoError> {
        let mut record = self.require_baseline(id)?;
        let wanted = match decision {
            BaselineDecision::Accept => BaselineStatus::Accepted,
            BaselineDecision::Reject => BaselineStatus::Rejected,
        };
        if record.status == wanted && record.decided_by.as_ref() == Some(&by) {
            return Ok(record); // replay of the same decision
        }
        record.decide(decision, by.clone(), at, reason.map(str::to_owned))?;
        match self
            .store
            .record_decision(id.as_str(), wanted.as_str(), by.as_str(), at, reason)?
        {
            UpdateOutcome::Applied => {}
            UpdateOutcome::NotFound => return Err(QaRepoError::BaselineNotFound(id.clone())),
            UpdateOutcome::AlreadyDecided { status, decided_by } => {
                // Lost a race with another decision.
                return Err(QaRepoError::DecidedByAnother {
                    id: id.clone(),
                    status,
                    decided_by: decided_by.unwrap_or_default(),
                });
            }
        }
        self.require_baseline(id)
    }

    /// When a change merges, promote its accepted baselines to the default
    /// branch. Returns the promoted records. Idempotent.
    #[instrument(skip(self), err)]
    pub fn promote_accepted(
        &self,
        change_id: &ChangeId,
        default_branch: &BranchName,
        at: DateTime<Utc>,
        merge_sha: Option<&GitSha>,
    ) -> Result<Vec<BaselineRecord>, QaRepoError> {
        let mut promoted = Vec::new();
        for b in self.baselines_for_change(change_id)? {
            if b.status != BaselineStatus::Accepted || &b.branch == default_branch {
                continue;
            }
            let p = b.promote_to(default_branch, at, merge_sha.cloned())?;
            match self.store.upsert_promoted_baseline(baseline_to_row(&p))? {
                UpdateOutcome::Applied | UpdateOutcome::AlreadyDecided { .. } => promoted.push(p),
                UpdateOutcome::NotFound => {}
            }
        }
        Ok(promoted)
    }

    /// Record what was published to the forge for (repository, head, kind).
    #[instrument(skip(self, p), fields(repository = %p.repository_id, kind = %p.kind), err)]
    pub fn record_publication(&self, p: &QaPublication) -> Result<(), QaRepoError> {
        self.store.upsert_publication(QaPublicationRow {
            repository_id: p.repository_id.to_string(),
            head_sha: p.head_sha.to_string(),
            kind: p.kind.as_str().to_owned(),
            run_id: p.run_id.to_string(),
            verdict: p.verdict.as_str().to_owned(),
            description: p.description.clone(),
            target_url: p.target_url.clone(),
            published_at: p.published_at,
            failed_attempts: i32::try_from(p.failed_attempts).unwrap_or(i32::MAX),
            last_error: p.last_error.clone(),
        })?;
        Ok(())
    }

    #[instrument(skip(self), err)]
    pub fn get_publication(
        &self,
        repository_id: &RepositoryId,
        head_sha: &GitSha,
        kind: QaKind,
    ) -> Result<Option<QaPublication>, QaRepoError> {
        let Some(r) = self
            .store
            .get_publication(repository_id.as_str(), head_sha.as_str(), kind.as_str())?
        else {
            return Ok(None);
        };
        Ok(Some(QaPublication {
            repository_id: r.repository_id.parse().map_err(|e| corrupt("repository id", e))?,
            head_sha: GitSha::new(r.head_sha),
            kind: QaKind::parse(&r.kind).ok_or_else(|| corrupt("kind", &r.kind))?,
            run_id: r.run_id.parse().map_err(|e| corrupt("run id", e))?,
            verdict: QaVerdict::parse(&r.verdict).ok_or_else(|| corrupt("verdict", &r.verdict))?,
            description: r.description,
            target_url: r.target_url,
            published_at: r.published_at,
            failed_attempts: u32::try_from(r.failed_attempts).unwrap_or(0),
            last_error: r.last_error,
        }))
    }

    /// The baselines a pull request is compared against: per target, the
    /// newest *accepted* default-branch baseline that was already in effect at
    /// the PR's merge-base. `in_effect_at_merge_base(sha)` answers whether the
    /// default-branch commit `sha` (a baseline's `promoted_sha`) is an
    /// ancestor of, or equal to, the merge-base; seed baselines without a
    /// commit are always in effect.
    #[instrument(skip(self, in_effect_at_merge_base), err)]
    pub fn baselines_as_of<F>(
        &self,
        repository_id: &RepositoryId,
        default_branch: &BranchName,
        in_effect_at_merge_base: F,
    ) -> Result<Vec<BaselineRecord>, QaRepoError>
    where
        F: Fn(&GitSha) -> bool,
    {
        let mut best: std::collections::BTreeMap<String, BaselineRecord> = std::collections::BTreeMap::new();
        for b in self.list_baselines(
            Some(repository_id),
            Some(default_branch),
            None,
            Some(BaselineStatus::Accepted),
        )? {
            if b.promoted_sha
                .as_ref()
                .is_some_and(|sha| !in_effect_at_merge_base(sha))
            {
                continue;
            }
            let key = b.target.canonical();
            let newer = best.get(&key).is_none_or(|cur| {
                (b.decided_at, b.created_at, &b.id) > (cur.decided_at, cur.created_at, &cur.id)
            });
            if newer {
                best.insert(key, b);
            }
        }
        Ok(best.into_values().collect())
    }

    /// Retention hook: purge old runs, keeping the newest per
    /// repository/branch/kind. Baselines are never purged.
    #[instrument(skip(self), err)]
    pub fn purge_runs(
        &self,
        policy: &QaRetention,
        now: DateTime<Utc>,
    ) -> Result<RetentionReport, QaRepoError> {
        Ok(self.store.purge_runs(policy, now)?)
    }

    // ---- reads ------------------------------------------------------------

    fn require_baseline(&self, id: &BaselineId) -> Result<BaselineRecord, QaRepoError> {
        self.get_baseline(id)?
            .ok_or_else(|| QaRepoError::BaselineNotFound(id.clone()))
    }

    #[instrument(skip(self), err)]
    pub fn get_baseline(&self, id: &BaselineId) -> Result<Option<BaselineRecord>, QaRepoError> {
        self.store
            .get_baseline(id.as_str())?
            .map(|r| baseline_from_row(&r))
            .transpose()
    }

    /// The newest accepted baseline for a target on a branch.
    #[instrument(skip(self, target), err)]
    pub fn current_baseline(
        &self,
        repository_id: &RepositoryId,
        branch: &BranchName,
        target: &TargetKey,
    ) -> Result<Option<BaselineRecord>, QaRepoError> {
        self.store
            .current_baseline(repository_id.as_str(), branch.as_str(), &target.canonical())?
            .map(|r| baseline_from_row(&r))
            .transpose()
    }

    #[instrument(skip(self), err)]
    pub fn baselines_for_change(&self, change_id: &ChangeId) -> Result<Vec<BaselineRecord>, QaRepoError> {
        self.list_baselines(None, None, Some(change_id), None)
    }

    /// Baselines awaiting a human decision (`pending` or `proposed`) for a change.
    #[instrument(skip(self), err)]
    pub fn pending_for_change(&self, change_id: &ChangeId) -> Result<Vec<BaselineRecord>, QaRepoError> {
        Ok(self
            .baselines_for_change(change_id)?
            .into_iter()
            .filter(|b| !b.status.is_decided())
            .collect())
    }

    #[instrument(skip(self), err)]
    pub fn list_baselines(
        &self,
        repository_id: Option<&RepositoryId>,
        branch: Option<&BranchName>,
        change_id: Option<&ChangeId>,
        status: Option<BaselineStatus>,
    ) -> Result<Vec<BaselineRecord>, QaRepoError> {
        let filter = BaselineFilter {
            repository_id: repository_id.map(ToString::to_string),
            branch: branch.map(ToString::to_string),
            change_id: change_id.map(ToString::to_string),
            status: status.map(|s| s.as_str().to_owned()),
        };
        self.store
            .list_baselines(&filter)?
            .iter()
            .map(baseline_from_row)
            .collect()
    }

    #[instrument(skip(self), err)]
    pub fn get_run(&self, id: &QaRunId) -> Result<Option<QaRun>, QaRepoError> {
        self.store
            .get_run(id.as_str())?
            .map(|r| run_from_row(&r))
            .transpose()
    }

    #[instrument(skip(self), err)]
    pub fn latest_run(
        &self,
        repository_id: &RepositoryId,
        head_sha: &GitSha,
        kind: QaKind,
    ) -> Result<Option<QaRun>, QaRepoError> {
        self.store
            .latest_run(repository_id.as_str(), head_sha.as_str(), kind.as_str())?
            .map(|r| run_from_row(&r))
            .transpose()
    }

    #[instrument(skip(self), err)]
    pub fn runs_for_change(&self, change_id: &ChangeId) -> Result<Vec<QaRun>, QaRepoError> {
        self.store
            .runs_for_change(change_id.as_str())?
            .iter()
            .map(run_from_row)
            .collect()
    }

    #[instrument(skip(self), err)]
    pub fn visual_for_run(&self, run_id: &QaRunId) -> Result<Vec<QaVisualRecord>, QaRepoError> {
        self.store
            .visual_for_run(run_id.as_str())?
            .iter()
            .map(visual_from_row)
            .collect()
    }

    #[instrument(skip(self), err)]
    pub fn a11y_for_run(&self, run_id: &QaRunId) -> Result<Vec<A11yFinding>, QaRepoError> {
        self.store
            .findings_for_run(run_id.as_str())?
            .into_iter()
            .filter(|r| r.kind == QaKind::AccessibilityAudit.as_str())
            .map(|r| serde_json::from_value(r.body).map_err(|e| corrupt("a11y finding body", e)))
            .collect()
    }

    #[instrument(skip(self), err)]
    pub fn security_for_run(&self, run_id: &QaRunId) -> Result<Vec<SecurityFinding>, QaRepoError> {
        self.store
            .findings_for_run(run_id.as_str())?
            .into_iter()
            .filter(|r| r.kind == QaKind::WebSecurityScan.as_str())
            .map(|r| serde_json::from_value(r.body).map_err(|e| corrupt("security finding body", e)))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// typed <-> row
// ---------------------------------------------------------------------------

fn run_to_row(run: &QaRun) -> Result<QaRunRow, QaRepoError> {
    Ok(QaRunRow {
        id: run.id.to_string(),
        repository_id: run.repository_id.to_string(),
        change_id: run.change_id.as_ref().map(ToString::to_string),
        kind: run.kind.as_str().to_owned(),
        branch: run.branch.to_string(),
        head_sha: run.head_sha.to_string(),
        base_sha: run.base_sha.as_ref().map(ToString::to_string),
        producer: run.producer.clone(),
        producer_version: run.producer_version.clone(),
        schema_version: run.schema_version.to_string(),
        report_digest: run.report_digest.to_string(),
        report_url: run.report_url.clone(),
        policy_digest: run.policy_digest.to_string(),
        verdict: run.verdict.as_str().to_owned(),
        summary: serde_json::to_value(&run.summary).map_err(|e| corrupt("summary", e))?,
        started_at: run.started_at,
        completed_at: run.completed_at,
    })
}

fn run_from_row(r: &QaRunRow) -> Result<QaRun, QaRepoError> {
    Ok(QaRun {
        id: r.id.parse().map_err(|e| corrupt("run id", e))?,
        repository_id: r.repository_id.parse().map_err(|e| corrupt("repository id", e))?,
        change_id: r
            .change_id
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|e| corrupt("change id", e))?,
        kind: QaKind::parse(&r.kind).ok_or_else(|| corrupt("kind", &r.kind))?,
        branch: BranchName::new(r.branch.clone()),
        head_sha: GitSha::new(r.head_sha.clone()),
        base_sha: r.base_sha.clone().map(GitSha::new),
        producer: r.producer.clone(),
        producer_version: r.producer_version.clone(),
        schema_version: r
            .schema_version
            .parse::<SchemaVersion>()
            .map_err(|e| corrupt("schema version", e))?,
        report_digest: Digest(r.report_digest.clone()),
        report_url: r.report_url.clone(),
        policy_digest: Digest(r.policy_digest.clone()),
        verdict: QaVerdict::parse(&r.verdict).ok_or_else(|| corrupt("verdict", &r.verdict))?,
        summary: serde_json::from_value::<QaSummary>(r.summary.clone()).map_err(|e| corrupt("summary", e))?,
        started_at: r.started_at,
        completed_at: r.completed_at,
    })
}

fn visual_to_row(v: &QaVisualRecord) -> Result<QaVisualRow, QaRepoError> {
    let t = &v.result.target;
    let changed = v.result.changed.as_ref();
    Ok(QaVisualRow {
        run_id: v.run_id.to_string(),
        target_key: t.canonical(),
        snapshot_id: v.snapshot_id.to_string(),
        status: v.result.status.as_str().to_owned(),
        name: t.name.to_string(),
        viewport_name: t.viewport.name.clone(),
        viewport_width: i32::try_from(t.viewport.width).map_err(|e| corrupt("viewport width", e))?,
        viewport_height: i32::try_from(t.viewport.height).map_err(|e| corrupt("viewport height", e))?,
        theme: t.theme.clone(),
        locale: t.locale.clone(),
        baseline_blake3: v.result.baseline_blake3.as_ref().map(ToString::to_string),
        current_blake3: v.result.current_blake3.as_ref().map(ToString::to_string),
        baseline_branch: v.result.baseline_branch.as_ref().map(ToString::to_string),
        region_count: changed.map(|c| i32::try_from(c.region_count).unwrap_or(i32::MAX)),
        changed_pixels: changed.map(|c| i64::try_from(c.changed_pixels).unwrap_or(i64::MAX)),
        changed_percentage: changed.map(|c| f64::from(c.changed_percentage)),
        body: serde_json::to_value(&v.result).map_err(|e| corrupt("visual result", e))?,
    })
}

fn visual_from_row(r: &QaVisualRow) -> Result<QaVisualRecord, QaRepoError> {
    Ok(QaVisualRecord {
        run_id: r.run_id.parse().map_err(|e| corrupt("run id", e))?,
        snapshot_id: r.snapshot_id.parse().map_err(|e| corrupt("snapshot id", e))?,
        result: serde_json::from_value(r.body.clone()).map_err(|e| corrupt("visual body", e))?,
    })
}

fn baseline_to_row(b: &BaselineRecord) -> QaBaselineRow {
    let t = &b.target;
    QaBaselineRow {
        id: b.id.to_string(),
        repository_id: b.repository_id.to_string(),
        branch: b.branch.to_string(),
        target_key: t.canonical(),
        name: t.name.to_string(),
        viewport_name: t.viewport.name.clone(),
        viewport_width: i32::try_from(t.viewport.width).unwrap_or(i32::MAX),
        viewport_height: i32::try_from(t.viewport.height).unwrap_or(i32::MAX),
        theme: t.theme.clone(),
        locale: t.locale.clone(),
        content_blake3: b.content.to_string(),
        width: i32::try_from(b.width).unwrap_or(i32::MAX),
        height: i32::try_from(b.height).unwrap_or(i32::MAX),
        snapshot_id: b.snapshot_id.to_string(),
        status: b.status.as_str().to_owned(),
        proposed_by: b.proposed_by.map(|p| p.as_str().to_owned()),
        proposed_at: b.proposed_at,
        decided_by: b.decided_by.as_ref().map(ToString::to_string),
        decided_at: b.decided_at,
        reason: b.reason.clone(),
        replaces_blake3: b.replaces.as_ref().map(ToString::to_string),
        source_run: b.source_run.as_ref().map(ToString::to_string),
        change_id: b.change_id.as_ref().map(ToString::to_string),
        promoted_from: b.promoted_from.as_ref().map(ToString::to_string),
        promoted_sha: b.promoted_sha.as_ref().map(ToString::to_string),
        created_at: b.created_at,
    }
}

fn principal_from_str(s: &str) -> Option<Principal> {
    [
        Principal::ForgeStatusWriter,
        Principal::MergeQueueController,
        Principal::PolicyEvaluator,
        Principal::SecurityResponseController,
        Principal::AgentProposer,
    ]
    .into_iter()
    .find(|p| p.as_str() == s)
}

fn baseline_from_row(r: &QaBaselineRow) -> Result<BaselineRecord, QaRepoError> {
    let width = |v: i32, what: &str| u32::try_from(v).map_err(|e| corrupt(what, e));
    // The target key is rebuilt from its parts; the canonical column is
    // derived data and cross-checked.
    let target = TargetKey {
        name: crate::qa::TargetName::parse(&r.name).map_err(|e| corrupt("target name", e))?,
        viewport: crate::qa::ViewportSpec {
            name: r.viewport_name.clone(),
            width: width(r.viewport_width, "viewport width")?,
            height: width(r.viewport_height, "viewport height")?,
        },
        theme: r.theme.clone(),
        locale: r.locale.clone(),
    };
    if target.canonical() != r.target_key {
        return Err(corrupt("target key", "does not match name/viewport/theme/locale"));
    }
    Ok(BaselineRecord {
        id: r.id.parse().map_err(|e| corrupt("baseline id", e))?,
        repository_id: r.repository_id.parse().map_err(|e| corrupt("repository id", e))?,
        branch: BranchName::new(r.branch.clone()),
        target,
        content: Blake3Hash::parse(&r.content_blake3).map_err(|e| corrupt("content hash", e))?,
        width: width(r.width, "width")?,
        height: width(r.height, "height")?,
        snapshot_id: r.snapshot_id.parse().map_err(|e| corrupt("snapshot id", e))?,
        status: BaselineStatus::parse(&r.status).ok_or_else(|| corrupt("status", &r.status))?,
        proposed_by: r
            .proposed_by
            .as_deref()
            .map(|p| principal_from_str(p).ok_or_else(|| corrupt("proposed_by", p)))
            .transpose()?,
        proposed_at: r.proposed_at,
        decided_by: r
            .decided_by
            .as_deref()
            .map(str::parse::<HumanId>)
            .transpose()
            .map_err(|e| corrupt("decided_by (must be a human)", e))?,
        decided_at: r.decided_at,
        reason: r.reason.clone(),
        replaces: r
            .replaces_blake3
            .as_deref()
            .map(Blake3Hash::parse)
            .transpose()
            .map_err(|e| corrupt("replaces hash", e))?,
        source_run: r
            .source_run
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|e| corrupt("source run", e))?,
        change_id: r
            .change_id
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|e| corrupt("change id", e))?,
        promoted_from: r
            .promoted_from
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|e| corrupt("promoted_from", e))?,
        promoted_sha: r.promoted_sha.clone().map(GitSha::new),
        created_at: r.created_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qa::{
        A11yConfidence, A11yLevel, A11ySeverity, ChangedRegionSummary, RuleId, SecuritySeverity,
        SuccessCriterion, Suppression, TargetName, ViewportSpec, VisualCheckResult, VisualStatus,
    };
    use chrono::{NaiveDate, TimeZone};

    fn ts(h: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 9, h, 0, 0).unwrap()
    }

    fn hash(c: char) -> Blake3Hash {
        Blake3Hash::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn target() -> TargetKey {
        TargetKey {
            name: TargetName::parse("home").unwrap(),
            viewport: ViewportSpec {
                name: "desktop".into(),
                width: 1280,
                height: 720,
            },
            theme: "dark".into(),
            locale: "en-US".into(),
        }
    }

    fn run(repo: &RepositoryId, change: &ChangeId, verdict: QaVerdict) -> QaRun {
        let head = GitSha::new("abcdef0");
        let rd = Digest::sha256_hex("report");
        let pd = Digest::sha256_hex("policy");
        QaRun {
            id: QaRun::stable_id(repo, &head, QaKind::VisualRegression, &rd, &pd),
            repository_id: repo.clone(),
            change_id: Some(change.clone()),
            kind: QaKind::VisualRegression,
            branch: BranchName::new("feat/x"),
            head_sha: head,
            base_sha: Some(GitSha::new("1234567")),
            producer: "ptyktos-qa".into(),
            producer_version: "0.4.1".into(),
            schema_version: SchemaVersion::CURRENT,
            report_digest: rd,
            report_url: Some("https://ci.example/r.html".into()),
            policy_digest: pd,
            verdict,
            summary: QaSummary {
                targets: 1,
                awaiting_review: 1,
                ..QaSummary::default()
            },
            started_at: ts(10),
            completed_at: ts(10),
        }
    }

    fn candidate(run: &QaRun) -> BaselineRecord {
        let t = target();
        let content = hash('b');
        BaselineRecord {
            id: BaselineRecord::stable_id(&run.repository_id, &run.branch, &t, &content),
            repository_id: run.repository_id.clone(),
            branch: run.branch.clone(),
            snapshot_id: QaVisualRecord::snapshot_id_for(&run.id, &t),
            target: t,
            content,
            width: 1280,
            height: 900,
            status: BaselineStatus::Pending,
            proposed_by: None,
            proposed_at: None,
            decided_by: None,
            decided_at: None,
            reason: None,
            replaces: Some(hash('a')),
            source_run: Some(run.id.clone()),
            change_id: run.change_id.clone(),
            promoted_from: None,
            promoted_sha: None,
            created_at: ts(10),
        }
    }

    fn setup() -> (QaRepository, QaRun, BaselineRecord, ChangeId) {
        let repo = RepositoryId::from_stable_key("github/acme/web");
        let change = ChangeId::from_stable_key("tenant|repo|7");
        let r = run(&repo, &change, QaVerdict::Failed);
        let c = candidate(&r);
        let q = QaRepository::in_memory();
        q.record_run(&r).unwrap();
        q.record_candidates(std::slice::from_ref(&c)).unwrap();
        (q, r, c, change)
    }

    #[test]
    fn run_round_trips_and_updates_the_verdict_idempotently() {
        let (q, r, _, change) = setup();
        assert_eq!(q.get_run(&r.id).unwrap().unwrap(), r);
        assert_eq!(q.runs_for_change(&change).unwrap().len(), 1);
        let mut passed = r.clone();
        passed.verdict = QaVerdict::Passed;
        passed.completed_at = ts(11);
        q.record_run(&passed).unwrap();
        q.record_run(&passed).unwrap();
        let got = q.get_run(&r.id).unwrap().unwrap();
        assert_eq!(got.verdict, QaVerdict::Passed);
        assert_eq!(q.runs_for_change(&change).unwrap().len(), 1);
        assert_eq!(
            q.latest_run(&r.repository_id, &r.head_sha, QaKind::VisualRegression)
                .unwrap()
                .unwrap()
                .id,
            r.id
        );
        assert!(q
            .latest_run(&r.repository_id, &r.head_sha, QaKind::WebSecurityScan)
            .unwrap()
            .is_none());
    }

    #[test]
    fn visual_results_round_trip() {
        let (q, r, c, _) = setup();
        let rec = QaVisualRecord {
            run_id: r.id.clone(),
            snapshot_id: c.snapshot_id.clone(),
            result: VisualCheckResult {
                target: target(),
                status: VisualStatus::Changed,
                baseline_blake3: Some(hash('a')),
                current_blake3: Some(hash('b')),
                baseline_branch: Some(BranchName::new("main")),
                current_size: None,
                changed: Some(ChangedRegionSummary {
                    region_count: 2,
                    changed_pixels: 1500,
                    changed_percentage: 0.5,
                    largest: None,
                    regions: vec![],
                }),
                baseline_image: None,
                current_image: None,
                diff_image: None,
                error: None,
            },
        };
        q.record_visual(std::slice::from_ref(&rec)).unwrap();
        q.record_visual(std::slice::from_ref(&rec)).unwrap();
        assert_eq!(q.visual_for_run(&r.id).unwrap(), vec![rec]);
    }

    #[test]
    fn findings_round_trip_with_suppression_metadata() {
        let (q, r, _, _) = setup();
        let a11y = A11yFinding {
            rule: RuleId::parse("WCAG-1.1.1").unwrap(),
            sc: SuccessCriterion::parse("1.1.1").unwrap(),
            level: A11yLevel::A,
            severity: A11ySeverity::Critical,
            confidence: A11yConfidence::Deterministic,
            selector: Some("img".into()),
            message: "Image missing alt".into(),
            evidence: None,
            target: Some(TargetName::parse("home").unwrap()),
            suppression: Some(Suppression {
                reason: "A11Y-9".into(),
                expires: NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
            }),
        };
        let sec = SecurityFinding {
            rule: RuleId::parse("SS-WEB-HDR-001").unwrap(),
            severity: Some(SecuritySeverity::High),
            advisory: false,
            title: Some("Missing CSP".into()),
            location: "https://app.example.test/".into(),
            source: None,
            evidence: Some("no csp".into()),
            cwe: Some("CWE-693".into()),
            reference: None,
            suppression: None,
        };
        q.record_a11y_findings(&r.id, std::slice::from_ref(&a11y))
            .unwrap();
        q.record_a11y_findings(&r.id, std::slice::from_ref(&a11y))
            .unwrap();
        q.record_security_findings(&r.id, std::slice::from_ref(&sec))
            .unwrap();
        assert_eq!(q.a11y_for_run(&r.id).unwrap(), vec![a11y]);
        assert_eq!(q.security_for_run(&r.id).unwrap(), vec![sec]);
    }

    #[test]
    fn candidates_are_pending_and_replays_do_not_duplicate() {
        let (q, r, c, change) = setup();
        let again = q.record_candidates(std::slice::from_ref(&c)).unwrap();
        assert_eq!(
            again,
            CandidateWrite {
                inserted: 0,
                already_present: 1
            }
        );
        assert_eq!(q.pending_for_change(&change).unwrap(), vec![c.clone()]);
        assert!(q
            .current_baseline(&r.repository_id, &r.branch, &c.target)
            .unwrap()
            .is_none());
    }

    #[test]
    fn human_acceptance_flow_with_agent_proposal() {
        let (q, r, c, change) = setup();
        let proposed = q
            .propose_baseline(&c.id, Principal::AgentProposer, ts(11), Some("looks intended"))
            .unwrap();
        assert_eq!(proposed.status, BaselineStatus::Proposed);
        assert_eq!(proposed.proposed_by, Some(Principal::AgentProposer));
        assert!(proposed.decided_by.is_none());
        // Still pending a human, and not a current baseline.
        assert_eq!(q.pending_for_change(&change).unwrap().len(), 1);
        assert!(q
            .current_baseline(&r.repository_id, &r.branch, &c.target)
            .unwrap()
            .is_none());

        let alice = HumanId::new("alice").unwrap();
        let accepted = q
            .decide_baseline(
                &c.id,
                BaselineDecision::Accept,
                alice.clone(),
                ts(12),
                Some("intended"),
            )
            .unwrap();
        assert_eq!(accepted.status, BaselineStatus::Accepted);
        assert_eq!(accepted.decided_by.as_ref(), Some(&alice));
        assert_eq!(
            accepted.proposed_by,
            Some(Principal::AgentProposer),
            "proposal kept for audit"
        );
        assert!(q.pending_for_change(&change).unwrap().is_empty());
        assert_eq!(
            q.current_baseline(&r.repository_id, &r.branch, &c.target)
                .unwrap()
                .unwrap()
                .id,
            c.id
        );

        // Replaying the same decision by the same human is a no-op success.
        let replay = q
            .decide_baseline(&c.id, BaselineDecision::Accept, alice, ts(13), None)
            .unwrap();
        assert_eq!(replay.decided_at, accepted.decided_at);
        // Anyone else (or the opposite decision) is refused.
        let bob = HumanId::new("bob").unwrap();
        assert!(matches!(
            q.decide_baseline(&c.id, BaselineDecision::Reject, bob, ts(13), Some("no")),
            Err(QaRepoError::Baseline(BaselineError::AlreadyDecided { .. }))
        ));
        // A proposal cannot touch a decided baseline.
        assert!(q
            .propose_baseline(&c.id, Principal::AgentProposer, ts(14), None)
            .is_err());
    }

    #[test]
    fn rejection_requires_a_reason_and_is_final() {
        let (q, _, c, _) = setup();
        let alice = HumanId::new("alice").unwrap();
        assert!(matches!(
            q.decide_baseline(&c.id, BaselineDecision::Reject, alice.clone(), ts(12), None),
            Err(QaRepoError::Baseline(BaselineError::ReasonRequired))
        ));
        assert_eq!(
            q.get_baseline(&c.id).unwrap().unwrap().status,
            BaselineStatus::Pending
        );
        let rejected = q
            .decide_baseline(
                &c.id,
                BaselineDecision::Reject,
                alice,
                ts(12),
                Some("unintended shift"),
            )
            .unwrap();
        assert_eq!(rejected.status, BaselineStatus::Rejected);
        assert_eq!(rejected.reason.as_deref(), Some("unintended shift"));
    }

    #[test]
    fn unknown_baseline_is_not_found() {
        let q = QaRepository::in_memory();
        let id = BaselineId::from_stable_key("nope");
        assert!(matches!(
            q.decide_baseline(
                &id,
                BaselineDecision::Accept,
                HumanId::new("a").unwrap(),
                ts(1),
                None
            ),
            Err(QaRepoError::BaselineNotFound(_))
        ));
    }

    #[test]
    fn promotion_on_merge_is_idempotent_and_only_promotes_accepted() {
        let (q, r, c, change) = setup();
        let main = BranchName::new("main");
        // Nothing accepted yet: nothing promoted.
        assert!(q
            .promote_accepted(&change, &main, ts(15), Some(&GitSha::new("m3rge01")))
            .unwrap()
            .is_empty());
        q.decide_baseline(
            &c.id,
            BaselineDecision::Accept,
            HumanId::new("alice").unwrap(),
            ts(12),
            None,
        )
        .unwrap();
        let promoted = q
            .promote_accepted(&change, &main, ts(15), Some(&GitSha::new("m3rge01")))
            .unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].branch, main);
        assert_eq!(promoted[0].promoted_from.as_ref(), Some(&c.id));
        // The default branch now has a current baseline for the target...
        let now = q
            .current_baseline(&r.repository_id, &main, &c.target)
            .unwrap()
            .unwrap();
        assert_eq!(now.content, c.content);
        assert_eq!(now.decided_by, promoted[0].decided_by);
        // ...and re-running the promotion changes nothing.
        let again = q
            .promote_accepted(&change, &main, ts(16), Some(&GitSha::new("m3rge01")))
            .unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(
            q.list_baselines(Some(&r.repository_id), Some(&main), None, None)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn pr_baselines_are_those_in_effect_at_the_merge_base() {
        let (q, r, c, change) = setup();
        let main = BranchName::new("main");
        q.decide_baseline(
            &c.id,
            BaselineDecision::Accept,
            HumanId::new("alice").unwrap(),
            ts(12),
            None,
        )
        .unwrap();
        // The accepted baseline merges at commit "aaa1111"...
        q.promote_accepted(&change, &main, ts(13), Some(&GitSha::new("aaa1111")))
            .unwrap();
        // ...and a later PR's baseline for the same target merges at "bbb2222".
        let t = c.target.clone();
        let later = {
            let mut b = c.clone();
            b.branch = main.clone();
            b.content = hash('c');
            b.id = BaselineRecord::stable_id(&r.repository_id, &main, &t, &b.content);
            b.status = BaselineStatus::Accepted;
            b.decided_by = Some(HumanId::new("bob").unwrap());
            b.decided_at = Some(ts(14));
            b.promoted_sha = Some(GitSha::new("bbb2222"));
            b.created_at = ts(14);
            b
        };
        q.store.upsert_promoted_baseline(baseline_to_row(&later)).unwrap();

        // A PR whose merge-base predates bbb2222 still compares against the earlier baseline.
        let old = q
            .baselines_as_of(&r.repository_id, &main, |sha| sha.as_str() == "aaa1111")
            .unwrap();
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].content, c.content);
        // A PR cut after both sees the newest.
        let new = q.baselines_as_of(&r.repository_id, &main, |_| true).unwrap();
        assert_eq!(new[0].content, hash('c'));
        // Before either: nothing (no baseline yet => "new" targets).
        assert!(q
            .baselines_as_of(&r.repository_id, &main, |_| false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn retention_hook_delegates_to_the_store() {
        let (q, r, _, _) = setup();
        let policy = QaRetention::new(100).unwrap();
        // Everything is recent: nothing purged, baselines untouched.
        assert_eq!(q.purge_runs(&policy, ts(20)).unwrap().runs_purged, 0);
        assert!(q.get_run(&r.id).unwrap().is_some());
    }
}
