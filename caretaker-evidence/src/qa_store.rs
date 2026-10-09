//! Persistence for the QA checks (visual regression, accessibility, web
//! security): row types, the storage trait, an in-memory implementation and
//! the Postgres statements.
//!
//! ## Layering
//!
//! The typed shapes (`QaRun`, `BaselineRecord`, `A11yFinding`, ...) are
//! declared in `caretaker-domain`. `caretaker-domain` already depends on this
//! crate (for the authorizer's audit events), so this crate cannot name the
//! domain types without a dependency cycle. Instead it owns the **flat,
//! column-shaped rows** that mirror `migrations/20260101000002_qa_checks.sql`
//! one to one, plus the SQL; `caretaker_domain::qa_store::QaRepository` does
//! the typed <-> row conversion. Every identifier crossing this boundary is a
//! typed id's string form, validated on the way in by the domain.
//!
//! ## SQL ownership
//!
//! Only this module and `migrations/` contain SQL. The statements in [`sql`]
//! are written for PostgreSQL and exercised against a real server by
//! `scripts/check-qa-migration.sh`; [`InMemoryQaRowStore`] implements the
//! same semantics (idempotent upserts, decisions are final, candidates never
//! overwrite a decision) for tests and for single-process deployments
//! without a database. No SQL *driver* is linked: a driver-backed
//! `QaRowStore` is a thin binder over [`sql`].

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use parking_lot::Mutex;
use serde_json::Value;
use thiserror::Error;
use tracing::instrument;

/// Errors from the QA store.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QaStoreError {
    #[error("qa store backend: {0}")]
    Backend(String),

    #[error("invalid retention policy: {0}")]
    Retention(String),

    #[error("referenced row does not exist: {0}")]
    MissingParent(String),
}

pub type QaStoreResult<T> = Result<T, QaStoreError>;

// ---------------------------------------------------------------------------
// Rows (column-shaped; see the migration)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct QaRunRow {
    pub id: String,
    pub repository_id: String,
    pub change_id: Option<String>,
    pub kind: String,
    pub branch: String,
    pub head_sha: String,
    pub base_sha: Option<String>,
    pub producer: String,
    pub producer_version: String,
    pub schema_version: String,
    pub report_digest: String,
    pub report_url: Option<String>,
    pub policy_digest: String,
    pub verdict: String,
    pub summary: Value,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QaVisualRow {
    pub run_id: String,
    pub target_key: String,
    pub snapshot_id: String,
    pub status: String,
    pub name: String,
    pub viewport_name: String,
    pub viewport_width: i32,
    pub viewport_height: i32,
    pub theme: String,
    pub locale: String,
    pub baseline_blake3: Option<String>,
    pub current_blake3: Option<String>,
    pub baseline_branch: Option<String>,
    pub region_count: Option<i32>,
    pub changed_pixels: Option<i64>,
    pub changed_percentage: Option<f64>,
    pub body: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QaBaselineRow {
    pub id: String,
    pub repository_id: String,
    pub branch: String,
    pub target_key: String,
    pub name: String,
    pub viewport_name: String,
    pub viewport_width: i32,
    pub viewport_height: i32,
    pub theme: String,
    pub locale: String,
    pub content_blake3: String,
    pub width: i32,
    pub height: i32,
    pub snapshot_id: String,
    pub status: String,
    pub proposed_by: Option<String>,
    pub proposed_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub reason: Option<String>,
    pub replaces_blake3: Option<String>,
    pub source_run: Option<String>,
    pub change_id: Option<String>,
    pub promoted_from: Option<String>,
    pub promoted_sha: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QaFindingRow {
    pub id: String,
    pub run_id: String,
    pub kind: String,
    pub rule: String,
    pub severity: Option<String>,
    pub sc: Option<String>,
    pub level: Option<String>,
    pub location: Option<String>,
    pub message: Option<String>,
    pub fingerprint: String,
    pub suppressed: bool,
    pub suppression_reason: Option<String>,
    pub suppression_expires: Option<NaiveDate>,
    pub body: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QaPublicationRow {
    pub repository_id: String,
    pub head_sha: String,
    pub kind: String,
    pub run_id: String,
    pub verdict: String,
    pub description: String,
    pub target_url: Option<String>,
    pub published_at: DateTime<Utc>,
    pub failed_attempts: i32,
    pub last_error: Option<String>,
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Outcome of inserting a baseline candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted,
    /// The same content for the same target/branch was already recorded; the
    /// existing row (and any decision on it) is untouched.
    AlreadyPresent,
}

/// Outcome of a proposal or decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    Applied,
    /// The baseline was already decided; carries the standing decision.
    AlreadyDecided {
        status: String,
        decided_by: Option<String>,
    },
    NotFound,
}

/// Filter for [`QaRowStore::list_baselines`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaselineFilter {
    pub repository_id: Option<String>,
    pub branch: Option<String>,
    pub change_id: Option<String>,
    pub status: Option<String>,
}

/// Retention for QA runs. Baselines are state, not logs, and are never
/// purged by retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QaRetention {
    keep_days: u32,
}

impl QaRetention {
    /// Minimum accepted `keep_days`: QA runs are audit evidence for merge
    /// decisions and may not be aged out faster than this.
    pub const MIN_KEEP_DAYS: u32 = 90;
    /// Default: one year, the `Event` retention floor in `docs/security-policy.md`.
    pub const DEFAULT_KEEP_DAYS: u32 = 365;

    pub fn new(keep_days: u32) -> QaStoreResult<Self> {
        if keep_days < Self::MIN_KEEP_DAYS {
            return Err(QaStoreError::Retention(format!(
                "keep_days {keep_days} is below the minimum of {}",
                Self::MIN_KEEP_DAYS
            )));
        }
        Ok(Self { keep_days })
    }

    pub fn keep_days(&self) -> u32 {
        self.keep_days
    }

    /// Runs completed before this instant are eligible for purging (except
    /// the newest run per repository/branch/kind).
    pub fn cutoff(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        now - Duration::days(i64::from(self.keep_days))
    }
}

impl Default for QaRetention {
    fn default() -> Self {
        Self {
            keep_days: Self::DEFAULT_KEEP_DAYS,
        }
    }
}

/// What a retention pass removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionReport {
    pub runs_purged: u64,
}

/// Row-level storage for QA data. All writes are idempotent.
pub trait QaRowStore: Send + Sync {
    /// Insert, or update verdict/summary/completion of, a run (same id =
    /// same report + policy + head, re-evaluated).
    fn upsert_run(&self, run: QaRunRow) -> QaStoreResult<()>;

    fn upsert_visual(&self, row: QaVisualRow) -> QaStoreResult<()>;

    fn upsert_findings(&self, rows: Vec<QaFindingRow>) -> QaStoreResult<()>;

    /// Insert a candidate; never overwrites an existing row.
    fn insert_baseline(&self, row: QaBaselineRow) -> QaStoreResult<InsertOutcome>;

    /// Insert an already-accepted promotion onto the default branch, or
    /// upgrade an undecided row with the same id to accepted. Never touches
    /// a decided row.
    fn upsert_promoted_baseline(&self, row: QaBaselineRow) -> QaStoreResult<UpdateOutcome>;

    /// Record that a service principal proposed acceptance (status
    /// `proposed`). Fails with `AlreadyDecided` on a decided baseline.
    fn record_proposal(
        &self,
        id: &str,
        proposed_by: &str,
        proposed_at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> QaStoreResult<UpdateOutcome>;

    /// Record a human decision (`accepted` / `rejected`). `decided_by` must
    /// be a `human_*` principal id.
    fn record_decision(
        &self,
        id: &str,
        status: &str,
        decided_by: &str,
        decided_at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> QaStoreResult<UpdateOutcome>;

    fn get_baseline(&self, id: &str) -> QaStoreResult<Option<QaBaselineRow>>;

    /// The newest accepted baseline for a target on a branch.
    fn current_baseline(
        &self,
        repository_id: &str,
        branch: &str,
        target_key: &str,
    ) -> QaStoreResult<Option<QaBaselineRow>>;

    fn list_baselines(&self, filter: &BaselineFilter) -> QaStoreResult<Vec<QaBaselineRow>>;

    fn get_run(&self, id: &str) -> QaStoreResult<Option<QaRunRow>>;

    fn latest_run(&self, repository_id: &str, head_sha: &str, kind: &str) -> QaStoreResult<Option<QaRunRow>>;

    fn runs_for_change(&self, change_id: &str) -> QaStoreResult<Vec<QaRunRow>>;

    fn visual_for_run(&self, run_id: &str) -> QaStoreResult<Vec<QaVisualRow>>;

    fn findings_for_run(&self, run_id: &str) -> QaStoreResult<Vec<QaFindingRow>>;

    /// Record what was last published for (repository, head, kind), or a
    /// failed attempt (`failed_attempts > 0`, `last_error` set).
    fn upsert_publication(&self, row: QaPublicationRow) -> QaStoreResult<()>;

    fn get_publication(
        &self,
        repository_id: &str,
        head_sha: &str,
        kind: &str,
    ) -> QaStoreResult<Option<QaPublicationRow>>;

    /// Retention hook: purge runs (and, by cascade, their results and
    /// findings) older than the policy, always keeping the newest run per
    /// repository/branch/kind.
    fn purge_runs(&self, policy: &QaRetention, now: DateTime<Utc>) -> QaStoreResult<RetentionReport>;
}

// ---------------------------------------------------------------------------
// In-memory implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Inner {
    runs: BTreeMap<String, QaRunRow>,
    visual: BTreeMap<(String, String), QaVisualRow>,
    baselines: BTreeMap<String, QaBaselineRow>,
    findings: BTreeMap<String, QaFindingRow>,
    publications: BTreeMap<(String, String, String), QaPublicationRow>,
}

/// In-memory [`QaRowStore`]. Mirrors the SQL semantics, including the
/// database constraints, so tests exercise the same invariants.
#[derive(Debug, Default)]
pub struct InMemoryQaRowStore {
    inner: Mutex<Inner>,
}

impl InMemoryQaRowStore {
    pub fn new() -> Self {
        Self::default()
    }
}

fn is_decided(status: &str) -> bool {
    status == "accepted" || status == "rejected"
}

/// The `qa_baselines` CHECK constraints, evaluated in Rust.
fn check_baseline_constraints(row: &QaBaselineRow) -> QaStoreResult<()> {
    let human = row.decided_by.as_deref().is_some_and(|d| d.starts_with("human_"));
    let ok = match row.status.as_str() {
        "accepted" | "rejected" => human && row.decided_at.is_some(),
        "pending" => row.decided_by.is_none() && row.decided_at.is_none(),
        "proposed" => {
            row.decided_by.is_none()
                && row.decided_at.is_none()
                && row.proposed_by.is_some()
                && row.proposed_at.is_some()
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(QaStoreError::Backend(format!(
            "check constraint qa_baselines_human_decision_chk violated for baseline {}",
            row.id
        )))
    }
}

impl QaRowStore for InMemoryQaRowStore {
    #[instrument(skip(self, run), fields(run = %run.id), err)]
    fn upsert_run(&self, run: QaRunRow) -> QaStoreResult<()> {
        let mut g = self.inner.lock();
        match g.runs.get_mut(&run.id) {
            Some(existing) => {
                existing.verdict = run.verdict;
                existing.summary = run.summary;
                existing.completed_at = run.completed_at;
                if run.report_url.is_some() {
                    existing.report_url = run.report_url;
                }
                if run.change_id.is_some() {
                    existing.change_id = run.change_id;
                }
            }
            None => {
                g.runs.insert(run.id.clone(), run);
            }
        }
        Ok(())
    }

    #[instrument(skip(self, row), fields(run = %row.run_id), err)]
    fn upsert_visual(&self, row: QaVisualRow) -> QaStoreResult<()> {
        let mut g = self.inner.lock();
        if !g.runs.contains_key(&row.run_id) {
            return Err(QaStoreError::MissingParent(format!("qa_runs.{}", row.run_id)));
        }
        g.visual.insert((row.run_id.clone(), row.target_key.clone()), row);
        Ok(())
    }

    #[instrument(skip(self, rows), fields(rows = rows.len()), err)]
    fn upsert_findings(&self, rows: Vec<QaFindingRow>) -> QaStoreResult<()> {
        let mut g = self.inner.lock();
        for row in &rows {
            if !g.runs.contains_key(&row.run_id) {
                return Err(QaStoreError::MissingParent(format!("qa_runs.{}", row.run_id)));
            }
            if row.suppressed && (row.suppression_reason.is_none() || row.suppression_expires.is_none()) {
                return Err(QaStoreError::Backend(
                    "check constraint qa_findings_suppression_chk violated".to_owned(),
                ));
            }
        }
        for row in rows {
            g.findings.insert(row.id.clone(), row);
        }
        Ok(())
    }

    #[instrument(skip(self, row), fields(baseline = %row.id), err)]
    fn insert_baseline(&self, row: QaBaselineRow) -> QaStoreResult<InsertOutcome> {
        check_baseline_constraints(&row)?;
        let mut g = self.inner.lock();
        let duplicate = g.baselines.contains_key(&row.id)
            || g.baselines.values().any(|b| {
                b.repository_id == row.repository_id
                    && b.branch == row.branch
                    && b.target_key == row.target_key
                    && b.content_blake3 == row.content_blake3
            });
        if duplicate {
            return Ok(InsertOutcome::AlreadyPresent);
        }
        g.baselines.insert(row.id.clone(), row);
        Ok(InsertOutcome::Inserted)
    }

    #[instrument(skip(self, row), fields(baseline = %row.id), err)]
    fn upsert_promoted_baseline(&self, row: QaBaselineRow) -> QaStoreResult<UpdateOutcome> {
        check_baseline_constraints(&row)?;
        let mut g = self.inner.lock();
        match g.baselines.get_mut(&row.id) {
            Some(existing) if is_decided(&existing.status) => Ok(UpdateOutcome::AlreadyDecided {
                status: existing.status.clone(),
                decided_by: existing.decided_by.clone(),
            }),
            Some(existing) => {
                existing.status = row.status;
                existing.decided_by = row.decided_by;
                existing.decided_at = row.decided_at;
                existing.reason = row.reason.or_else(|| existing.reason.take());
                existing.promoted_from = row.promoted_from;
                Ok(UpdateOutcome::Applied)
            }
            None => {
                g.baselines.insert(row.id.clone(), row);
                Ok(UpdateOutcome::Applied)
            }
        }
    }

    #[instrument(skip(self), err)]
    fn record_proposal(
        &self,
        id: &str,
        proposed_by: &str,
        proposed_at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> QaStoreResult<UpdateOutcome> {
        let mut g = self.inner.lock();
        let Some(row) = g.baselines.get_mut(id) else {
            return Ok(UpdateOutcome::NotFound);
        };
        if is_decided(&row.status) {
            return Ok(UpdateOutcome::AlreadyDecided {
                status: row.status.clone(),
                decided_by: row.decided_by.clone(),
            });
        }
        row.status = "proposed".to_owned();
        row.proposed_by = Some(proposed_by.to_owned());
        row.proposed_at = Some(proposed_at);
        if let Some(r) = reason {
            row.reason = Some(r.to_owned());
        }
        Ok(UpdateOutcome::Applied)
    }

    #[instrument(skip(self), err)]
    fn record_decision(
        &self,
        id: &str,
        status: &str,
        decided_by: &str,
        decided_at: DateTime<Utc>,
        reason: Option<&str>,
    ) -> QaStoreResult<UpdateOutcome> {
        if !is_decided(status) || !decided_by.starts_with("human_") {
            return Err(QaStoreError::Backend(
                "check constraint qa_baselines_human_decision_chk violated: decisions need status accepted|rejected and a human_* decider"
                    .to_owned(),
            ));
        }
        let mut g = self.inner.lock();
        let Some(row) = g.baselines.get_mut(id) else {
            return Ok(UpdateOutcome::NotFound);
        };
        if is_decided(&row.status) {
            return Ok(UpdateOutcome::AlreadyDecided {
                status: row.status.clone(),
                decided_by: row.decided_by.clone(),
            });
        }
        row.status = status.to_owned();
        row.decided_by = Some(decided_by.to_owned());
        row.decided_at = Some(decided_at);
        if let Some(r) = reason {
            row.reason = Some(r.to_owned());
        }
        Ok(UpdateOutcome::Applied)
    }

    fn get_baseline(&self, id: &str) -> QaStoreResult<Option<QaBaselineRow>> {
        Ok(self.inner.lock().baselines.get(id).cloned())
    }

    fn current_baseline(
        &self,
        repository_id: &str,
        branch: &str,
        target_key: &str,
    ) -> QaStoreResult<Option<QaBaselineRow>> {
        let g = self.inner.lock();
        Ok(g.baselines
            .values()
            .filter(|b| {
                b.repository_id == repository_id
                    && b.branch == branch
                    && b.target_key == target_key
                    && b.status == "accepted"
            })
            .max_by(|a, b| (a.decided_at, &a.id).cmp(&(b.decided_at, &b.id)))
            .cloned())
    }

    fn list_baselines(&self, filter: &BaselineFilter) -> QaStoreResult<Vec<QaBaselineRow>> {
        let g = self.inner.lock();
        let mut out: Vec<QaBaselineRow> = g
            .baselines
            .values()
            .filter(|b| {
                filter
                    .repository_id
                    .as_ref()
                    .is_none_or(|v| &b.repository_id == v)
            })
            .filter(|b| filter.branch.as_ref().is_none_or(|v| &b.branch == v))
            .filter(|b| filter.status.as_ref().is_none_or(|v| &b.status == v))
            .filter(|b| {
                filter
                    .change_id
                    .as_ref()
                    .is_none_or(|v| b.change_id.as_ref() == Some(v))
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(out)
    }

    fn get_run(&self, id: &str) -> QaStoreResult<Option<QaRunRow>> {
        Ok(self.inner.lock().runs.get(id).cloned())
    }

    fn latest_run(&self, repository_id: &str, head_sha: &str, kind: &str) -> QaStoreResult<Option<QaRunRow>> {
        let g = self.inner.lock();
        Ok(g.runs
            .values()
            .filter(|r| r.repository_id == repository_id && r.head_sha == head_sha && r.kind == kind)
            .max_by(|a, b| (a.completed_at, &a.id).cmp(&(b.completed_at, &b.id)))
            .cloned())
    }

    fn runs_for_change(&self, change_id: &str) -> QaStoreResult<Vec<QaRunRow>> {
        let g = self.inner.lock();
        let mut out: Vec<QaRunRow> = g
            .runs
            .values()
            .filter(|r| r.change_id.as_deref() == Some(change_id))
            .cloned()
            .collect();
        out.sort_by(|a, b| (b.completed_at, &b.id).cmp(&(a.completed_at, &a.id)));
        Ok(out)
    }

    fn visual_for_run(&self, run_id: &str) -> QaStoreResult<Vec<QaVisualRow>> {
        let g = self.inner.lock();
        Ok(g.visual
            .iter()
            .filter(|((r, _), _)| r == run_id)
            .map(|(_, v)| v.clone())
            .collect())
    }

    fn findings_for_run(&self, run_id: &str) -> QaStoreResult<Vec<QaFindingRow>> {
        let g = self.inner.lock();
        Ok(g.findings
            .values()
            .filter(|f| f.run_id == run_id)
            .cloned()
            .collect())
    }

    fn upsert_publication(&self, row: QaPublicationRow) -> QaStoreResult<()> {
        if row.failed_attempts < 0 {
            return Err(QaStoreError::Backend(
                "check constraint on qa_publications.failed_attempts violated".to_owned(),
            ));
        }
        let key = (row.repository_id.clone(), row.head_sha.clone(), row.kind.clone());
        self.inner.lock().publications.insert(key, row);
        Ok(())
    }

    fn get_publication(
        &self,
        repository_id: &str,
        head_sha: &str,
        kind: &str,
    ) -> QaStoreResult<Option<QaPublicationRow>> {
        Ok(self
            .inner
            .lock()
            .publications
            .get(&(repository_id.to_owned(), head_sha.to_owned(), kind.to_owned()))
            .cloned())
    }

    #[instrument(skip(self), err)]
    fn purge_runs(&self, policy: &QaRetention, now: DateTime<Utc>) -> QaStoreResult<RetentionReport> {
        let cutoff = policy.cutoff(now);
        let mut g = self.inner.lock();
        let doomed: Vec<String> = g
            .runs
            .values()
            .filter(|r| r.completed_at < cutoff)
            .filter(|r| {
                // Keep the newest run per repository/branch/kind.
                !g.runs.values().all(|n| {
                    !(n.repository_id == r.repository_id
                        && n.branch == r.branch
                        && n.kind == r.kind
                        && (n.completed_at, &n.id) > (r.completed_at, &r.id))
                })
            })
            .map(|r| r.id.clone())
            .collect();
        for id in &doomed {
            g.runs.remove(id);
            g.visual.retain(|(run, _), _| run != id);
            g.findings.retain(|_, f| &f.run_id != id);
            for b in g.baselines.values_mut() {
                if b.source_run.as_deref() == Some(id.as_str()) {
                    b.source_run = None;
                }
            }
        }
        Ok(RetentionReport {
            runs_purged: doomed.len() as u64,
        })
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL statements
// ---------------------------------------------------------------------------

/// The statements a driver-backed [`QaRowStore`] binds. Parameter order is
/// part of the contract and documented per statement.
pub mod sql {
    /// $1 id, $2 repository_id, $3 change_id, $4 kind, $5 branch, $6 head_sha,
    /// $7 base_sha, $8 producer, $9 producer_version, $10 schema_version,
    /// $11 report_digest, $12 report_url, $13 policy_digest, $14 verdict,
    /// $15 summary, $16 started_at, $17 completed_at.
    pub const UPSERT_RUN: &str = "\
INSERT INTO qa_runs (id, repository_id, change_id, kind, branch, head_sha, base_sha, producer, \
producer_version, schema_version, report_digest, report_url, policy_digest, verdict, summary, \
started_at, completed_at) \
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
ON CONFLICT (id) DO UPDATE SET \
verdict = EXCLUDED.verdict, summary = EXCLUDED.summary, completed_at = EXCLUDED.completed_at, \
report_url = COALESCE(EXCLUDED.report_url, qa_runs.report_url), \
change_id = COALESCE(EXCLUDED.change_id, qa_runs.change_id)";

    /// $1 run_id, $2 target_key, $3 snapshot_id, $4 status, $5 name,
    /// $6 viewport_name, $7 viewport_width, $8 viewport_height, $9 theme,
    /// $10 locale, $11 baseline_blake3, $12 current_blake3, $13 baseline_branch,
    /// $14 region_count, $15 changed_pixels, $16 changed_percentage, $17 body.
    pub const UPSERT_VISUAL: &str = "\
INSERT INTO qa_visual_results (run_id, target_key, snapshot_id, status, name, viewport_name, \
viewport_width, viewport_height, theme, locale, baseline_blake3, current_blake3, baseline_branch, \
region_count, changed_pixels, changed_percentage, body) \
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
ON CONFLICT (run_id, target_key) DO UPDATE SET \
snapshot_id = EXCLUDED.snapshot_id, status = EXCLUDED.status, baseline_blake3 = EXCLUDED.baseline_blake3, \
current_blake3 = EXCLUDED.current_blake3, baseline_branch = EXCLUDED.baseline_branch, \
region_count = EXCLUDED.region_count, changed_pixels = EXCLUDED.changed_pixels, \
changed_percentage = EXCLUDED.changed_percentage, body = EXCLUDED.body";

    /// $1 id, $2 run_id, $3 kind, $4 rule, $5 severity, $6 sc, $7 level,
    /// $8 location, $9 message, $10 fingerprint, $11 suppressed,
    /// $12 suppression_reason, $13 suppression_expires, $14 body.
    pub const UPSERT_FINDING: &str = "\
INSERT INTO qa_findings (id, run_id, kind, rule, severity, sc, level, location, message, \
fingerprint, suppressed, suppression_reason, suppression_expires, body) \
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
ON CONFLICT (id) DO UPDATE SET \
severity = EXCLUDED.severity, suppressed = EXCLUDED.suppressed, \
suppression_reason = EXCLUDED.suppression_reason, suppression_expires = EXCLUDED.suppression_expires, \
body = EXCLUDED.body";

    /// $1 id, $2 repository_id, $3 branch, $4 target_key, $5 name,
    /// $6 viewport_name, $7 viewport_width, $8 viewport_height, $9 theme,
    /// $10 locale, $11 content_blake3, $12 width, $13 height, $14 snapshot_id,
    /// $15 status, $16 proposed_by, $17 proposed_at, $18 decided_by,
    /// $19 decided_at, $20 reason, $21 replaces_blake3, $22 source_run,
    /// $23 change_id, $24 promoted_from, $25 promoted_sha, $26 created_at.
    ///
    /// `DO NOTHING`: a candidate never overwrites an existing row, so a replayed
    /// report cannot reset a decision.
    pub const INSERT_BASELINE: &str = "\
INSERT INTO qa_baselines (id, repository_id, branch, target_key, name, viewport_name, \
viewport_width, viewport_height, theme, locale, content_blake3, width, height, snapshot_id, status, \
proposed_by, proposed_at, decided_by, decided_at, reason, replaces_blake3, source_run, change_id, \
promoted_from, promoted_sha, created_at) \
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, \
$20, $21, $22, $23, $24, $25, $26) \
ON CONFLICT DO NOTHING";

    /// Same parameters as [`INSERT_BASELINE`]. Promotion onto the default
    /// branch: insert accepted, or upgrade an *undecided* row; a decided row
    /// is never touched (the `WHERE` makes the update a no-op).
    pub const PROMOTE_BASELINE: &str = "\
INSERT INTO qa_baselines (id, repository_id, branch, target_key, name, viewport_name, \
viewport_width, viewport_height, theme, locale, content_blake3, width, height, snapshot_id, status, \
proposed_by, proposed_at, decided_by, decided_at, reason, replaces_blake3, source_run, change_id, \
promoted_from, promoted_sha, created_at) \
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, \
$20, $21, $22, $23, $24, $25, $26) \
ON CONFLICT (id) DO UPDATE SET \
status = EXCLUDED.status, decided_by = EXCLUDED.decided_by, decided_at = EXCLUDED.decided_at, \
reason = COALESCE(EXCLUDED.reason, qa_baselines.reason), promoted_from = EXCLUDED.promoted_from, \
promoted_sha = EXCLUDED.promoted_sha \
WHERE qa_baselines.status IN ('pending', 'proposed')";

    /// $1 id, $2 proposed_by, $3 proposed_at, $4 reason. Affects 0 rows when
    /// the baseline is decided or missing.
    pub const PROPOSE_BASELINE: &str = "\
UPDATE qa_baselines SET status = 'proposed', proposed_by = $2, proposed_at = $3, \
reason = COALESCE($4, reason) \
WHERE id = $1 AND status IN ('pending', 'proposed')";

    /// $1 id, $2 status ('accepted'|'rejected'), $3 decided_by (`human_*`),
    /// $4 decided_at, $5 reason. Affects 0 rows when already decided or missing.
    pub const DECIDE_BASELINE: &str = "\
UPDATE qa_baselines SET status = $2, decided_by = $3, decided_at = $4, \
reason = COALESCE($5, reason) \
WHERE id = $1 AND status IN ('pending', 'proposed')";

    pub const SELECT_BASELINE: &str = "SELECT * FROM qa_baselines WHERE id = $1";

    /// $1 repository_id, $2 branch, $3 target_key.
    pub const SELECT_CURRENT_BASELINE: &str = "\
SELECT * FROM qa_baselines \
WHERE repository_id = $1 AND branch = $2 AND target_key = $3 AND status = 'accepted' \
ORDER BY decided_at DESC, id DESC LIMIT 1";

    /// $1 repository_id, $2 branch, $3 status, $4 change_id; each may be NULL
    /// for \"any\".
    pub const LIST_BASELINES: &str = "\
SELECT * FROM qa_baselines \
WHERE ($1::text IS NULL OR repository_id = $1) AND ($2::text IS NULL OR branch = $2) \
AND ($3::text IS NULL OR status = $3) AND ($4::text IS NULL OR change_id = $4) \
ORDER BY created_at, id";

    pub const SELECT_RUN: &str = "SELECT * FROM qa_runs WHERE id = $1";

    /// $1 repository_id, $2 head_sha, $3 kind.
    pub const SELECT_LATEST_RUN: &str = "\
SELECT * FROM qa_runs WHERE repository_id = $1 AND head_sha = $2 AND kind = $3 \
ORDER BY completed_at DESC, id DESC LIMIT 1";

    pub const SELECT_RUNS_FOR_CHANGE: &str =
        "SELECT * FROM qa_runs WHERE change_id = $1 ORDER BY completed_at DESC, id DESC";

    pub const SELECT_VISUAL_FOR_RUN: &str =
        "SELECT * FROM qa_visual_results WHERE run_id = $1 ORDER BY target_key";

    pub const SELECT_FINDINGS_FOR_RUN: &str = "SELECT * FROM qa_findings WHERE run_id = $1 ORDER BY id";

    /// $1 repository_id, $2 head_sha, $3 kind, $4 run_id, $5 verdict,
    /// $6 description, $7 target_url, $8 published_at, $9 failed_attempts,
    /// $10 last_error.
    pub const UPSERT_PUBLICATION: &str = "\
INSERT INTO qa_publications (repository_id, head_sha, kind, run_id, verdict, description, target_url, \
published_at, failed_attempts, last_error) \
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
ON CONFLICT (repository_id, head_sha, kind) DO UPDATE SET \
run_id = EXCLUDED.run_id, verdict = EXCLUDED.verdict, description = EXCLUDED.description, \
target_url = EXCLUDED.target_url, published_at = EXCLUDED.published_at, \
failed_attempts = EXCLUDED.failed_attempts, last_error = EXCLUDED.last_error";

    /// $1 repository_id, $2 head_sha, $3 kind.
    pub const SELECT_PUBLICATION: &str =
        "SELECT * FROM qa_publications WHERE repository_id = $1 AND head_sha = $2 AND kind = $3";

    /// $1 cutoff. Deletes runs completed before the cutoff, keeping the
    /// newest run per repository/branch/kind. Results and findings go by
    /// `ON DELETE CASCADE`; baselines keep their row (`source_run` is set to
    /// NULL by the foreign key).
    pub const PURGE_RUNS: &str = "\
DELETE FROM qa_runs r WHERE r.completed_at < $1 AND EXISTS (\
SELECT 1 FROM qa_runs n WHERE n.repository_id = r.repository_id AND n.branch = r.branch \
AND n.kind = r.kind AND (n.completed_at, n.id) > (r.completed_at, r.id))";

    /// Every statement, by name (used by the SQL smoke script and the static
    /// schema check).
    pub const ALL: &[(&str, &str)] = &[
        ("upsert_run", UPSERT_RUN),
        ("upsert_visual", UPSERT_VISUAL),
        ("upsert_finding", UPSERT_FINDING),
        ("insert_baseline", INSERT_BASELINE),
        ("promote_baseline", PROMOTE_BASELINE),
        ("propose_baseline", PROPOSE_BASELINE),
        ("decide_baseline", DECIDE_BASELINE),
        ("select_baseline", SELECT_BASELINE),
        ("select_current_baseline", SELECT_CURRENT_BASELINE),
        ("list_baselines", LIST_BASELINES),
        ("select_run", SELECT_RUN),
        ("select_latest_run", SELECT_LATEST_RUN),
        ("select_runs_for_change", SELECT_RUNS_FOR_CHANGE),
        ("select_visual_for_run", SELECT_VISUAL_FOR_RUN),
        ("select_findings_for_run", SELECT_FINDINGS_FOR_RUN),
        ("upsert_publication", UPSERT_PUBLICATION),
        ("select_publication", SELECT_PUBLICATION),
        ("purge_runs", PURGE_RUNS),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn ts(day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, day, 12, 0, 0).unwrap()
    }

    fn run(id: &str, branch: &str, kind: &str, day: u32) -> QaRunRow {
        QaRunRow {
            id: id.into(),
            repository_id: "repo_1".into(),
            change_id: Some("chg_1".into()),
            kind: kind.into(),
            branch: branch.into(),
            head_sha: "abcdef0".into(),
            base_sha: Some("1234567".into()),
            producer: "ptyktos-qa".into(),
            producer_version: "1".into(),
            schema_version: "1.0".into(),
            report_digest: "sha256:aa".into(),
            report_url: None,
            policy_digest: "sha256:bb".into(),
            verdict: "failed".into(),
            summary: serde_json::json!({}),
            started_at: ts(day),
            completed_at: ts(day),
        }
    }

    fn baseline(id: &str, status: &str) -> QaBaselineRow {
        QaBaselineRow {
            id: id.into(),
            repository_id: "repo_1".into(),
            branch: "feat/x".into(),
            target_key: "home\u{1f}1280x720\u{1f}light\u{1f}en-US".into(),
            name: "home".into(),
            viewport_name: "desktop".into(),
            viewport_width: 1280,
            viewport_height: 720,
            theme: "light".into(),
            locale: "en-US".into(),
            content_blake3: format!("{id:0<64}").replace('_', "0")[..64].to_owned(),
            width: 1280,
            height: 720,
            snapshot_id: "snap_1".into(),
            status: status.into(),
            proposed_by: None,
            proposed_at: None,
            decided_by: None,
            decided_at: None,
            reason: None,
            replaces_blake3: None,
            source_run: None,
            change_id: Some("chg_1".into()),
            promoted_from: None,
            promoted_sha: None,
            created_at: ts(1),
        }
    }

    #[test]
    fn run_upsert_is_idempotent_and_updates_the_verdict() {
        let s = InMemoryQaRowStore::new();
        s.upsert_run(run("qarun_a", "feat/x", "visual_regression", 1))
            .unwrap();
        let mut again = run("qarun_a", "feat/x", "visual_regression", 2);
        again.verdict = "passed".into();
        again.report_url = Some("https://ci/r".into());
        s.upsert_run(again.clone()).unwrap();
        s.upsert_run(again).unwrap();
        let got = s.get_run("qarun_a").unwrap().unwrap();
        assert_eq!(got.verdict, "passed");
        assert_eq!(got.completed_at, ts(2));
        assert_eq!(got.started_at, ts(1), "start time is not rewritten");
        assert_eq!(got.report_url.as_deref(), Some("https://ci/r"));
        assert_eq!(s.runs_for_change("chg_1").unwrap().len(), 1);
    }

    #[test]
    fn children_require_a_parent_run() {
        let s = InMemoryQaRowStore::new();
        let v = QaVisualRow {
            run_id: "qarun_missing".into(),
            target_key: "t".into(),
            snapshot_id: "snap_1".into(),
            status: "changed".into(),
            name: "home".into(),
            viewport_name: String::new(),
            viewport_width: 1,
            viewport_height: 1,
            theme: "light".into(),
            locale: "en".into(),
            baseline_blake3: None,
            current_blake3: None,
            baseline_branch: None,
            region_count: None,
            changed_pixels: None,
            changed_percentage: None,
            body: serde_json::json!({}),
        };
        assert!(matches!(s.upsert_visual(v), Err(QaStoreError::MissingParent(_))));
    }

    #[test]
    fn candidates_never_overwrite_and_replays_are_no_ops() {
        let s = InMemoryQaRowStore::new();
        assert_eq!(
            s.insert_baseline(baseline("bsl_a", "pending")).unwrap(),
            InsertOutcome::Inserted
        );
        s.record_decision("bsl_a", "accepted", "human_alice", ts(3), Some("intended"))
            .unwrap();
        // A replayed report re-inserts the candidate as pending: must not reset the decision.
        assert_eq!(
            s.insert_baseline(baseline("bsl_a", "pending")).unwrap(),
            InsertOutcome::AlreadyPresent
        );
        let b = s.get_baseline("bsl_a").unwrap().unwrap();
        assert_eq!(b.status, "accepted");
        assert_eq!(b.decided_by.as_deref(), Some("human_alice"));
    }

    #[test]
    fn decisions_are_human_only_and_final() {
        let s = InMemoryQaRowStore::new();
        s.insert_baseline(baseline("bsl_a", "pending")).unwrap();
        // Non-human deciders are rejected by the store itself (mirrors the CHECK).
        for bad in ["service://agent-proposer", "agent-proposer", "", "alice"] {
            assert!(
                s.record_decision("bsl_a", "accepted", bad, ts(2), None).is_err(),
                "{bad}"
            );
        }
        assert!(s
            .record_decision("bsl_a", "pending", "human_alice", ts(2), None)
            .is_err());
        assert_eq!(s.get_baseline("bsl_a").unwrap().unwrap().status, "pending");

        assert_eq!(
            s.record_decision("bsl_a", "rejected", "human_alice", ts(2), Some("regression"))
                .unwrap(),
            UpdateOutcome::Applied
        );
        // Final: another human cannot flip it.
        assert_eq!(
            s.record_decision("bsl_a", "accepted", "human_bob", ts(3), None)
                .unwrap(),
            UpdateOutcome::AlreadyDecided {
                status: "rejected".into(),
                decided_by: Some("human_alice".into())
            }
        );
        assert_eq!(
            s.record_proposal("bsl_a", "agent-proposer", ts(4), None).unwrap(),
            UpdateOutcome::AlreadyDecided {
                status: "rejected".into(),
                decided_by: Some("human_alice".into())
            }
        );
        assert_eq!(
            s.record_decision("bsl_missing", "accepted", "human_alice", ts(2), None)
                .unwrap(),
            UpdateOutcome::NotFound
        );
    }

    #[test]
    fn proposals_keep_the_baseline_undecided() {
        let s = InMemoryQaRowStore::new();
        s.insert_baseline(baseline("bsl_a", "pending")).unwrap();
        assert_eq!(
            s.record_proposal("bsl_a", "agent-proposer", ts(2), Some("looks intended"))
                .unwrap(),
            UpdateOutcome::Applied
        );
        let b = s.get_baseline("bsl_a").unwrap().unwrap();
        assert_eq!(b.status, "proposed");
        assert_eq!(b.proposed_by.as_deref(), Some("agent-proposer"));
        assert!(b.decided_by.is_none());
        assert!(s
            .current_baseline("repo_1", "feat/x", &b.target_key)
            .unwrap()
            .is_none());
        s.record_decision("bsl_a", "accepted", "human_alice", ts(3), None)
            .unwrap();
        assert_eq!(
            s.current_baseline("repo_1", "feat/x", &b.target_key)
                .unwrap()
                .unwrap()
                .id,
            "bsl_a"
        );
    }

    #[test]
    fn insert_enforces_the_human_decision_constraint() {
        let s = InMemoryQaRowStore::new();
        let mut b = baseline("bsl_a", "accepted");
        b.decided_by = Some("agent-proposer".into());
        b.decided_at = Some(ts(2));
        assert!(s.insert_baseline(b).is_err());
        assert!(
            s.insert_baseline(baseline("bsl_b", "accepted")).is_err(),
            "accepted without decider"
        );
        let mut p = baseline("bsl_c", "proposed");
        assert!(s.insert_baseline(p.clone()).is_err(), "proposed needs a proposer");
        p.proposed_by = Some("agent-proposer".into());
        p.proposed_at = Some(ts(1));
        assert!(s.insert_baseline(p).is_ok());
    }

    #[test]
    fn promotion_upgrades_undecided_but_never_touches_decided() {
        let s = InMemoryQaRowStore::new();
        let mut promoted = baseline("bsl_main", "accepted");
        promoted.branch = "main".into();
        promoted.decided_by = Some("human_alice".into());
        promoted.decided_at = Some(ts(5));
        promoted.promoted_from = Some("bsl_a".into());
        assert_eq!(
            s.upsert_promoted_baseline(promoted.clone()).unwrap(),
            UpdateOutcome::Applied
        );
        // Replay: now decided, so a no-op report.
        assert!(matches!(
            s.upsert_promoted_baseline(promoted.clone()).unwrap(),
            UpdateOutcome::AlreadyDecided { .. }
        ));
        // An undecided row with the same id is upgraded.
        let mut pending = baseline("bsl_main2", "pending");
        pending.branch = "main".into();
        s.insert_baseline(pending).unwrap();
        let mut up = promoted;
        up.id = "bsl_main2".into();
        up.content_blake3 = baseline("bsl_main2", "pending").content_blake3;
        assert_eq!(s.upsert_promoted_baseline(up).unwrap(), UpdateOutcome::Applied);
        assert_eq!(s.get_baseline("bsl_main2").unwrap().unwrap().status, "accepted");
    }

    #[test]
    fn list_and_current_baseline_filters() {
        let s = InMemoryQaRowStore::new();
        s.insert_baseline(baseline("bsl_a", "pending")).unwrap();
        let mut b = baseline("bsl_b", "pending");
        b.change_id = Some("chg_2".into());
        s.insert_baseline(b).unwrap();
        let f = |change: Option<&str>, status: Option<&str>| BaselineFilter {
            repository_id: Some("repo_1".into()),
            branch: None,
            change_id: change.map(str::to_owned),
            status: status.map(str::to_owned),
        };
        assert_eq!(s.list_baselines(&f(None, None)).unwrap().len(), 2);
        assert_eq!(
            s.list_baselines(&f(Some("chg_2"), Some("pending")))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            s.list_baselines(&f(Some("chg_2"), Some("accepted")))
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn publications_upsert_by_repo_head_kind() {
        let s = InMemoryQaRowStore::new();
        let row = QaPublicationRow {
            repository_id: "repo_1".into(),
            head_sha: "abcdef0".into(),
            kind: "visual_regression".into(),
            run_id: "qarun_1".into(),
            verdict: "failed".into(),
            description: "d".into(),
            target_url: None,
            published_at: ts(1),
            failed_attempts: 0,
            last_error: None,
        };
        s.upsert_publication(row.clone()).unwrap();
        let mut newer = row.clone();
        newer.verdict = "passed".into();
        s.upsert_publication(newer).unwrap();
        let got = s
            .get_publication("repo_1", "abcdef0", "visual_regression")
            .unwrap()
            .unwrap();
        assert_eq!(got.verdict, "passed");
        assert!(s
            .get_publication("repo_1", "abcdef0", "web_security_scan")
            .unwrap()
            .is_none());
        let mut bad = row;
        bad.failed_attempts = -1;
        assert!(s.upsert_publication(bad).is_err());
    }

    #[test]
    fn retention_floor_and_purge_keep_the_newest_run() {
        assert!(QaRetention::new(30).is_err());
        let policy = QaRetention::new(100).unwrap();
        assert_eq!(QaRetention::default().keep_days(), 365);

        let s = InMemoryQaRowStore::new();
        // Three old visual runs on one branch, one old a11y run on another, one fresh run.
        s.upsert_run(run("qarun_1", "feat/x", "visual_regression", 1))
            .unwrap();
        s.upsert_run(run("qarun_2", "feat/x", "visual_regression", 2))
            .unwrap();
        s.upsert_run(run("qarun_3", "feat/x", "visual_regression", 3))
            .unwrap();
        s.upsert_run(run("qarun_4", "feat/x", "accessibility_audit", 1))
            .unwrap();
        let mut fresh = run("qarun_5", "feat/y", "visual_regression", 1);
        fresh.completed_at = ts(1) + Duration::days(300);
        s.upsert_run(fresh).unwrap();
        s.upsert_findings(vec![QaFindingRow {
            id: "qafind_1".into(),
            run_id: "qarun_1".into(),
            kind: "accessibility_audit".into(),
            rule: "r".into(),
            severity: None,
            sc: None,
            level: None,
            location: None,
            message: None,
            fingerprint: "f".into(),
            suppressed: false,
            suppression_reason: None,
            suppression_expires: None,
            body: serde_json::json!({}),
        }])
        .unwrap();
        let mut b = baseline("bsl_a", "pending");
        b.source_run = Some("qarun_1".into());
        s.insert_baseline(b).unwrap();

        let now = ts(1) + Duration::days(300);
        let report = s.purge_runs(&policy, now).unwrap();
        // qarun_1 and qarun_2 go; qarun_3 (newest visual on feat/x) and qarun_4
        // (the only a11y run) are kept even though they are past the cutoff.
        assert_eq!(report.runs_purged, 2);
        assert!(s.get_run("qarun_1").unwrap().is_none());
        assert!(s.get_run("qarun_3").unwrap().is_some());
        assert!(s.get_run("qarun_4").unwrap().is_some());
        assert!(s.get_run("qarun_5").unwrap().is_some());
        assert!(
            s.findings_for_run("qarun_1").unwrap().is_empty(),
            "children cascade"
        );
        // Baselines survive; only the run link is dropped.
        let b = s.get_baseline("bsl_a").unwrap().unwrap();
        assert!(b.source_run.is_none());
        // Idempotent.
        assert_eq!(s.purge_runs(&policy, now).unwrap().runs_purged, 0);
    }

    // ---- static schema check: SQL <-> migration -------------------------------

    const MIGRATION: &str = include_str!("../../migrations/20260101000002_qa_checks.sql");

    /// table name -> column names, parsed from the `CREATE TABLE` blocks.
    fn schema() -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        let mut current: Option<(String, Vec<String>)> = None;
        for line in MIGRATION.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("CREATE TABLE IF NOT EXISTS ") {
                let name = rest.split_whitespace().next().unwrap_or("").to_owned();
                current = Some((name, Vec::new()));
                continue;
            }
            if let Some((name, cols)) = current.as_mut() {
                if t.starts_with(");") {
                    out.insert(name.clone(), std::mem::take(cols));
                    current = None;
                    continue;
                }
                let first = t.split_whitespace().next().unwrap_or("");
                let is_col = first.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && ![
                        "constraint",
                        "unique",
                        "primary",
                        "check",
                        "foreign",
                        "and",
                        "or",
                        "not",
                    ]
                    .contains(&first)
                    && !t.starts_with("--")
                    && !first.starts_with('(')
                    && !t.starts_with("CHECK")
                    && !t.starts_with("AND")
                    && !t.starts_with("OR");
                if is_col && !t.starts_with("(") && t.contains(' ') && !first.ends_with(',') {
                    cols.push(first.to_owned());
                }
            }
        }
        out
    }

    #[test]
    fn migration_declares_the_four_qa_tables() {
        let s = schema();
        for t in ["qa_runs", "qa_visual_results", "qa_baselines", "qa_findings"] {
            assert!(s.contains_key(t), "missing table {t}: {:?}", s.keys());
        }
        assert!(s["qa_baselines"].contains(&"decided_by".to_owned()));
        assert!(s["qa_baselines"].contains(&"content_blake3".to_owned()));
        assert!(!s["qa_baselines"]
            .iter()
            .any(|c| c == "constraint" || c == "unique"));
    }

    #[test]
    fn every_column_named_in_an_insert_exists_in_the_migration() {
        let s = schema();
        for (name, stmt) in sql::ALL {
            let Some(rest) = stmt.strip_prefix("INSERT INTO ") else {
                continue;
            };
            let table = rest.split_whitespace().next().unwrap();
            let cols_src = &rest[rest.find('(').unwrap() + 1..rest.find(')').unwrap()];
            let cols: Vec<&str> = cols_src.split(',').map(str::trim).collect();
            let known = s
                .get(table)
                .unwrap_or_else(|| panic!("{name}: unknown table {table}"));
            for c in &cols {
                assert!(
                    known.iter().any(|k| k == c),
                    "{name}: {table}.{c} is not in the migration"
                );
            }
            // Placeholders $1..$n, one per column, in order.
            let values_src = &rest[rest.find("VALUES (").unwrap() + 8..];
            let values_src = &values_src[..values_src.find(')').unwrap()];
            let placeholders: Vec<String> = values_src
                .split(',')
                .map(|p| p.split_whitespace().collect::<String>())
                .collect();
            let expected: Vec<String> = (1..=cols.len()).map(|i| format!("${i}")).collect();
            assert_eq!(
                placeholders, expected,
                "{name}: placeholders do not match columns"
            );
        }
    }

    #[test]
    fn every_table_named_by_a_statement_exists() {
        let s = schema();
        for (name, stmt) in sql::ALL {
            let words: Vec<&str> = stmt.split_whitespace().collect();
            let mut seen = 0;
            for pair in words.windows(2) {
                if matches!(pair[0], "FROM" | "INTO" | "UPDATE") && pair[1] != "SET" {
                    seen += 1;
                    assert!(s.contains_key(pair[1]), "{name}: unknown table `{}`", pair[1]);
                }
            }
            assert!(seen > 0, "{name}: no table reference found");
        }
    }

    #[test]
    fn selected_and_updated_columns_exist() {
        let s = schema();
        let known: Vec<&String> = s.values().flatten().collect();
        for (name, stmt) in sql::ALL {
            // Bare identifiers directly before `=` / after `ORDER BY` / `SET`.
            for w in stmt.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
                let col = w.rsplit('.').next().unwrap_or(w);
                if col.ends_with("_id") || col.ends_with("_blake3") || col.ends_with("_at") {
                    assert!(
                        known.iter().any(|k| k.as_str() == col),
                        "{name}: column `{col}` is not in the migration"
                    );
                }
            }
        }
    }

    #[test]
    fn migration_enforces_human_only_decisions_and_final_decisions() {
        assert!(MIGRATION.contains("qa_baselines_human_decision_chk"));
        assert!(MIGRATION.contains("LEFT(decided_by, 6) = 'human_'"));
        assert!(MIGRATION.contains("qa_baselines_decision_is_final"));
        assert!(MIGRATION.contains("UNIQUE (repository_id, branch, target_key, content_blake3)"));
    }

    /// Writes `PREPARE <name> AS <statement>;` lines for the smoke script when
    /// `CARETAKER_DUMP_QA_SQL` names an output path; otherwise just checks the
    /// statements are single statements.
    #[test]
    fn dump_statements_for_psql() {
        let mut out = String::new();
        for (name, stmt) in sql::ALL {
            assert!(!stmt.contains(';'), "{name} must be a single statement");
            out.push_str(&format!("PREPARE {name} AS {stmt};\n"));
        }
        if let Ok(path) = std::env::var("CARETAKER_DUMP_QA_SQL") {
            std::fs::write(path, out).unwrap();
        }
    }
}
