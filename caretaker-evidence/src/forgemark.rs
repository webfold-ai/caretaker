//! Reader for [`forgemark`](https://github.com/entireio/forgemark) result
//! documents, projected onto [`ForgeBenchResult`] evidence events.
//!
//! ForgeMark is an **external, Go** benchmark that measures a smart-HTTP
//! git forge's sustained push/clone throughput (README §"What it
//! measures"). caretaker measures its own overhead above that ceiling
//! (`benchmarks/README.md`), so a forge-transport number is the
//! denominator of every per-tenant rate-limit decision the daemon makes.
//! The number is therefore an audit record, not a log line: it flows
//! through the same signed, append-only stream as everything else, as
//! §3.13 of `docs/COMPLIANCE.md`.
//!
//! Two on-disk shapes exist, both documented in forgemark's
//! `internal/results/results.go`:
//!
//! * **format 1** (no `format` field) — what the CLI writes:
//!   top-level `target` + `levels`.
//! * **format 2** (`format: 2`) — what `forgemark serve` writes:
//!   `targets[]`, each with its own `name`/`label`/`levels`, plus the
//!   1-second live `series`.
//!
//! Both normalise to the same event shape. The live `series` is
//! deliberately **not** projected: it is a rendering aid, and the
//! per-level aggregates in `levels` are the measured facts.
//!
//! ## Fail-closed posture
//!
//! A benchmark document is operator-supplied input. Every projection is
//! validated before an event is produced; a malformed level aborts the
//! whole document rather than emitting a plausible-looking number with
//! a hole in it. A target URL carrying embedded credentials is
//! **rejected**, not redacted — forgemark takes its credential from
//! `-token-file` / `$ACCESS_TOKEN` as basic-auth, so credentials in the
//! `target` field mean the input was tampered with or hand-written by
//! someone who misunderstood the flags.
//!
//! Primary sources: `README.md`, `internal/results/results.go`,
//! `internal/bench/stats.go` (pinned at
//! `https://github.com/entireio/forgemark`, read 2026-10-05).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::instrument;

use super::{EvidenceEvent, ForgeBenchResult};

/// A stored ForgeMark run, either on-disk shape. Exactly one of
/// `targets` (format 2) or `target` + `levels` (format 1) is populated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultDoc {
    /// 2 for server-written docs; absent/0 = legacy CLI doc.
    #[serde(default)]
    pub format: u32,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub strategy: String,
    #[serde(default)]
    pub duration: String,
    #[serde(default)]
    pub warmup: String,
    /// Human-readable commit shape, e.g. `"1-10 x 2048B"`.
    #[serde(default)]
    pub commit: String,

    // ---- format 2 ----
    #[serde(default)]
    pub targets: Vec<TargetResult>,

    // ---- format 1 (legacy CLI) ----
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub repo_count: u32,
    #[serde(default)]
    pub levels: Vec<LevelResult>,
}

/// One target's outcome inside a format-2 doc.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetResult {
    pub name: String,
    #[serde(default)]
    pub label: String,
    /// Fatal target error, if the target died mid-run.
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub levels: Vec<LevelResult>,
}

/// One concurrency level's measured result. Field names and types are
/// forgemark's `bench.LevelResult` verbatim (`internal/bench/stats.go`);
/// `omitempty` fields are the read-side ones, absent on push runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LevelResult {
    pub concurrency: i64,
    #[serde(default)]
    pub strategy: String,
    #[serde(default)]
    pub repos: u32,
    #[serde(default)]
    pub nodes: u32,
    #[serde(default)]
    pub window_sec: f64,
    /// Attempts in the measured window; the clone strategy's primary op count.
    #[serde(default)]
    pub pushes: u64,
    /// Successful primary operations.
    #[serde(default)]
    pub ok: u64,
    #[serde(default)]
    pub cas_failures: u64,
    #[serde(default)]
    pub other_errors: u64,
    #[serde(default)]
    pub ops_per_sec: f64,
    #[serde(default)]
    pub p50_ms: f64,
    #[serde(default)]
    pub p95_ms: f64,
    #[serde(default)]
    pub p99_ms: f64,
    #[serde(default)]
    pub max_ms: f64,
    #[serde(default)]
    pub commit_files: String,

    // ---- read side (clone / session strategies) ----
    #[serde(default)]
    pub clone_ok: u64,
    #[serde(default)]
    pub clone_errors: u64,
    #[serde(default)]
    pub clone_p50_ms: f64,
    #[serde(default)]
    pub clone_p95_ms: f64,
    #[serde(default)]
    pub clone_p99_ms: f64,

    /// Distinct normalised error messages with occurrence counts.
    #[serde(default)]
    pub error_messages: Vec<ErrGroup>,
}

/// One distinct error message and how often it occurred.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrGroup {
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub count: u64,
}

/// Failures raised while projecting a ForgeMark document onto evidence.
///
/// Every variant means "no event was emitted for this document".
#[derive(Debug, Error)]
pub enum ForgemarkError {
    #[error("forgemark doc is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("forgemark doc has no run_id")]
    MissingRunId,

    #[error("forgemark doc has no measured levels")]
    NoLevels,

    #[error("forgemark level {level} is invalid: {reason}")]
    InvalidLevel { level: usize, reason: String },

    /// The `target` field is not a plain origin. The secret is never
    /// echoed into the error.
    #[error("forgemark target is not a bare http(s) origin")]
    InvalidTarget,
}

/// Parse a ForgeMark result document from disk / stdin and project every
/// measured level onto one [`ForgeBenchResult`].
///
/// Fails closed: any invalid level, an empty level set, a missing
/// `run_id`, or a target carrying credentials aborts with no partial
/// output, so an auditor never sees a half-projectioned run.
#[instrument(skip_all, err)]
pub fn events_from_json(
    raw: &str,
    ts: chrono::DateTime<chrono::Utc>,
    commit: &str,
) -> Result<Vec<ForgeBenchResult>, ForgemarkError> {
    let doc: ResultDoc = serde_json::from_str(raw)?;
    events_from_doc(&doc, ts, commit)
}

/// Project an already-parsed document onto evidence events. See
/// [`events_from_json`] for the failure semantics.
#[instrument(skip_all, err)]
pub fn events_from_doc(
    doc: &ResultDoc,
    ts: chrono::DateTime<chrono::Utc>,
    commit: &str,
) -> Result<Vec<ForgeBenchResult>, ForgemarkError> {
    if doc.run_id.trim().is_empty() {
        return Err(ForgemarkError::MissingRunId);
    }

    // Format 2 carries one name per target; format 1 has a single
    // top-level target. Normalising here keeps the rest of the
    // projection shape-agnostic.
    let views: Vec<(&str, &str, &[LevelResult])> = if !doc.targets.is_empty() {
        doc.targets
            .iter()
            .map(|t| {
                (
                    t.name.as_str(),
                    t.label.as_str(),
                    t.levels.as_slice(),
                )
            })
            .collect()
    } else {
        vec![(doc.target.as_str(), "", doc.levels.as_slice())]
    };

    let mut events = Vec::new();
    for (target, label, levels) in views {
        let origin = sanitise_target(target)?;
        for (idx, level) in levels.iter().enumerate() {
            validate_level(idx, level)?;
            events.push(ForgeBenchResult::from_level(
                ts,
                commit,
                &doc.run_id,
                &doc.strategy,
                &origin,
                label,
                level,
            ));
        }
    }

    if events.is_empty() {
        return Err(ForgemarkError::NoLevels);
    }
    Ok(events)
}

/// Convenience: parse and wrap each event in [`EvidenceEvent`] for the
/// sink.
pub fn evidence_events(
    raw: &str,
    ts: chrono::DateTime<chrono::Utc>,
    commit: &str,
) -> Result<Vec<EvidenceEvent>, ForgemarkError> {
    Ok(events_from_json(raw, ts, commit)?
        .into_iter()
        .map(EvidenceEvent::ForgeBench)
        .collect())
}

/// A `target` must be a bare `scheme://host[:port]` origin: no userinfo
/// (credentials), no query, no fragment, no path. forgemark never
/// emits anything else, so anything else means a hand-edited or
/// tampered document.
fn sanitise_target(target: &str) -> Result<String, ForgemarkError> {
    let trimmed = target.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or(ForgemarkError::InvalidTarget)?;
    if rest.is_empty() {
        return Err(ForgemarkError::InvalidTarget);
    }
    // Credentials never appear here in a real document; refuse rather
    // than scrub, so the operator finds out their input was wrong.
    if rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.contains('/') {
        return Err(ForgemarkError::InvalidTarget);
    }
    Ok(trimmed.to_owned())
}

/// A level with zero concurrency, a non-positive window, or a
/// negative / non-finite rate is not a measurement. Reject it rather
/// than emit a number that would be quoted as a forge's ceiling.
fn validate_level(idx: usize, level: &LevelResult) -> Result<(), ForgemarkError> {
    let reject = |reason: &str| ForgemarkError::InvalidLevel {
        level: idx,
        reason: reason.to_owned(),
    };
    if level.concurrency < 1 {
        return Err(reject("concurrency < 1"));
    }
    if !level.window_sec.is_finite() || level.window_sec <= 0.0 {
        return Err(reject("window_sec must be finite and > 0"));
    }
    if !level.ops_per_sec.is_finite() || level.ops_per_sec < 0.0 {
        return Err(reject("ops_per_sec must be finite and >= 0"));
    }
    for (name, v) in [
        ("p50_ms", level.p50_ms),
        ("p95_ms", level.p95_ms),
        ("p99_ms", level.p99_ms),
        ("max_ms", level.max_ms),
    ] {
        if !v.is_finite() || v < 0.0 {
            return Err(reject(&format!("{name} must be finite and >= 0")));
        }
    }
    if !level.clone_p50_ms.is_finite()
        || !level.clone_p95_ms.is_finite()
        || !level.clone_p99_ms.is_finite()
    {
        return Err(reject("clone latency must be finite"));
    }
    Ok(())
}