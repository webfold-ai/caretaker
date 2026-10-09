//! Policy-driven gating of QA reports.
//!
//! [`evaluate`] is a pure function: normalised report + policy +
//! suppressions + known baseline decisions + "today" in, verdict out. It
//! never trusts a producer-side "accepted" status as a human decision and it
//! fails closed (an unusable report is `Errored`, never `Passed`).

use std::collections::BTreeMap;

use chrono::NaiveDate;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::Digest as _;
use thiserror::Error;
use tracing::instrument;

use caretaker_domain::{
    A11yFinding, A11yLevel, A11ySeverity, BaselineStatus, Digest, QaKind, QaRunReport, QaSummary, QaVerdict,
    SecurityFinding, SecuritySeverity, Suppression, TargetKey, VisualCheckResult, VisualStatus,
};

/// Errors from loading gate policy or suppression files.
#[derive(Debug, Error)]
pub enum GateError {
    #[error("invalid QA gate policy: {0}")]
    Policy(String),

    #[error("invalid suppression file: {0}")]
    Suppressions(String),
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// What happens to a changed/new target nobody has decided on yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnreviewedMode {
    /// The check fails until a human accepts (default).
    #[default]
    Fail,
    /// The check is published `pending` (Argos-style "awaiting review").
    Pending,
}

/// What to do when the producer compared against a different baseline than
/// the one in effect at the change's merge-base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftMode {
    /// The target's result is an error (fails closed). Default.
    #[default]
    Error,
    /// Only a warning.
    Warn,
    /// Not checked.
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct VisualGate {
    /// A changed screenshot gates the change until a human accepts it.
    pub fail_on_change: bool,
    /// A target without a baseline gates the change until a human accepts it.
    pub fail_on_missing_baseline: bool,
    pub unreviewed: UnreviewedMode,
    /// A pull request is compared against the baseline in effect at its
    /// merge-base on the default branch (not the moving tip). When the
    /// producer reports a different baseline hash than caretaker's record for
    /// that merge-base, the comparison is not trustworthy.
    pub baseline_drift: DriftMode,
}

impl Default for VisualGate {
    fn default() -> Self {
        Self {
            fail_on_change: true,
            fail_on_missing_baseline: true,
            unreviewed: UnreviewedMode::Fail,
            baseline_drift: DriftMode::Error,
        }
    }
}

fn de_a11y_threshold<'de, D: Deserializer<'de>>(de: D) -> Result<Option<A11ySeverity>, D::Error> {
    let raw = String::deserialize(de)?;
    if raw.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    A11ySeverity::parse(&raw).map(Some).ok_or_else(|| {
        serde::de::Error::custom(format!(
            "unknown accessibility severity `{raw}` (minor|moderate|serious|critical|none)"
        ))
    })
}

fn ser_a11y_threshold<S: serde::Serializer>(v: &Option<A11ySeverity>, ser: S) -> Result<S::Ok, S::Error> {
    ser.serialize_str(v.map_or("none", A11ySeverity::as_str))
}

fn de_security_threshold<'de, D: Deserializer<'de>>(de: D) -> Result<Option<SecuritySeverity>, D::Error> {
    let raw = String::deserialize(de)?;
    if raw.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    SecuritySeverity::parse(&raw).map(Some).ok_or_else(|| {
        serde::de::Error::custom(format!(
            "unknown security severity `{raw}` (info|low|medium|high|critical|none)"
        ))
    })
}

fn ser_security_threshold<S: serde::Serializer>(
    v: &Option<SecuritySeverity>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    ser.serialize_str(v.map_or("none", SecuritySeverity::as_str))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct A11yGate {
    /// Findings at or above this severity gate. `"none"` disables gating.
    #[serde(deserialize_with = "de_a11y_threshold", serialize_with = "ser_a11y_threshold")]
    pub fail_at: Option<A11ySeverity>,
    /// WCAG conformance levels that count (default `A` and `AA`).
    pub levels: Vec<A11yLevel>,
    /// Advisory (heuristic) findings gate too. Default false: they need a
    /// human reading, not an automatic failure.
    pub include_advisory: bool,
}

impl Default for A11yGate {
    fn default() -> Self {
        Self {
            fail_at: Some(A11ySeverity::Serious),
            levels: vec![A11yLevel::A, A11yLevel::AA],
            include_advisory: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecurityGate {
    /// Findings at or above this severity gate (same scale as
    /// `sangsec-scan --fail-on`). `"none"` disables severity gating;
    /// unrated findings (custom rules) always gate, as in sangsec.
    #[serde(
        deserialize_with = "de_security_threshold",
        serialize_with = "ser_security_threshold"
    )]
    pub fail_on: Option<SecuritySeverity>,
}

impl Default for SecurityGate {
    fn default() -> Self {
        Self {
            fail_on: Some(SecuritySeverity::High),
        }
    }
}

/// The QA gate policy (`[visual]`, `[a11y]`, `[security]` tables).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct QaGatePolicy {
    pub visual: VisualGate,
    pub a11y: A11yGate,
    pub security: SecurityGate,
}

impl QaGatePolicy {
    /// Parse the policy from TOML. Unknown keys are rejected so a typo does
    /// not silently weaken a gate.
    #[instrument(skip(src), err)]
    pub fn from_toml(src: &str) -> Result<Self, GateError> {
        toml::from_str(src).map_err(|e| GateError::Policy(e.to_string()))
    }

    /// Stable digest of the effective policy (recorded on every run).
    pub fn digest(&self) -> Digest {
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        Digest::sha256_hex(&hex::encode(sha2::Sha256::digest(&canonical)))
    }
}

// ---------------------------------------------------------------------------
// Suppressions
// ---------------------------------------------------------------------------

/// One suppression. `expires` and `reason` are mandatory, so there is no
/// such thing as a permanent, unexplained suppression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionEntry {
    /// `accessibility_audit` or `web_security_scan`. Visual changes are not
    /// suppressed; they are decided through baselines.
    pub kind: QaKind,
    pub rule: String,
    /// Glob (`*`) over the visual target name (a11y only).
    #[serde(default)]
    pub target: Option<String>,
    /// Glob over the CSS selector (a11y only).
    #[serde(default)]
    pub selector: Option<String>,
    /// Glob over the page URL / file (security only).
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub evidence_contains: Option<String>,
    /// `YYYY-MM-DD`, valid through the end of that day (UTC). Must be quoted
    /// in TOML.
    pub expires: NaiveDate,
    pub reason: String,
}

/// A parsed suppression file.
///
/// ```toml
/// version = 1
///
/// [[suppression]]
/// kind = "web_security_scan"
/// rule = "SS-WEB-HDR-012"
/// location = "https://app.example.test/*"
/// expires = "2027-03-31"
/// reason = "Permissions-Policy rollout tracked in SEC-142"
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionSet {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, rename = "suppression")]
    pub entries: Vec<SuppressionEntry>,
}

fn default_version() -> u32 {
    1
}

impl SuppressionSet {
    #[instrument(skip(src), err)]
    pub fn from_toml(src: &str) -> Result<Self, GateError> {
        let set: SuppressionSet = toml::from_str(src).map_err(|e| GateError::Suppressions(e.to_string()))?;
        if set.version != 1 {
            return Err(GateError::Suppressions(format!(
                "unsupported suppression file version {} (supported: 1)",
                set.version
            )));
        }
        for (i, e) in set.entries.iter().enumerate() {
            let n = i + 1;
            if e.kind == QaKind::VisualRegression {
                return Err(GateError::Suppressions(format!(
                    "suppression #{n}: visual regressions are decided through baselines, not suppressed"
                )));
            }
            if e.rule.trim().is_empty() {
                return Err(GateError::Suppressions(format!(
                    "suppression #{n}: `rule` is empty"
                )));
            }
            if e.reason.trim().is_empty() {
                return Err(GateError::Suppressions(format!(
                    "suppression #{n}: `reason` is empty"
                )));
            }
        }
        Ok(set)
    }
}

/// Minimal `*` glob (no `?`, no classes): `*` matches any run of characters.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl SuppressionEntry {
    fn matches_a11y(&self, f: &A11yFinding) -> bool {
        self.kind == QaKind::AccessibilityAudit
            && self.rule == f.rule.as_str()
            && self
                .target
                .as_deref()
                .is_none_or(|g| f.target.as_ref().is_some_and(|t| glob_match(g, t.as_str())))
            && self
                .selector
                .as_deref()
                .is_none_or(|g| f.selector.as_deref().is_some_and(|s| glob_match(g, s)))
            && self
                .evidence_contains
                .as_deref()
                .is_none_or(|n| f.evidence.as_deref().is_some_and(|e| e.contains(n)) || f.message.contains(n))
    }

    fn matches_security(&self, f: &SecurityFinding) -> bool {
        self.kind == QaKind::WebSecurityScan
            && self.rule == f.rule.as_str()
            && self
                .location
                .as_deref()
                .is_none_or(|g| glob_match(g, &f.location))
            && self
                .evidence_contains
                .as_deref()
                .is_none_or(|n| f.evidence.as_deref().is_some_and(|e| e.contains(n)))
    }

    fn describe(&self) -> String {
        format!("{} {} (expires {})", self.kind, self.rule, self.expires)
    }
}

// ---------------------------------------------------------------------------
// Baseline decisions
// ---------------------------------------------------------------------------

/// Known baseline-candidate states, keyed by (target, candidate BLAKE3).
/// Built by the caller from the evidence store. Only a *human* `Accepted`
/// or `Rejected` entry changes the outcome; `Proposed` counts as undecided.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaselineDecisions {
    map: BTreeMap<(String, String), BaselineStatus>,
    /// target -> BLAKE3 of the baseline in effect at the merge-base.
    expected: BTreeMap<String, String>,
}

impl BaselineDecisions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, target: &TargetKey, content_blake3: &str, status: BaselineStatus) {
        self.map
            .insert((target.canonical(), content_blake3.to_owned()), status);
    }

    /// Record the baseline that was in effect at the merge-base for `target`.
    pub fn set_expected_baseline(&mut self, target: &TargetKey, content_blake3: &str) {
        self.expected
            .insert(target.canonical(), content_blake3.to_owned());
    }

    pub fn expected_baseline(&self, target: &TargetKey) -> Option<&str> {
        self.expected.get(&target.canonical()).map(String::as_str)
    }

    pub fn get(&self, target: &TargetKey, content_blake3: &str) -> Option<BaselineStatus> {
        self.map
            .get(&(target.canonical(), content_blake3.to_owned()))
            .copied()
    }
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

/// How one visual target came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisualOutcome {
    /// Matches the baseline, or a human accepted the candidate.
    Ok,
    /// Differs/new and no human has decided.
    Undecided,
    /// A human rejected the candidate.
    Rejected,
    /// Capture/compare failed or the result is unusable.
    Error,
    /// Changed/new but the policy does not gate it.
    NotGated,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualGateEntry {
    pub result: VisualCheckResult,
    /// The decision found for this exact candidate content, if any.
    pub decision: Option<BaselineStatus>,
    pub outcome: VisualOutcome,
}

/// The result of evaluating one [`QaKind`] of a report against policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QaEvaluation {
    pub kind: QaKind,
    pub verdict: QaVerdict,
    pub summary: QaSummary,
    /// Short, ordered human reasons for the verdict.
    pub reasons: Vec<String>,
    /// Non-fatal notes (expired suppressions, stale entries, producer warnings).
    pub warnings: Vec<String>,
    pub visual: Vec<VisualGateEntry>,
    /// Findings with `suppression` filled in where one matched.
    pub a11y: Vec<A11yFinding>,
    pub security: Vec<SecurityFinding>,
}

impl QaEvaluation {
    /// A concise one-line description for a forge status (<= 140 chars).
    /// Counts only, never finding text.
    pub fn status_description(&self) -> String {
        caretaker_domain::qa::describe_run(self.kind, self.verdict, &self.summary)
    }
}

/// Evaluate `kind` of `report` against `policy`.
///
/// `today` is injected (not read from the clock) so evaluation is
/// deterministic and testable; a suppression is honoured through the end of
/// its `expires` day.
pub fn evaluate(
    kind: QaKind,
    report: &QaRunReport,
    policy: &QaGatePolicy,
    suppressions: &SuppressionSet,
    decisions: &BaselineDecisions,
    today: NaiveDate,
) -> QaEvaluation {
    let mut eval = QaEvaluation {
        kind,
        verdict: QaVerdict::Passed,
        summary: QaSummary::default(),
        reasons: Vec::new(),
        warnings: report.warnings.clone(),
        visual: Vec::new(),
        a11y: Vec::new(),
        security: Vec::new(),
    };
    match kind {
        QaKind::VisualRegression => evaluate_visual(&mut eval, report, policy, decisions),
        QaKind::AccessibilityAudit => evaluate_a11y(&mut eval, report, policy, suppressions, today),
        QaKind::WebSecurityScan => evaluate_security(&mut eval, report, policy, suppressions, today),
    }
    if eval.verdict == QaVerdict::Errored {
        eval.summary.headline = eval.reasons.first().map(|r| r.chars().take(100).collect());
    }
    eval
}

fn raise(eval: &mut QaEvaluation, to: QaVerdict) {
    fn rank(v: QaVerdict) -> u8 {
        match v {
            QaVerdict::Passed => 0,
            QaVerdict::AwaitingReview => 1,
            QaVerdict::Failed => 2,
            QaVerdict::Errored => 3,
        }
    }
    if rank(to) > rank(eval.verdict) {
        eval.verdict = to;
    }
}

fn evaluate_visual(
    eval: &mut QaEvaluation,
    report: &QaRunReport,
    policy: &QaGatePolicy,
    decisions: &BaselineDecisions,
) {
    let mut seen: Vec<String> = Vec::new();
    if report.visual.is_empty() && report.targets.is_empty() {
        raise(eval, QaVerdict::Errored);
        eval.reasons
            .push("report contains no visual targets (an empty run is not a pass)".to_owned());
        return;
    }
    let (mut undecided, mut rejected, mut errors) = (0u32, 0u32, 0u32);
    for r in &report.visual {
        seen.push(r.target.canonical());
        eval.summary.targets += 1;
        let mut decision = None;
        let drift = baseline_drift(r, decisions, policy.visual.baseline_drift);
        if let Some(msg) = &drift {
            if policy.visual.baseline_drift == DriftMode::Warn {
                eval.warnings.push(msg.clone());
            }
        }
        let drifted = drift.is_some() && policy.visual.baseline_drift == DriftMode::Error;
        let outcome = match r.status {
            _ if drifted => {
                errors += 1;
                eval.reasons.push(drift.clone().unwrap_or_default());
                VisualOutcome::Error
            }
            VisualStatus::Passed => VisualOutcome::Ok,
            VisualStatus::Error => {
                errors += 1;
                eval.reasons.push(format!(
                    "{}: capture/compare error{}",
                    r.target.label(),
                    r.error.as_deref().map(|e| format!(": {e}")).unwrap_or_default()
                ));
                VisualOutcome::Error
            }
            status @ (VisualStatus::Changed | VisualStatus::New | VisualStatus::Accepted) => {
                if status == VisualStatus::New {
                    eval.summary.visual_new += 1;
                } else {
                    eval.summary.visual_changed += 1;
                }
                let gated = if status == VisualStatus::New {
                    policy.visual.fail_on_missing_baseline
                } else {
                    policy.visual.fail_on_change
                };
                match &r.current_blake3 {
                    None => {
                        errors += 1;
                        eval.reasons.push(format!(
                            "{}: {} result has no candidate hash",
                            r.target.label(),
                            r.status.as_str()
                        ));
                        VisualOutcome::Error
                    }
                    Some(hash) => {
                        decision = decisions.get(&r.target, hash.as_str());
                        match decision {
                            Some(BaselineStatus::Accepted) => VisualOutcome::Ok,
                            Some(BaselineStatus::Rejected) => {
                                rejected += 1;
                                VisualOutcome::Rejected
                            }
                            _ if !gated => VisualOutcome::NotGated,
                            _ => {
                                undecided += 1;
                                VisualOutcome::Undecided
                            }
                        }
                    }
                }
            }
        };
        eval.visual.push(VisualGateEntry {
            result: r.clone(),
            decision,
            outcome,
        });
    }
    for t in &report.targets {
        if !seen.contains(&t.canonical()) {
            errors += 1;
            eval.reasons.push(format!("{}: no result reported", t.label()));
        }
    }
    eval.summary.visual_errors = errors;
    eval.summary.awaiting_review = undecided;
    eval.summary.rejected = rejected;

    if errors > 0 {
        raise(eval, QaVerdict::Errored);
    }
    if rejected > 0 {
        raise(eval, QaVerdict::Failed);
        eval.reasons
            .push(format!("{rejected} baseline candidate(s) rejected by a human"));
    }
    if undecided > 0 {
        match policy.visual.unreviewed {
            UnreviewedMode::Fail => raise(eval, QaVerdict::Failed),
            UnreviewedMode::Pending => raise(eval, QaVerdict::AwaitingReview),
        }
        eval.reasons.push(format!(
            "{undecided} changed/new target(s) need a human baseline decision"
        ));
    }
}

/// Compare the baseline the producer used with the one caretaker records as
/// in effect at the merge-base. `None` = consistent (or nothing to compare).
fn baseline_drift(r: &VisualCheckResult, decisions: &BaselineDecisions, mode: DriftMode) -> Option<String> {
    if mode == DriftMode::Ignore || r.status == VisualStatus::Error {
        return None;
    }
    let expected = decisions.expected_baseline(&r.target)?;
    let used = r.baseline_blake3.as_ref().map(|h| h.as_str());
    (used != Some(expected)).then(|| {
        format!(
            "{}: compared against baseline {} but the baseline in effect at the merge-base is {}",
            r.target.label(),
            used.map_or("none", short_hash),
            short_hash(expected)
        )
    })
}

fn short_hash(h: &str) -> &str {
    h.get(..12).unwrap_or(h)
}

fn day_active(expires: NaiveDate, today: NaiveDate) -> bool {
    today <= expires
}

fn evaluate_a11y(
    eval: &mut QaEvaluation,
    report: &QaRunReport,
    policy: &QaGatePolicy,
    suppressions: &SuppressionSet,
    today: NaiveDate,
) {
    let mut used = vec![false; suppressions.entries.len()];
    let mut expired_hits: Vec<usize> = Vec::new();
    let mut gating = 0u32;
    for f in &report.a11y {
        let mut f = f.clone();
        for (i, e) in suppressions.entries.iter().enumerate() {
            if e.matches_a11y(&f) {
                used[i] = true;
                if day_active(e.expires, today) {
                    f.suppression = Some(Suppression {
                        reason: e.reason.clone(),
                        expires: e.expires,
                    });
                    break;
                }
                if !expired_hits.contains(&i) {
                    expired_hits.push(i);
                }
            }
        }
        eval.summary.a11y_findings += 1;
        if f.suppression.is_some() {
            eval.summary.a11y_suppressed += 1;
        } else if is_a11y_gating(&f, &policy.a11y) {
            gating += 1;
        }
        eval.a11y.push(f);
    }
    eval.summary.gating_findings = gating;
    note_suppression_hygiene(
        eval,
        suppressions,
        QaKind::AccessibilityAudit,
        &used,
        &expired_hits,
        today,
    );
    if gating > 0 {
        raise(eval, QaVerdict::Failed);
        let at = policy.a11y.fail_at.map_or("none", A11ySeverity::as_str);
        eval.reasons.push(format!(
            "{gating} accessibility finding(s) at or above `{at}` (levels {})",
            policy
                .a11y
                .levels
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join("/")
        ));
    }
}

/// Is this (unsuppressed) accessibility finding gating under `gate`?
pub fn is_a11y_gating(f: &A11yFinding, gate: &A11yGate) -> bool {
    let Some(threshold) = gate.fail_at else {
        return false;
    };
    f.severity >= threshold
        && gate.levels.contains(&f.level)
        && (gate.include_advisory || f.confidence == caretaker_domain::A11yConfidence::Deterministic)
}

fn evaluate_security(
    eval: &mut QaEvaluation,
    report: &QaRunReport,
    policy: &QaGatePolicy,
    suppressions: &SuppressionSet,
    today: NaiveDate,
) {
    let mut used = vec![false; suppressions.entries.len()];
    let mut expired_hits: Vec<usize> = Vec::new();
    let mut gating = 0u32;
    for f in &report.security {
        let mut f = f.clone();
        for (i, e) in suppressions.entries.iter().enumerate() {
            if e.matches_security(&f) {
                used[i] = true;
                if day_active(e.expires, today) {
                    f.suppression = Some(Suppression {
                        reason: e.reason.clone(),
                        expires: e.expires,
                    });
                    break;
                }
                if !expired_hits.contains(&i) {
                    expired_hits.push(i);
                }
            }
        }
        eval.summary.security_findings += 1;
        if f.suppression.is_some() {
            eval.summary.security_suppressed += 1;
        } else if is_security_gating(&f, &policy.security) {
            gating += 1;
        }
        eval.security.push(f);
    }
    eval.summary.gating_findings = gating;
    note_suppression_hygiene(
        eval,
        suppressions,
        QaKind::WebSecurityScan,
        &used,
        &expired_hits,
        today,
    );
    if gating > 0 {
        raise(eval, QaVerdict::Failed);
        let at = policy.security.fail_on.map_or("none", SecuritySeverity::as_str);
        eval.reasons.push(format!(
            "{gating} web-security finding(s) at or above `{at}` (or unrated)"
        ));
    }
}

/// Is this (unsuppressed) security finding gating under `gate`? Mirrors
/// `sangsec-scan --fail-on`: unrated findings always gate.
pub fn is_security_gating(f: &SecurityFinding, gate: &SecurityGate) -> bool {
    match f.severity {
        None => true,
        Some(s) => gate.fail_on.is_some_and(|t| s >= t),
    }
}

fn note_suppression_hygiene(
    eval: &mut QaEvaluation,
    suppressions: &SuppressionSet,
    kind: QaKind,
    used: &[bool],
    expired_hits: &[usize],
    today: NaiveDate,
) {
    for &i in expired_hits {
        let e = &suppressions.entries[i];
        eval.warnings.push(format!(
            "suppression {} expired and no longer applies (today is {today})",
            e.describe()
        ));
    }
    for (i, e) in suppressions.entries.iter().enumerate() {
        if e.kind == kind && !used[i] {
            eval.warnings.push(format!(
                "suppression {} matched nothing; consider removing it",
                e.describe()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::{
        A11yConfidence, Blake3Hash, ChangedRegionSummary, RuleId, SchemaVersion, SuccessCriterion,
        TargetName, ViewportSpec,
    };

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn hash(c: char) -> Blake3Hash {
        Blake3Hash::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn target(name: &str) -> TargetKey {
        TargetKey {
            name: TargetName::parse(name).unwrap(),
            viewport: ViewportSpec {
                name: "d".into(),
                width: 1280,
                height: 720,
            },
            theme: "light".into(),
            locale: "en-US".into(),
        }
    }

    fn vis(name: &str, status: VisualStatus, current: Option<char>) -> VisualCheckResult {
        VisualCheckResult {
            target: target(name),
            status,
            baseline_blake3: Some(hash('0')),
            current_blake3: current.map(hash),
            baseline_branch: None,
            current_size: None,
            changed: (status == VisualStatus::Changed).then(|| ChangedRegionSummary {
                region_count: 1,
                changed_pixels: 10,
                changed_percentage: 0.1,
                largest: None,
                regions: vec![],
            }),
            baseline_image: None,
            current_image: None,
            diff_image: None,
            error: (status == VisualStatus::Error).then(|| "timeout".to_owned()),
        }
    }

    fn report(visual: Vec<VisualCheckResult>) -> QaRunReport {
        QaRunReport {
            schema_version: SchemaVersion::CURRENT,
            producer: "ptyktos-qa".into(),
            producer_version: "1".into(),
            generated_at: None,
            branch: None,
            targets: visual.iter().map(|v| v.target.clone()).collect(),
            visual,
            a11y: vec![],
            security: vec![],
            report_url: None,
            warnings: vec![],
        }
    }

    fn eval_visual(r: &QaRunReport, p: &QaGatePolicy, dec: &BaselineDecisions) -> QaEvaluation {
        evaluate(
            QaKind::VisualRegression,
            r,
            p,
            &SuppressionSet::default(),
            dec,
            d("2026-10-09"),
        )
    }

    #[test]
    fn all_passed_is_a_pass() {
        let r = report(vec![vis("home", VisualStatus::Passed, Some('1'))]);
        let e = eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new());
        assert_eq!(e.verdict, QaVerdict::Passed);
        assert_eq!(e.summary.targets, 1);
        assert!(e.status_description().starts_with("Visual regression"));
    }

    #[test]
    fn unreviewed_change_fails_by_default_and_pends_when_configured() {
        let r = report(vec![vis("home", VisualStatus::Changed, Some('1'))]);
        let e = eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new());
        assert_eq!(e.verdict, QaVerdict::Failed);
        assert_eq!(e.summary.awaiting_review, 1);
        assert_eq!(e.visual[0].outcome, VisualOutcome::Undecided);

        let mut p = QaGatePolicy::default();
        p.visual.unreviewed = UnreviewedMode::Pending;
        let e = eval_visual(&r, &p, &BaselineDecisions::new());
        assert_eq!(e.verdict, QaVerdict::AwaitingReview);
        assert_eq!(e.verdict.native_state(), "pending");
    }

    #[test]
    fn missing_baseline_is_gated_separately() {
        let r = report(vec![vis("pricing", VisualStatus::New, Some('2'))]);
        let mut p = QaGatePolicy::default();
        assert_eq!(
            eval_visual(&r, &p, &BaselineDecisions::new()).verdict,
            QaVerdict::Failed
        );
        p.visual.fail_on_missing_baseline = false;
        let e = eval_visual(&r, &p, &BaselineDecisions::new());
        assert_eq!(e.verdict, QaVerdict::Passed);
        assert_eq!(e.visual[0].outcome, VisualOutcome::NotGated);
        // `fail_on_change = false` does not excuse a missing baseline.
        let mut p = QaGatePolicy::default();
        p.visual.fail_on_change = false;
        assert_eq!(
            eval_visual(&r, &p, &BaselineDecisions::new()).verdict,
            QaVerdict::Failed
        );
    }

    #[test]
    fn human_acceptance_of_the_exact_candidate_passes() {
        let r = report(vec![vis("home", VisualStatus::Changed, Some('1'))]);
        let mut dec = BaselineDecisions::new();
        dec.insert(&target("home"), hash('1').as_str(), BaselineStatus::Accepted);
        let e = eval_visual(&r, &QaGatePolicy::default(), &dec);
        assert_eq!(e.verdict, QaVerdict::Passed);
        assert_eq!(e.visual[0].decision, Some(BaselineStatus::Accepted));
    }

    #[test]
    fn acceptance_of_a_different_candidate_does_not_carry_over() {
        // A new push produced a different screenshot; the old acceptance is stale.
        let r = report(vec![vis("home", VisualStatus::Changed, Some('3'))]);
        let mut dec = BaselineDecisions::new();
        dec.insert(&target("home"), hash('1').as_str(), BaselineStatus::Accepted);
        assert_eq!(
            eval_visual(&r, &QaGatePolicy::default(), &dec).verdict,
            QaVerdict::Failed
        );
    }

    #[test]
    fn proposed_by_an_agent_is_still_undecided() {
        let r = report(vec![vis("home", VisualStatus::Changed, Some('1'))]);
        let mut dec = BaselineDecisions::new();
        dec.insert(&target("home"), hash('1').as_str(), BaselineStatus::Proposed);
        let e = eval_visual(&r, &QaGatePolicy::default(), &dec);
        assert_eq!(e.verdict, QaVerdict::Failed);
        assert_eq!(e.visual[0].outcome, VisualOutcome::Undecided);
    }

    #[test]
    fn producer_side_accepted_is_not_a_human_decision() {
        let r = report(vec![vis("home", VisualStatus::Accepted, Some('1'))]);
        let e = eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new());
        assert_eq!(e.verdict, QaVerdict::Failed);
    }

    #[test]
    fn rejection_fails_even_when_unreviewed_mode_is_pending() {
        let r = report(vec![vis("home", VisualStatus::Changed, Some('1'))]);
        let mut dec = BaselineDecisions::new();
        dec.insert(&target("home"), hash('1').as_str(), BaselineStatus::Rejected);
        let mut p = QaGatePolicy::default();
        p.visual.unreviewed = UnreviewedMode::Pending;
        let e = eval_visual(&r, &p, &dec);
        assert_eq!(e.verdict, QaVerdict::Failed);
        assert_eq!(e.summary.rejected, 1);
    }

    #[test]
    fn comparison_against_the_wrong_baseline_is_not_trusted() {
        // The producer compared against hash '0' (default branch tip) but the baseline in
        // effect at the merge-base is 'e'.
        let r = report(vec![vis("home", VisualStatus::Passed, Some('1'))]);
        let mut dec = BaselineDecisions::new();
        dec.set_expected_baseline(&target("home"), hash('e').as_str());
        let e = eval_visual(&r, &QaGatePolicy::default(), &dec);
        assert_eq!(e.verdict, QaVerdict::Errored);
        assert!(e.reasons.iter().any(|m| m.contains("merge-base")));

        let mut p = QaGatePolicy::default();
        p.visual.baseline_drift = DriftMode::Warn;
        let e = eval_visual(&r, &p, &dec);
        assert_eq!(e.verdict, QaVerdict::Passed);
        assert!(e.warnings.iter().any(|m| m.contains("merge-base")));

        p.visual.baseline_drift = DriftMode::Ignore;
        assert!(eval_visual(&r, &p, &dec).warnings.is_empty());

        // Matching baseline: fine. A producer that saw no baseline although one exists: drift.
        let mut ok = BaselineDecisions::new();
        ok.set_expected_baseline(&target("home"), hash('0').as_str());
        assert_eq!(
            eval_visual(&r, &QaGatePolicy::default(), &ok).verdict,
            QaVerdict::Passed
        );
        let mut none = r.clone();
        none.visual[0].baseline_blake3 = None;
        none.visual[0].status = VisualStatus::New;
        assert_eq!(
            eval_visual(&none, &QaGatePolicy::default(), &ok).verdict,
            QaVerdict::Errored
        );
        // No record at all (first run on a repository): nothing to enforce.
        assert_eq!(
            eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new()).verdict,
            QaVerdict::Passed
        );
    }

    #[test]
    fn errors_and_empty_reports_fail_closed() {
        let r = report(vec![vis("home", VisualStatus::Error, None)]);
        let e = eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new());
        assert_eq!(e.verdict, QaVerdict::Errored);
        assert_eq!(e.verdict.native_state(), "error");

        let empty = report(vec![]);
        assert_eq!(
            eval_visual(&empty, &QaGatePolicy::default(), &BaselineDecisions::new()).verdict,
            QaVerdict::Errored
        );

        // A listed target with no result is an error, not a pass.
        let mut r = report(vec![vis("home", VisualStatus::Passed, Some('1'))]);
        r.targets.push(target("missing"));
        assert_eq!(
            eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new()).verdict,
            QaVerdict::Errored
        );
    }

    #[test]
    fn errored_outranks_failed() {
        let r = report(vec![
            vis("a", VisualStatus::Changed, Some('1')),
            vis("b", VisualStatus::Error, None),
        ]);
        assert_eq!(
            eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new()).verdict,
            QaVerdict::Errored
        );
    }

    fn a11y(rule: &str, sc: &str, level: A11yLevel, sev: A11ySeverity, conf: A11yConfidence) -> A11yFinding {
        A11yFinding {
            rule: RuleId::parse(rule).unwrap(),
            sc: SuccessCriterion::parse(sc).unwrap(),
            level,
            severity: sev,
            confidence: conf,
            selector: Some("main > img.hero".into()),
            message: "msg".into(),
            evidence: None,
            target: Some(TargetName::parse("home").unwrap()),
            suppression: None,
        }
    }

    fn eval_kind(
        kind: QaKind,
        r: &QaRunReport,
        p: &QaGatePolicy,
        s: &SuppressionSet,
        today: &str,
    ) -> QaEvaluation {
        evaluate(kind, r, p, s, &BaselineDecisions::new(), d(today))
    }

    #[test]
    fn a11y_threshold_level_and_advisory_gating() {
        let mut r = report(vec![]);
        r.a11y = vec![
            a11y(
                "r1",
                "1.1.1",
                A11yLevel::A,
                A11ySeverity::Critical,
                A11yConfidence::Deterministic,
            ),
            a11y(
                "r2",
                "1.4.3",
                A11yLevel::AA,
                A11ySeverity::Moderate,
                A11yConfidence::Deterministic,
            ),
            a11y(
                "r3",
                "1.4.6",
                A11yLevel::AAA,
                A11ySeverity::Critical,
                A11yConfidence::Deterministic,
            ),
            a11y(
                "r4",
                "2.4.7",
                A11yLevel::AA,
                A11ySeverity::Critical,
                A11yConfidence::Advisory,
            ),
        ];
        let s = SuppressionSet::default();
        // Default: serious+, A/AA, deterministic only -> only r1 gates.
        let e = eval_kind(
            QaKind::AccessibilityAudit,
            &r,
            &QaGatePolicy::default(),
            &s,
            "2026-10-09",
        );
        assert_eq!(e.verdict, QaVerdict::Failed);
        assert_eq!(e.summary.gating_findings, 1);
        assert_eq!(e.summary.a11y_findings, 4);

        let mut p = QaGatePolicy::default();
        p.a11y.fail_at = Some(A11ySeverity::Moderate);
        p.a11y.include_advisory = true;
        assert_eq!(
            eval_kind(QaKind::AccessibilityAudit, &r, &p, &s, "2026-10-09")
                .summary
                .gating_findings,
            3
        );

        p.a11y.levels = vec![A11yLevel::A, A11yLevel::AA, A11yLevel::AAA];
        assert_eq!(
            eval_kind(QaKind::AccessibilityAudit, &r, &p, &s, "2026-10-09")
                .summary
                .gating_findings,
            4
        );

        p.a11y.fail_at = None;
        let e = eval_kind(QaKind::AccessibilityAudit, &r, &p, &s, "2026-10-09");
        assert_eq!(e.verdict, QaVerdict::Passed);
    }

    #[test]
    fn suppressions_honour_expiry_inclusive_and_report_hygiene() {
        let mut r = report(vec![]);
        r.a11y = vec![a11y(
            "r1",
            "1.1.1",
            A11yLevel::A,
            A11ySeverity::Critical,
            A11yConfidence::Deterministic,
        )];
        let set = SuppressionSet::from_toml(
            r#"
            version = 1
            [[suppression]]
            kind = "accessibility_audit"
            rule = "r1"
            selector = "main > img.*"
            target = "home"
            expires = "2026-10-31"
            reason = "tracked in A11Y-77"

            [[suppression]]
            kind = "accessibility_audit"
            rule = "never-matches"
            expires = "2030-01-01"
            reason = "stale entry"
            "#,
        )
        .unwrap();
        let p = QaGatePolicy::default();

        // Last valid day: still suppressed.
        let e = eval_kind(QaKind::AccessibilityAudit, &r, &p, &set, "2026-10-31");
        assert_eq!(e.verdict, QaVerdict::Passed);
        assert_eq!(e.summary.a11y_suppressed, 1);
        assert_eq!(
            e.a11y[0].suppression.as_ref().unwrap().reason,
            "tracked in A11Y-77"
        );
        assert!(e.warnings.iter().any(|w| w.contains("matched nothing")));

        // The day after: no longer suppressed, and the expiry is reported.
        let e = eval_kind(QaKind::AccessibilityAudit, &r, &p, &set, "2026-11-01");
        assert_eq!(e.verdict, QaVerdict::Failed);
        assert_eq!(e.summary.a11y_suppressed, 0);
        assert!(e.warnings.iter().any(|w| w.contains("expired")));
    }

    fn sec(rule: &str, sev: Option<SecuritySeverity>, loc: &str) -> SecurityFinding {
        SecurityFinding {
            rule: RuleId::parse(rule).unwrap(),
            severity: sev,
            advisory: false,
            title: None,
            location: loc.into(),
            source: None,
            evidence: Some("ev".into()),
            cwe: None,
            reference: None,
            suppression: None,
        }
    }

    #[test]
    fn security_fail_on_threshold_and_unrated_always_gates() {
        let mut r = report(vec![]);
        r.security = vec![
            sec("A", Some(SecuritySeverity::Medium), "https://x/a"),
            sec("B", Some(SecuritySeverity::High), "https://x/b"),
        ];
        let s = SuppressionSet::default();
        let mut p = QaGatePolicy::default();
        let e = eval_kind(QaKind::WebSecurityScan, &r, &p, &s, "2026-10-09");
        assert_eq!(e.verdict, QaVerdict::Failed);
        assert_eq!(e.summary.gating_findings, 1);

        p.security.fail_on = Some(SecuritySeverity::Critical);
        assert_eq!(
            eval_kind(QaKind::WebSecurityScan, &r, &p, &s, "2026-10-09").verdict,
            QaVerdict::Passed
        );

        p.security.fail_on = Some(SecuritySeverity::Medium);
        assert_eq!(
            eval_kind(QaKind::WebSecurityScan, &r, &p, &s, "2026-10-09")
                .summary
                .gating_findings,
            2
        );

        // Unrated gates even with severity gating disabled.
        r.security.push(sec("C", None, "https://x/c"));
        p.security.fail_on = None;
        let e = eval_kind(QaKind::WebSecurityScan, &r, &p, &s, "2026-10-09");
        assert_eq!(e.verdict, QaVerdict::Failed);
        assert_eq!(e.summary.gating_findings, 1);
    }

    #[test]
    fn security_suppression_uses_location_glob() {
        let mut r = report(vec![]);
        r.security = vec![
            sec(
                "SS-WEB-HDR-012",
                Some(SecuritySeverity::High),
                "https://app.example.test/login",
            ),
            sec(
                "SS-WEB-HDR-012",
                Some(SecuritySeverity::High),
                "https://other.example.test/",
            ),
        ];
        let set = SuppressionSet::from_toml(
            r#"
            [[suppression]]
            kind = "web_security_scan"
            rule = "SS-WEB-HDR-012"
            location = "https://app.example.test/*"
            expires = "2027-03-31"
            reason = "Permissions-Policy rollout tracked in SEC-142"
            "#,
        )
        .unwrap();
        let e = eval_kind(
            QaKind::WebSecurityScan,
            &r,
            &QaGatePolicy::default(),
            &set,
            "2026-10-09",
        );
        assert_eq!(e.summary.security_suppressed, 1);
        assert_eq!(e.summary.gating_findings, 1);
        assert_eq!(e.verdict, QaVerdict::Failed);
    }

    #[test]
    fn suppression_file_validation() {
        // Missing expiry.
        assert!(SuppressionSet::from_toml(
            "[[suppression]]\nkind=\"web_security_scan\"\nrule=\"r\"\nreason=\"x\"\n"
        )
        .is_err());
        // Missing reason.
        assert!(SuppressionSet::from_toml(
            "[[suppression]]\nkind=\"web_security_scan\"\nrule=\"r\"\nexpires=\"2027-01-01\"\n"
        )
        .is_err());
        // Empty reason.
        assert!(SuppressionSet::from_toml(
            "[[suppression]]\nkind=\"web_security_scan\"\nrule=\"r\"\nexpires=\"2027-01-01\"\nreason=\"  \"\n"
        )
        .is_err());
        // Typo key (would otherwise be a permanent suppression).
        assert!(SuppressionSet::from_toml(
            "[[suppression]]\nkind=\"web_security_scan\"\nrule=\"r\"\nexpiry=\"2027-01-01\"\nreason=\"x\"\n"
        )
        .is_err());
        // Visual cannot be suppressed.
        assert!(SuppressionSet::from_toml(
            "[[suppression]]\nkind=\"visual_regression\"\nrule=\"r\"\nexpires=\"2027-01-01\"\nreason=\"x\"\n"
        )
        .is_err());
        // Bad date and bad version.
        assert!(SuppressionSet::from_toml(
            "[[suppression]]\nkind=\"web_security_scan\"\nrule=\"r\"\nexpires=\"soon\"\nreason=\"x\"\n"
        )
        .is_err());
        assert!(SuppressionSet::from_toml("version = 2\n").is_err());
    }

    #[test]
    fn policy_toml_and_digest() {
        let p = QaGatePolicy::from_toml(
            r#"
            [visual]
            unreviewed = "pending"
            fail_on_missing_baseline = false
            [a11y]
            fail_at = "moderate"
            levels = ["A", "AA", "AAA"]
            include_advisory = true
            [security]
            fail_on = "medium"
            "#,
        )
        .unwrap();
        assert_eq!(p.visual.unreviewed, UnreviewedMode::Pending);
        assert!(!p.visual.fail_on_missing_baseline);
        assert!(p.visual.fail_on_change);
        assert_eq!(p.a11y.fail_at, Some(A11ySeverity::Moderate));
        assert_eq!(p.security.fail_on, Some(SecuritySeverity::Medium));
        assert_eq!(p.digest(), p.digest());
        assert_ne!(p.digest(), QaGatePolicy::default().digest());

        let none =
            QaGatePolicy::from_toml("[security]\nfail_on = \"none\"\n[a11y]\nfail_at = \"none\"\n").unwrap();
        assert_eq!(none.security.fail_on, None);
        assert_eq!(none.a11y.fail_at, None);
        // The serialised form round-trips through JSON, which is what the digest hashes.
        let json = serde_json::to_string(&none).unwrap();
        assert_eq!(serde_json::from_str::<QaGatePolicy>(&json).unwrap(), none);

        assert!(QaGatePolicy::from_toml("[visual]\nunknown_key = 1\n").is_err());
        assert!(QaGatePolicy::from_toml("[security]\nfail_on = \"catastrophic\"\n").is_err());
        assert!(QaGatePolicy::from_toml("[a11y]\nfail_at = \"high\"\n").is_err());
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match(
            "https://app.example.test/*",
            "https://app.example.test/a/b"
        ));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*c*e", "abcde"));
        assert!(!glob_match("a*c*e", "abcd"));
        assert!(!glob_match("abc", "abcd"));
        assert!(glob_match("", ""));
    }

    #[test]
    fn status_description_is_short_and_count_only() {
        let r = report(vec![vis("home", VisualStatus::Changed, Some('1'))]);
        let e = eval_visual(&r, &QaGatePolicy::default(), &BaselineDecisions::new());
        let s = e.status_description();
        assert!(s.chars().count() <= 140);
        assert!(!s.contains("home"));
    }
}
