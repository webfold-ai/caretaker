//! Evidence integration: turn apply/measurement results into signed
//! evidence events (§3.12 of `docs/COMPLIANCE.md`).

use caretaker_evidence::OssfComplianceEvent;

use crate::apply::AppliedSummary;
use crate::plan::CompliancePlan;
use crate::report::RepoCompliance;

/// Evidence event for an `apply` run. Profile name is supplied by the
/// caller (tier → profile mapping lives in `crate::policy`).
pub fn from_apply(
    provider: &str,
    repository: &str,
    profile: &str,
    summary: &AppliedSummary,
    plan: &CompliancePlan,
) -> OssfComplianceEvent {
    let mut files = summary.files_written.clone();
    files.extend(summary.files_unchanged.iter().cloned());
    OssfComplianceEvent {
        ts: chrono::Utc::now(),
        provider: provider.to_owned(),
        repository: repository.to_owned(),
        profile: profile.to_owned(),
        files,
        ruleset_upserted: summary.ruleset_upserted,
        ruleset_name: summary.ruleset_upserted.then(|| plan.ruleset_name.clone()),
        scorecard_score: None,
    }
}

/// Evidence event for a measurement pass. Drift (not compliance) is
/// recorded — a clean repo needs no event to prove it was audited; the
/// audit trail cares about state *changes* and findings.
pub fn from_measure(provider: &str, measured: &RepoCompliance, profile: &str) -> OssfComplianceEvent {
    OssfComplianceEvent {
        ts: chrono::Utc::now(),
        provider: provider.to_owned(),
        repository: measured.repository.clone(),
        profile: profile.to_owned(),
        files: measured
            .files
            .iter()
            .map(|(path, state)| format!("{path}:{}", state.as_str()))
            .collect(),
        ruleset_upserted: false,
        ruleset_name: None,
        scorecard_score: measured.scorecard.as_ref().map(|s| s.score),
    }
}
