//! What each gate row proved, did not prove, and the next safe step (Orca item 365).
//!
//! `caretakerctl verify` used to report three strings per gate (`kind`, `status`, `summary`). A
//! reader could not tell what a green row actually established, what it left open, or why a gate
//! did not run. This module authors the missing narrative:
//!
//! * [`proves`] and [`does_not_prove`] are written per [`EvidenceKind`] in an exhaustive `match`
//!   with **no wildcard arm** - a new kind does not compile until it has a narrative. They are
//!   never derived from a summary string.
//! * [`next_safe_step`] follows from the row's status (and the profile name).
//! * [`normalise`] is the one rule for `Skipped`: a skip must say why. A reasonless skip is
//!   rewritten to `Failed` with the summary `skipped without a reason: a skip must say why`, so it
//!   can never read as green.
//! * [`fields`] combines them into the row a report renders.
//!
//! The design is `docs/design/verify-evidence-fields.md`; the test plan is
//! `docs/design/verify-evidence-fields-test-plan.md`.

use caretaker_domain::evidence::{EvidenceKind, EvidenceStatus};

/// The reason prefix a skipping gate puts in front of its reason.
pub const SKIP_PREFIX: &str = "SKIPPED:";

/// The summary a reasonless skip is normalised to.
pub const NO_REASON_SUMMARY: &str = "skipped without a reason: a skip must say why";

/// What this kind of gate establishes when it passes.
///
/// Exhaustive by construction: adding a variant to [`EvidenceKind`] fails to compile here until
/// its narrative is written.
pub fn proves(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::Build => "the checkout compiles with the profile's cargo arguments at this sha",
        EvidenceKind::UnitTest => "the unit tests the profile selected ran and passed at this sha",
        EvidenceKind::IntegrationTest => {
            "the integration tests the profile selected ran and passed at this sha"
        }
        EvidenceKind::Lint => "the lint command the profile names reported no findings at this sha",
        EvidenceKind::Format => "every file the formatter checked is formatted as `cargo fmt` requires",
        EvidenceKind::CargoDeny => {
            "the dependency graph satisfies the configured deny policy (advisories, bans, licences, sources)"
        }
        EvidenceKind::CargoAudit => {
            "no advisory in the RustSec database matched the locked dependency versions"
        }
        EvidenceKind::CargoVet => "the dependency set has the audit coverage the policy requires",
        EvidenceKind::SemverCheck => {
            "the public API change is compatible with the release requirement checked"
        }
        EvidenceKind::Sast => "the static analyser reported no finding at the configured severity",
        EvidenceKind::SecretScan => "the scanner found no secret-shaped value in the scanned tree",
        EvidenceKind::DependencyScan => "no unused or forbidden dependency was found",
        EvidenceKind::LicenseScan => "the dependency licences are within the configured allow list",
        EvidenceKind::Sbom => "an SBOM was generated for this tree at this sha",
        EvidenceKind::Provenance => "the provenance record attests how the artefact was built",
        EvidenceKind::PolicyEvaluation => {
            "the policy bundle evaluated this subject at this sha and returned this verdict"
        }
        EvidenceKind::ManualApproval => "a code owner or release manager approved at this sha",
        EvidenceKind::DeploymentVerification => {
            "the deployed artefact answered as the post-merge check expects"
        }
        EvidenceKind::VisualRegression => {
            "the rendered pages match the reviewed baselines within the configured tolerance"
        }
        EvidenceKind::AccessibilityAudit => "the scanned pages meet the configured WCAG rules",
        EvidenceKind::WebSecurityScan => "the passive scan found no issue at the configured severity",
        EvidenceKind::PinFreshness => {
            "every git pin resolves to a live remote and Cargo.lock holds one commit per git source"
        }
        EvidenceKind::BaseFreshness => "the checkout is built on the current tip of its base branch",
        EvidenceKind::RegressionCheck => {
            "no test that passed at the base fails, is ignored or disappears at HEAD"
        }
        EvidenceKind::ReleaseConsistency => {
            "the release configuration agrees with the repository and its tags"
        }
        EvidenceKind::DocClaim => "install and release docs do not deny a release that a tag proves exists",
        EvidenceKind::InstalledBinary => {
            "the binary on PATH is the version this checkout builds, with no older copy shadowing it"
        }
        EvidenceKind::PublishTarball => {
            "the built package tarball matches its manifest: file list, hashes, version and licence files"
        }
        EvidenceKind::ResearchClaims => {
            "every published claim row carries confidence, recheck triggers and approved wording"
        }
        EvidenceKind::ReviewStamp => "an approval signal from the forge or a chat reaction was recorded",
    }
}

/// The nearest thing a reader could wrongly infer from this kind of gate passing.
pub fn does_not_prove(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::Build => {
            "that the code is correct, that tests pass, or that a different feature set compiles"
        }
        EvidenceKind::UnitTest => {
            "that every test in the workspace ran, that unselected tests pass, or that passing tests cover the changed behaviour"
        }
        EvidenceKind::IntegrationTest => {
            "that every integration test ran, or that a passing suite exercises the changed path"
        }
        EvidenceKind::Lint => {
            "that the code is correct, or that lints outside the selected toolchain's default set are clean"
        }
        EvidenceKind::Format => "that the code compiles, or that the formatting choices are correct",
        EvidenceKind::CargoDeny => {
            "that a dependency is safe to use, or that a check category the policy does not configure is clean"
        }
        EvidenceKind::CargoAudit => {
            "that the dependencies are free of vulnerabilities the advisory database does not know yet"
        }
        EvidenceKind::CargoVet => "that the audited crates are safe, only that their audits exist",
        EvidenceKind::SemverCheck => "that downstream users' code compiles against the new API",
        EvidenceKind::Sast => "that no vulnerability exists, only that the analyser reported none",
        EvidenceKind::SecretScan => {
            "that no secret exists outside the scanner's patterns or in the repository's history"
        }
        EvidenceKind::DependencyScan => "that the dependency graph is minimal or secure",
        EvidenceKind::LicenseScan => {
            "that the licences are compatible for every distribution form, only that they are allowed"
        }
        EvidenceKind::Sbom => "that the components it lists are trustworthy or complete",
        EvidenceKind::Provenance => "that the artefact is correct, only that its build is attested",
        EvidenceKind::PolicyEvaluation => {
            "that the policy is complete, or that the subject is safe beyond what it checks"
        }
        EvidenceKind::ManualApproval => "that the approver read every line, only that they approved",
        EvidenceKind::DeploymentVerification => {
            "that the deployment is correct in every environment, only that this check answered"
        }
        EvidenceKind::VisualRegression => "that the UI is correct or accessible, only that it matches",
        EvidenceKind::AccessibilityAudit => {
            "that every page or interaction is accessible, only that the scanned ones met the rules"
        }
        EvidenceKind::WebSecurityScan => "that the site is secure against active attacks",
        EvidenceKind::PinFreshness => {
            "that the pinned revisions build, or that a floating branch pin is current"
        }
        EvidenceKind::BaseFreshness => "that the base tip itself is good, only that HEAD sits on it",
        EvidenceKind::RegressionCheck => {
            "that new behaviour is correct, or that a test which never passed at the base is green"
        }
        EvidenceKind::ReleaseConsistency => "that the release will publish correctly",
        EvidenceKind::DocClaim => "that the docs are complete or accurate beyond that one claim",
        EvidenceKind::InstalledBinary => "that the binary behaves correctly",
        EvidenceKind::PublishTarball => {
            "that the package builds for a consumer, or that the tarball's contents are sufficient"
        }
        EvidenceKind::ResearchClaims => "that the claims are true, only that they are well formed",
        EvidenceKind::ReviewStamp => {
            "that the reviewer read the change: a stamp is advisory and never satisfies a required review"
        }
    }
}

/// The smallest safe action after this status. `profile` names the run to repeat; `vacuous` is
/// true when a `Passed` row checked nothing.
pub fn next_safe_step(status: EvidenceStatus, profile: &str, vacuous: bool) -> String {
    match status {
        EvidenceStatus::Passed if vacuous => {
            "nothing was checked: give the gate its input or record why there is none before treating this as green"
                .to_owned()
        }
        EvidenceStatus::Passed => {
            "none - this gate established its claim; continue with the next gate".to_owned()
        }
        EvidenceStatus::Failed => format!(
            "fix the cause the summary names, then re-run `caretakerctl verify --profile {profile}`; do not merge on the strength of the other gates"
        ),
        EvidenceStatus::Skipped => {
            "run this gate by hand (the profile that contains it); this run is not verified".to_owned()
        }
        EvidenceStatus::TimedOut | EvidenceStatus::InfrastructureError => {
            "re-run; if it repeats, fix the environment the summary names".to_owned()
        }
        EvidenceStatus::Neutral
        | EvidenceStatus::Cancelled
        | EvidenceStatus::Pending
        | EvidenceStatus::Running => "re-run; none of these is a pass".to_owned(),
    }
}

/// The rule for a skip: it must say why. Returns the status to report, the reason (only for a
/// real skip) and the summary to print.
///
/// A `Skipped` row whose summary carries no text after [`SKIP_PREFIX`] is not a skip: it becomes
/// `Failed` with [`NO_REASON_SUMMARY`], so a reasonless skip can never read as green.
pub fn normalise(status: EvidenceStatus, summary: &str) -> (EvidenceStatus, Option<String>, String) {
    if status != EvidenceStatus::Skipped {
        return (status, None, summary.to_owned());
    }
    match skip_reason(summary) {
        Some(reason) => (EvidenceStatus::Skipped, Some(reason), summary.to_owned()),
        None => (EvidenceStatus::Failed, None, NO_REASON_SUMMARY.to_owned()),
    }
}

/// The reason a skipping gate gave: everything after [`SKIP_PREFIX`], trimmed. `None` when the
/// summary does not carry the prefix or carries nothing after it.
pub fn skip_reason(summary: &str) -> Option<String> {
    let reason = summary.strip_prefix(SKIP_PREFIX)?.trim();
    if reason.is_empty() {
        None
    } else {
        Some(reason.to_owned())
    }
}

/// The release-lookup note a release gate can append to a passing summary
/// (`releases not checked: <reason>`), or `None`.
fn release_note(summary: &str) -> Option<&str> {
    summary.find("releases not checked:").map(|i| summary[i..].trim())
}

/// One gate row as a report renders it: the normalised status and summary, the four fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields {
    pub status: EvidenceStatus,
    pub summary: String,
    pub proves: String,
    pub does_not_prove: String,
    pub next_safe_step: String,
    /// `Some` only for a real skip; `None` otherwise (and for a reasonless skip, which is Failed).
    pub skip_reason: Option<String>,
}

impl Fields {
    /// True when this row is a `Passed` gate whose summary says it checked nothing.
    pub fn is_vacuous(&self) -> bool {
        self.status == EvidenceStatus::Passed && self.summary.starts_with("VACUOUS")
    }
}

/// Build one row's fields. `summary` is the gate's own summary; a skip's reason is read from it.
pub fn fields(kind: EvidenceKind, status: EvidenceStatus, summary: &str, profile: &str) -> Fields {
    let (status, skip_reason, summary) = normalise(status, summary);
    let vacuous = status == EvidenceStatus::Passed && summary.starts_with("VACUOUS");
    let base = proves(kind);
    let proves = if vacuous {
        "nothing in this checkout - the gate had no input".to_owned()
    } else {
        match status {
            EvidenceStatus::Passed => base.to_owned(),
            EvidenceStatus::Skipped => "nothing - this gate was skipped and did not run".to_owned(),
            _ => format!("not established - this row did not prove that {base}"),
        }
    };
    let mut does_not_prove = does_not_prove(kind).to_owned();
    if let Some(note) = release_note(&summary) {
        does_not_prove = format!("{does_not_prove}; and {note}");
    }
    Fields {
        next_safe_step: next_safe_step(status, profile, vacuous),
        status,
        summary,
        proves,
        does_not_prove,
        skip_reason,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// The test plan's shared fixture: every family the profiles can produce and every terminal
    /// status.
    const ROWS: &[(EvidenceKind, EvidenceStatus, &str)] = &[
        (EvidenceKind::PinFreshness, EvidenceStatus::Passed, "pins ok"),
        (
            EvidenceKind::BaseFreshness,
            EvidenceStatus::Failed,
            "`git fetch` failed",
        ),
        (
            EvidenceKind::RegressionCheck,
            EvidenceStatus::Passed,
            "no regression",
        ),
        (
            EvidenceKind::ReleaseConsistency,
            EvidenceStatus::Passed,
            "VACUOUS: nothing to check",
        ),
        (
            EvidenceKind::DocClaim,
            EvidenceStatus::Skipped,
            "SKIPPED: gh is not authenticated, so GitHub releases could not be listed",
        ),
        (
            EvidenceKind::InstalledBinary,
            EvidenceStatus::InfrastructureError,
            "no binary on PATH",
        ),
        (
            EvidenceKind::PublishTarball,
            EvidenceStatus::Passed,
            "tarball matches",
        ),
        (
            EvidenceKind::ResearchClaims,
            EvidenceStatus::Passed,
            "2 claim rows",
        ),
        (EvidenceKind::Build, EvidenceStatus::Passed, "Build passed"),
        (
            EvidenceKind::UnitTest,
            EvidenceStatus::TimedOut,
            "timed out after 3600s",
        ),
        (EvidenceKind::Lint, EvidenceStatus::Failed, "clippy warning"),
        (EvidenceKind::Format, EvidenceStatus::Passed, "fmt clean"),
        (
            EvidenceKind::PolicyEvaluation,
            EvidenceStatus::Passed,
            "review-loop: clean",
        ),
        (
            EvidenceKind::VisualRegression,
            EvidenceStatus::Neutral,
            "no baseline",
        ),
    ];

    #[test]
    fn every_gate_kind_has_a_proves_and_a_does_not_prove() {
        for (kind, status, summary) in ROWS {
            let f = fields(*kind, *status, summary, "p");
            assert!(!f.proves.trim().is_empty(), "{kind:?}: proves");
            assert!(!f.does_not_prove.trim().is_empty(), "{kind:?}: does_not_prove");
            assert!(!f.next_safe_step.trim().is_empty(), "{kind:?}: next_safe_step");
            assert_eq!(
                f.skip_reason.is_some(),
                *status == EvidenceStatus::Skipped,
                "{kind:?}: skip_reason is Some exactly when Skipped"
            );
        }
    }

    #[test]
    fn every_evidence_kind_has_a_narrative() {
        // The exhaustive `match` is the completeness guarantee; this is its runtime witness over
        // every variant the enum has today.
        let kinds = [
            EvidenceKind::Build,
            EvidenceKind::UnitTest,
            EvidenceKind::IntegrationTest,
            EvidenceKind::Lint,
            EvidenceKind::Format,
            EvidenceKind::CargoDeny,
            EvidenceKind::CargoAudit,
            EvidenceKind::CargoVet,
            EvidenceKind::SemverCheck,
            EvidenceKind::Sast,
            EvidenceKind::SecretScan,
            EvidenceKind::DependencyScan,
            EvidenceKind::LicenseScan,
            EvidenceKind::Sbom,
            EvidenceKind::Provenance,
            EvidenceKind::PolicyEvaluation,
            EvidenceKind::ManualApproval,
            EvidenceKind::DeploymentVerification,
            EvidenceKind::VisualRegression,
            EvidenceKind::AccessibilityAudit,
            EvidenceKind::WebSecurityScan,
            EvidenceKind::PinFreshness,
            EvidenceKind::BaseFreshness,
            EvidenceKind::RegressionCheck,
            EvidenceKind::ReleaseConsistency,
            EvidenceKind::DocClaim,
            EvidenceKind::InstalledBinary,
            EvidenceKind::PublishTarball,
            EvidenceKind::ResearchClaims,
            EvidenceKind::ReviewStamp,
        ];
        for kind in kinds {
            assert!(!proves(kind).trim().is_empty(), "{kind:?}");
            assert!(!does_not_prove(kind).trim().is_empty(), "{kind:?}");
        }
    }

    #[test]
    fn a_vacuous_pass_says_nothing_was_checked() {
        let f = fields(
            EvidenceKind::ReleaseConsistency,
            EvidenceStatus::Passed,
            "VACUOUS: nothing to check",
            "p",
        );
        assert!(f.is_vacuous());
        assert!(f.proves.contains("nothing"), "{}", f.proves);
        assert!(f.next_safe_step.contains("nothing was checked"));
    }

    #[test]
    fn a_release_lookup_note_is_named_in_does_not_prove() {
        let f = fields(
            EvidenceKind::ReleaseConsistency,
            EvidenceStatus::Passed,
            "release config ok; releases not checked: gh is not authenticated",
            "p",
        );
        assert!(!f.is_vacuous());
        assert!(
            f.does_not_prove.contains("releases not checked:"),
            "{}",
            f.does_not_prove
        );
    }

    #[test]
    fn every_skipped_gate_states_a_reason() {
        for (kind, status, summary) in ROWS {
            if *status != EvidenceStatus::Skipped {
                continue;
            }
            let f = fields(*kind, *status, summary, "p");
            let reason = f
                .skip_reason
                .unwrap_or_else(|| panic!("{kind:?}: no skip reason"));
            assert!(!reason.trim().is_empty(), "{kind:?}");
        }
    }

    #[test]
    fn a_skip_without_a_reason_is_a_failure_not_a_pass() {
        for summary in ["SKIPPED:", "no reason at all"] {
            let (status, reason, text) = normalise(EvidenceStatus::Skipped, summary);
            assert_eq!(status, EvidenceStatus::Failed, "{summary:?}");
            assert_eq!(reason, None, "{summary:?}");
            assert!(text.contains("skipped without a reason"), "{text}");
        }
    }

    #[test]
    fn a_skip_reason_is_the_text_after_the_prefix_trimmed() {
        assert_eq!(
            skip_reason("SKIPPED:  gh is not authenticated  "),
            Some("gh is not authenticated".to_owned())
        );
        assert_eq!(skip_reason("SKIPPED:   "), None);
        assert_eq!(skip_reason("gh is not authenticated"), None);
    }

    #[test]
    fn a_skip_is_its_own_verdict() {
        let f = fields(
            EvidenceKind::DocClaim,
            EvidenceStatus::Skipped,
            "SKIPPED: gh is not authenticated",
            "p",
        );
        assert_eq!(f.status, EvidenceStatus::Skipped);
        assert!(f.next_safe_step.contains("not verified"));
    }
}
