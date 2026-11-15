//! The `caretaker-gates` validators as verification gates: `ReviewLoop`, `SecurityFindings`,
//! `CoverageLedger` and `BuildBox`.
//!
//! Each is the `caretaker-gates` outcome mapped to one [`Evidence`] row, nothing re-implemented
//! here. Same rules as the other gates in this module: a gate that cannot establish its answer
//! (input missing, unreadable, a panic in the validator) is `Failed`, never a pass and never
//! skipped, and there is no waiver.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::Utc;

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};
use caretaker_gates::build_box::{collect_local, evaluate, BuildBoxOptions};
use caretaker_gates::{findings, ledger, review_loop, GateOutcome};

use super::{failed, gate_evidence};
use crate::{Driver, VerificationResult};

/// Where the record of a goldfish review loop is read from, relative to the checkout.
pub const REVIEW_LOOP_INPUT: &str = ".caretaker/review-loop.json";
/// Where the security-audit `findings.json` is read from, relative to the checkout.
pub const FINDINGS_INPUT: &str = ".caretaker/findings.json";
/// Where the security-audit `coverage-ledger.json` is read from, relative to the checkout.
pub const LEDGER_INPUT: &str = ".caretaker/coverage-ledger.json";

/// Which `caretaker-gates` gate a [`GateSetDriver`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateSet {
    ReviewLoop,
    SecurityFindings,
    CoverageLedger,
    BuildBox,
}

impl GateSet {
    fn producer(self) -> &'static str {
        match self {
            Self::ReviewLoop => "caretaker-gate review-loop",
            Self::SecurityFindings => "caretaker-gate findings",
            Self::CoverageLedger => "caretaker-gate ledger",
            Self::BuildBox => "caretaker-gate build-box",
        }
    }

    fn evidence_kind(self) -> EvidenceKind {
        match self {
            Self::ReviewLoop | Self::BuildBox => EvidenceKind::PolicyEvaluation,
            Self::SecurityFindings | Self::CoverageLedger => EvidenceKind::Sast,
        }
    }

    fn default_input(self) -> Option<&'static str> {
        match self {
            Self::ReviewLoop => Some(REVIEW_LOOP_INPUT),
            Self::SecurityFindings => Some(FINDINGS_INPUT),
            Self::CoverageLedger => Some(LEDGER_INPUT),
            Self::BuildBox => None,
        }
    }
}

/// Runs one gate of [`GateSet`]. `input` overrides the conventional input file (relative paths are
/// taken from the checkout); the build-box gate takes none and probes the machine it runs on.
#[derive(Debug, Clone)]
pub struct GateSetDriver {
    gate: GateSet,
    input: Option<String>,
}

impl GateSetDriver {
    #[must_use]
    pub fn new(gate: GateSet, input: Option<String>) -> Self {
        Self { gate, input }
    }

    fn input_path(&self, workdir: &Path) -> Option<PathBuf> {
        let rel = self.input.as_deref().or_else(|| self.gate.default_input())?;
        let p = PathBuf::from(rel);
        Some(if p.is_absolute() { p } else { workdir.join(p) })
    }
}

/// `GateOutcome` -> one evidence row. The whole rendered report is the summary on failure.
#[must_use]
pub fn outcome_evidence(
    subject: &EvaluationSubject,
    gate: GateSet,
    outcome: &GateOutcome,
    started_at: chrono::DateTime<Utc>,
) -> Evidence {
    let status = if outcome.passed {
        EvidenceStatus::Passed
    } else {
        EvidenceStatus::Failed
    };
    let summary = if outcome.passed {
        format!("{}: {}", outcome.gate, outcome.summary)
    } else {
        outcome.render().trim_end().to_owned()
    };
    gate_evidence(
        subject,
        gate.evidence_kind(),
        gate.producer(),
        status,
        summary,
        started_at,
    )
}

#[async_trait]
impl Driver for GateSetDriver {
    fn kind(&self) -> EvidenceKind {
        self.gate.evidence_kind()
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let gate = self.gate;
        let input = self.input_path(workdir);
        let cwd = workdir.to_path_buf();
        let joined = tokio::task::spawn_blocking(move || match gate {
            GateSet::BuildBox => evaluate(&collect_local(&cwd), &BuildBoxOptions::default()),
            GateSet::ReviewLoop => review_loop::run_gate(input.as_deref().unwrap_or(Path::new(""))),
            GateSet::SecurityFindings => findings::run_gate(input.as_deref().unwrap_or(Path::new(""))),
            GateSet::CoverageLedger => ledger::run_gate(input.as_deref().unwrap_or(Path::new(""))),
        })
        .await;
        Ok(match joined {
            Ok(outcome) => outcome_evidence(subject, gate, &outcome, started),
            Err(e) => failed(
                subject,
                gate.evidence_kind(),
                gate.producer(),
                format!("the gate did not complete: {e}"),
                started,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::gates::testkit;

    fn subject() -> EvaluationSubject {
        use caretaker_domain::{
            digest::Digest,
            identifier::{GitSha, PatchId, RepositoryId},
        };
        EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("4fe2b0c"),
            base_sha: GitSha::new("3c5e8ca"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("policy"),
            profile_digest: Digest::sha256_hex("profile"),
            environment: None,
        }
    }

    #[tokio::test]
    async fn a_missing_input_is_a_failure_not_a_skip() {
        let dir = testkit::scratch();
        for gate in [
            GateSet::ReviewLoop,
            GateSet::SecurityFindings,
            GateSet::CoverageLedger,
        ] {
            let ev = GateSetDriver::new(gate, None)
                .execute(&subject(), &CargoRunner::new(Default::default()), dir.path())
                .await
                .unwrap();
            assert_eq!(ev.status, EvidenceStatus::Failed, "{gate:?}");
            assert!(!ev.status.counts_as_passed());
        }
    }

    #[tokio::test]
    async fn the_gates_own_fixtures_decide_pass_and_fail() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../caretaker-gates/tests/fixtures");
        let run = |gate, file: &str| {
            let input = fixtures.join(file).to_string_lossy().into_owned();
            async move {
                GateSetDriver::new(gate, Some(input))
                    .execute(&subject(), &CargoRunner::new(Default::default()), Path::new("."))
                    .await
                    .unwrap()
                    .status
            }
        };
        assert_eq!(
            run(GateSet::SecurityFindings, "findings-clean.json").await,
            EvidenceStatus::Passed
        );
        assert_eq!(
            run(GateSet::SecurityFindings, "findings-bad.json").await,
            EvidenceStatus::Failed
        );
        assert_eq!(
            run(GateSet::CoverageLedger, "ledger-clean.json").await,
            EvidenceStatus::Passed
        );
        assert_eq!(
            run(GateSet::CoverageLedger, "ledger-bad.json").await,
            EvidenceStatus::Failed
        );
        assert_eq!(
            run(GateSet::ReviewLoop, "review-loop-clean.json").await,
            EvidenceStatus::Passed
        );
        assert_eq!(
            run(GateSet::ReviewLoop, "review-loop-bad-transcript.json").await,
            EvidenceStatus::Failed
        );
    }
}
