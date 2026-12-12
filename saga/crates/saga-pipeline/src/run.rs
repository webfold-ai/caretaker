//! The stage machine for one pipeline run.
//!
//! ```text
//! production: Build -> Test -> Publish -> DeployStaging -> VerifyStaging -> Approve -> Promote
//! preview:    Build -> Test -> Publish -> DeployPreview -> VerifyPreview
//! ```
//!
//! Promotion deploys the digest that was built and verified in staging; it never rebuilds
//! (INV-01, INV-03). A run only moves forward by completing exactly its current stage, so a
//! stale or duplicated worker report is refused instead of skipping a gate. Approval requires
//! someone other than the person whose push triggered the run (separation of duties).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::build::{is_sha256_digest, BuildOutput, PublishPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Build,
    Test,
    Publish,
    DeployStaging,
    VerifyStaging,
    Approve,
    Promote,
    DeployPreview,
    VerifyPreview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunKind {
    Production,
    Preview,
}

impl RunKind {
    #[must_use]
    pub const fn stages(self) -> &'static [Stage] {
        match self {
            Self::Production => &[
                Stage::Build,
                Stage::Test,
                Stage::Publish,
                Stage::DeployStaging,
                Stage::VerifyStaging,
                Stage::Approve,
                Stage::Promote,
            ],
            Self::Preview => &[
                Stage::Build,
                Stage::Test,
                Stage::Publish,
                Stage::DeployPreview,
                Stage::VerifyPreview,
            ],
        }
    }

    /// Previews are throwaway and TTL-bound; production artifacts must be fully attested.
    #[must_use]
    pub const fn publish_policy(self) -> PublishPolicy {
        match self {
            Self::Production => PublishPolicy::PRODUCTION,
            Self::Preview => PublishPolicy::PREVIEW,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum RunState {
    Running { stage: Stage },
    AwaitingApproval,
    Succeeded,
    Failed { stage: Stage, reason: String },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub approver: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    #[error("run is already finished")]
    Finished,
    #[error("stage {reported:?} reported but the run is at {current:?}")]
    WrongStage { reported: Stage, current: Stage },
    #[error("the run is waiting for approval, not for a stage result")]
    AwaitingApproval,
    #[error("the run is not waiting for approval")]
    NotAwaitingApproval,
    #[error("{0:?} triggered this run and cannot approve it")]
    SelfApproval(String),
    #[error("{0:?} already approved")]
    DuplicateApproval(String),
    #[error("build output is not publishable: {0}")]
    Unpublishable(String),
    #[error("a build result must carry the build output")]
    MissingBuildOutput,
}

/// One pipeline run. All transitions are explicit; nothing is time-driven.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineRun {
    pub kind: RunKind,
    /// Who triggered it (the pusher). Cannot be the sole approver.
    pub triggered_by: String,
    /// Approvals needed before promotion; at least 1 for production.
    pub approvals_required: u8,
    state: RunState,
    approvals: Vec<Approval>,
    /// Digest pinned by the build; every later stage deploys exactly this.
    digest: Option<String>,
    /// What the build output must carry before it may be published.
    policy: PublishPolicy,
}

impl PipelineRun {
    #[must_use]
    pub fn new(kind: RunKind, triggered_by: &str, approvals_required: u8) -> Self {
        Self {
            kind,
            triggered_by: triggered_by.to_string(),
            approvals_required: approvals_required.max(1),
            state: RunState::Running {
                stage: Stage::Build,
            },
            approvals: Vec::new(),
            digest: None,
            policy: kind.publish_policy(),
        }
    }

    /// Override the publish policy (a project that has opted out of some evidence). The default
    /// is the run kind's own policy.
    #[must_use]
    pub const fn with_policy(mut self, policy: PublishPolicy) -> Self {
        self.policy = policy;
        self
    }

    #[must_use]
    pub fn state(&self) -> &RunState {
        &self.state
    }

    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    #[must_use]
    pub fn approvals(&self) -> &[Approval] {
        &self.approvals
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(
            self.state,
            RunState::Succeeded | RunState::Failed { .. } | RunState::Cancelled
        )
    }

    fn next_after(&self, stage: Stage) -> Option<Stage> {
        let stages = self.kind.stages();
        let i = stages.iter().position(|s| *s == stage)?;
        stages.get(i + 1).copied()
    }

    fn advance_from(&mut self, stage: Stage) {
        self.state = match self.next_after(stage) {
            None => RunState::Succeeded,
            Some(Stage::Approve) => RunState::AwaitingApproval,
            Some(next) => RunState::Running { stage: next },
        };
    }

    fn current(&self) -> Result<Stage, RunError> {
        match &self.state {
            RunState::Running { stage } => Ok(*stage),
            RunState::AwaitingApproval => Err(RunError::AwaitingApproval),
            _ => Err(RunError::Finished),
        }
    }

    /// The build stage finished: pin its digest, enforcing the publish gate for this run kind.
    pub fn complete_build(&mut self, out: &BuildOutput) -> Result<(), RunError> {
        let stage = self.current()?;
        if stage != Stage::Build {
            return Err(RunError::WrongStage {
                reported: Stage::Build,
                current: stage,
            });
        }
        out.check_publishable(self.policy)
            .map_err(|e| RunError::Unpublishable(e.to_string()))?;
        self.digest = Some(out.digest.clone());
        self.advance_from(Stage::Build);
        Ok(())
    }

    /// Any non-build, non-approval stage finished successfully.
    pub fn complete(&mut self, stage: Stage) -> Result<(), RunError> {
        let current = self.current()?;
        if stage != current {
            return Err(RunError::WrongStage {
                reported: stage,
                current,
            });
        }
        if stage == Stage::Build {
            return Err(RunError::MissingBuildOutput);
        }
        self.advance_from(stage);
        Ok(())
    }

    /// A stage failed. The run stops; there is no automatic retry here, a retry is a new run.
    pub fn fail(&mut self, stage: Stage, reason: &str) -> Result<(), RunError> {
        let current = self.current()?;
        if stage != current {
            return Err(RunError::WrongStage {
                reported: stage,
                current,
            });
        }
        self.state = RunState::Failed {
            stage,
            reason: reason.to_string(),
        };
        Ok(())
    }

    pub fn cancel(&mut self) {
        if !self.is_finished() {
            self.state = RunState::Cancelled;
        }
    }

    /// Record an approval. Enough distinct approvers moves the run on to promotion.
    pub fn approve(&mut self, approver: &str, at: DateTime<Utc>) -> Result<(), RunError> {
        if self.is_finished() {
            return Err(RunError::Finished);
        }
        if self.state != RunState::AwaitingApproval {
            return Err(RunError::NotAwaitingApproval);
        }
        if approver == self.triggered_by {
            return Err(RunError::SelfApproval(approver.to_string()));
        }
        if self.approvals.iter().any(|a| a.approver == approver) {
            return Err(RunError::DuplicateApproval(approver.to_string()));
        }
        self.approvals.push(Approval {
            approver: approver.to_string(),
            at,
        });
        if self.approvals.len() >= usize::from(self.approvals_required) {
            self.advance_from(Stage::Approve);
        }
        Ok(())
    }

    /// A rejection ends the run at the approval gate.
    pub fn reject(&mut self, approver: &str, reason: &str) -> Result<(), RunError> {
        if self.state != RunState::AwaitingApproval {
            return Err(if self.is_finished() {
                RunError::Finished
            } else {
                RunError::NotAwaitingApproval
            });
        }
        self.state = RunState::Failed {
            stage: Stage::Approve,
            reason: format!("rejected by {approver}: {reason}"),
        };
        Ok(())
    }
}

/// Sanity check a digest is what the run pinned (used before deploy/promote).
#[must_use]
pub fn matches_pin(run: &PipelineRun, digest: &str) -> bool {
    is_sha256_digest(digest) && run.digest() == Some(digest)
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use chrono::TimeZone;

    use super::*;
    use crate::build::EvidenceRef;
    use crate::lane::Lane;

    fn at() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).single().unwrap()
    }

    fn out(full: bool) -> BuildOutput {
        let ev = || {
            Some(EvidenceRef {
                digest: format!("sha256:{}", "b".repeat(64)),
                uri: "x".into(),
            })
        };
        BuildOutput {
            digest: format!("sha256:{}", "a".repeat(64)),
            size_bytes: 1,
            lane: Lane::OciYouki,
            sbom: ev(),
            provenance: ev(),
            signature: if full { ev() } else { None },
        }
    }

    fn drive_to_approval(r: &mut PipelineRun) {
        r.complete_build(&out(true)).unwrap();
        for s in [
            Stage::Test,
            Stage::Publish,
            Stage::DeployStaging,
            Stage::VerifyStaging,
        ] {
            r.complete(s).unwrap();
        }
    }

    #[test]
    fn production_runs_every_gate_in_order_and_ends_at_promote() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        drive_to_approval(&mut r);
        assert_eq!(r.state(), &RunState::AwaitingApproval);
        r.approve("bob", at()).unwrap();
        assert_eq!(
            r.state(),
            &RunState::Running {
                stage: Stage::Promote
            }
        );
        r.complete(Stage::Promote).unwrap();
        assert_eq!(r.state(), &RunState::Succeeded);
    }

    #[test]
    fn previews_skip_approval_and_promotion() {
        let mut r = PipelineRun::new(RunKind::Preview, "alice", 1);
        r.complete_build(&out(false)).unwrap();
        for s in [
            Stage::Test,
            Stage::Publish,
            Stage::DeployPreview,
            Stage::VerifyPreview,
        ] {
            r.complete(s).unwrap();
        }
        assert_eq!(r.state(), &RunState::Succeeded);
    }

    #[test]
    fn a_stage_cannot_be_skipped_or_replayed() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        r.complete_build(&out(true)).unwrap();
        assert!(matches!(
            r.complete(Stage::Publish),
            Err(RunError::WrongStage { .. })
        ));
        r.complete(Stage::Test).unwrap();
        assert!(
            matches!(r.complete(Stage::Test), Err(RunError::WrongStage { .. })),
            "stale report"
        );
    }

    #[test]
    fn the_build_stage_needs_output_not_a_bare_success() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        assert_eq!(r.complete(Stage::Build), Err(RunError::MissingBuildOutput));
    }

    #[test]
    fn production_refuses_an_unsigned_artifact_but_a_preview_accepts_it() {
        let mut p = PipelineRun::new(RunKind::Production, "alice", 1);
        assert!(matches!(
            p.complete_build(&out(false)),
            Err(RunError::Unpublishable(_))
        ));
        assert_eq!(
            p.state(),
            &RunState::Running {
                stage: Stage::Build
            },
            "no partial progress"
        );
        let mut v = PipelineRun::new(RunKind::Preview, "alice", 1);
        v.complete_build(&out(false)).unwrap();
    }

    #[test]
    fn a_project_can_opt_out_of_evidence_explicitly_and_only_that_run_is_affected() {
        let mut lax =
            PipelineRun::new(RunKind::Production, "alice", 1).with_policy(PublishPolicy {
                require_sbom: false,
                require_provenance: false,
                require_signature: false,
            });
        lax.complete_build(&out(false)).unwrap();
        let mut strict = PipelineRun::new(RunKind::Production, "alice", 1);
        assert!(strict
            .complete_build(&BuildOutput {
                sbom: None,
                provenance: None,
                signature: None,
                ..out(true)
            })
            .is_err());
    }

    #[test]
    fn the_pusher_cannot_approve_their_own_run() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        drive_to_approval(&mut r);
        assert_eq!(
            r.approve("alice", at()),
            Err(RunError::SelfApproval("alice".into()))
        );
        assert_eq!(r.state(), &RunState::AwaitingApproval);
    }

    #[test]
    fn two_person_approval_needs_two_distinct_approvers() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 2);
        drive_to_approval(&mut r);
        r.approve("bob", at()).unwrap();
        assert_eq!(
            r.approve("bob", at()),
            Err(RunError::DuplicateApproval("bob".into()))
        );
        assert_eq!(r.state(), &RunState::AwaitingApproval);
        r.approve("carol", at()).unwrap();
        assert_eq!(
            r.state(),
            &RunState::Running {
                stage: Stage::Promote
            }
        );
    }

    #[test]
    fn approving_outside_the_gate_is_refused() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        assert_eq!(r.approve("bob", at()), Err(RunError::NotAwaitingApproval));
    }

    #[test]
    fn a_rejection_ends_the_run_and_a_failed_run_cannot_continue() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        drive_to_approval(&mut r);
        r.reject("bob", "not today").unwrap();
        assert!(matches!(
            r.state(),
            RunState::Failed {
                stage: Stage::Approve,
                ..
            }
        ));
        assert_eq!(r.complete(Stage::Promote), Err(RunError::Finished));
        assert_eq!(r.approve("carol", at()), Err(RunError::Finished));
    }

    #[test]
    fn a_failed_stage_stops_the_run() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        r.complete_build(&out(true)).unwrap();
        r.fail(Stage::Test, "2 tests failed").unwrap();
        assert!(r.is_finished());
        assert_eq!(r.complete(Stage::Test), Err(RunError::Finished));
    }

    #[test]
    fn promotion_deploys_the_pinned_digest_only() {
        let mut r = PipelineRun::new(RunKind::Production, "alice", 1);
        r.complete_build(&out(true)).unwrap();
        let pinned = format!("sha256:{}", "a".repeat(64));
        assert!(matches_pin(&r, &pinned));
        assert!(!matches_pin(&r, &format!("sha256:{}", "c".repeat(64))));
        assert!(!matches_pin(&r, "latest"));
    }

    #[test]
    fn cancel_is_terminal_and_idempotent() {
        let mut r = PipelineRun::new(RunKind::Preview, "alice", 1);
        r.cancel();
        r.cancel();
        assert_eq!(r.state(), &RunState::Cancelled);
        assert_eq!(r.complete(Stage::Build), Err(RunError::Finished));
    }
}
