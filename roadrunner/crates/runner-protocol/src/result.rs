//! What happened when a job ran.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::job::JobId;
use crate::lease::LeaseId;

/// Mirrors the real, distinguishable ways a job execution ends — not just "exit code 0 or not."
/// An executor that only has an exit code (most of them) maps cleanly onto `Succeeded`/`Failed`;
/// `TimedOut`/`OomKilled` exist because a caller deciding whether to retry needs to tell "the
/// command legitimately failed" apart from "the sandbox killed it," the same distinction
/// `saga`'s runner-contract makes via `FailureCategory` for infra jobs (see
/// `tascloud-saga-galvanize-runner-architecture` for that prior art) — this is the CI-job
/// analogue, not a port of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum JobOutcome {
    /// The command ran to completion with exit code 0. A nonzero exit is [`JobOutcome::Failed`],
    /// never a `Succeeded` carrying a nonzero code — there is exactly one way to represent
    /// "exited 0" so callers can match on the variant instead of also checking a field.
    Succeeded,
    Failed {
        exit_code: i32,
    },
    TimedOut,
    OomKilled,
    /// Never actually started, or was killed for a reason unrelated to the job's own exit —
    /// executor setup failure, sandbox creation failure, spec validation failure.
    Aborted {
        reason: String,
    },
}

impl JobOutcome {
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, JobOutcome::Succeeded)
    }

    /// Build the outcome from a raw process exit code — the one place `0 vs nonzero` gets
    /// interpreted, so executors don't each re-derive it.
    #[must_use]
    pub fn from_exit_code(exit_code: i32) -> Self {
        if exit_code == 0 {
            JobOutcome::Succeeded
        } else {
            JobOutcome::Failed { exit_code }
        }
    }
}

/// One thing a job produced, addressed by content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputArtifact {
    /// `"oci-image"`, `"sbom"`, `"provenance"`, ... A string for the same reason executor kinds
    /// are: this crate does not own the closed set of things jobs will produce.
    pub kind: String,
    /// Where it can be fetched (e.g. `registry.example/app@sha256:...`).
    pub uri: String,
    /// `sha256:<64 hex>`.
    pub digest: String,
}

/// How much stdout the runner keeps in [`JobOutput::stdout_tail`].
pub const STDOUT_TAIL_MAX_BYTES: usize = 256 * 1024;

/// What a job produced beyond its exit status. Empty for ordinary command jobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobOutput {
    pub artifacts: Vec<OutputArtifact>,
    /// The tail of the job's stdout (the last [`STDOUT_TAIL_MAX_BYTES`] bytes), captured by the runner
    /// daemon. It is how a command job that prints structured output (a catalogue search, a report)
    /// hands it back without an artifact store. stderr is not included. `None` when nothing was printed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_tail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobResult {
    pub job_id: JobId,
    pub lease_id: LeaseId,
    pub outcome: JobOutcome,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// Artifacts produced (build jobs). `None` for command jobs and for results written before
    /// this field existed.
    #[serde(default)]
    pub output: Option<JobOutput>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdout_tail_round_trips_and_is_optional_on_the_wire() {
        let with = JobOutput {
            artifacts: vec![],
            stdout_tail: Some("x".to_owned()),
        };
        let json = serde_json::to_string(&with).unwrap();
        assert_eq!(serde_json::from_str::<JobOutput>(&json).unwrap(), with);
        // Results written before the field existed still parse, and an empty tail is not serialised.
        assert_eq!(
            serde_json::from_str::<JobOutput>(r#"{"artifacts":[]}"#).unwrap(),
            JobOutput::default()
        );
        assert!(!serde_json::to_string(&JobOutput::default())
            .unwrap()
            .contains("stdout_tail"));
    }

    #[test]
    fn only_succeeded_counts_as_success() {
        assert!(JobOutcome::Succeeded.is_success());
        assert!(!JobOutcome::Failed { exit_code: 1 }.is_success());
        assert!(!JobOutcome::TimedOut.is_success());
        assert!(!JobOutcome::OomKilled.is_success());
        assert!(!JobOutcome::Aborted {
            reason: "x".to_string()
        }
        .is_success());
    }

    #[test]
    fn from_exit_code_maps_zero_to_succeeded_and_nonzero_to_failed() {
        assert_eq!(JobOutcome::from_exit_code(0), JobOutcome::Succeeded);
        assert_eq!(
            JobOutcome::from_exit_code(1),
            JobOutcome::Failed { exit_code: 1 }
        );
        assert_eq!(
            JobOutcome::from_exit_code(-1),
            JobOutcome::Failed { exit_code: -1 }
        );
    }
}
