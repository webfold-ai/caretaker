//! The runner daemon's view of the control plane: poll for a lease, report a result. A trait
//! (not a concrete HTTP client) so [`crate::daemon::Daemon`] is testable without a real server —
//! see `crate::daemon`'s tests for a fake implementation. Deliberately the entire surface: no
//! `runners_to_delete`/provisioning-fan-out concept like cirun-agent's `CirunClient` has, because
//! this workspace's jobs don't provision long-lived nested runners — see `crate::executor`'s doc
//! for why that whole concept doesn't carry over.

use async_trait::async_trait;
use runner_protocol::{JobLease, JobResult, RunnerCapabilities};

#[derive(Debug, thiserror::Error)]
pub enum LeaseClientError {
    #[error("control plane request failed: {0}")]
    Request(String),
    #[error("control plane response was malformed: {0}")]
    MalformedResponse(String),
}

#[async_trait]
pub trait LeaseClient: Send + Sync {
    /// Ask for one job lease this runner can serve, given `capabilities`. `Ok(None)` means "no
    /// work available right now" — not an error, the normal steady state of a poll loop.
    async fn poll_lease(
        &self,
        capabilities: &RunnerCapabilities,
    ) -> Result<Option<JobLease>, LeaseClientError>;

    /// Report a completed job's result. Best-effort from the daemon's perspective (a failed
    /// report does not undo the job having run) — see `crate::daemon`'s dispatch loop for exactly
    /// how a report failure is handled (logged, not retried indefinitely).
    async fn report_result(&self, result: &JobResult) -> Result<(), LeaseClientError>;
}
