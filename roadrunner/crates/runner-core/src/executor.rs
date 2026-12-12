//! The [`Executor`] trait every job-execution backend (`executor-oci`, and eventually
//! `executor-buildkit`/`executor-microvm`) implements.
//!
//! Adapted from cirun-agent's `Executor` trait (`inspect`/`spawn`/`kill`/`list_owned` behind a
//! default-impl `provision()` state machine — see `THIRD-PARTY-NOTICES.md`), but reshaped:
//! cirun-agent's primitives exist to provision a *long-lived runner VM/container that itself
//! registers with GitHub/GitLab and polls for work* — a fundamentally different job than this
//! workspace's, which executes one leased [`runner_protocol::JobLease`] directly and reports a
//! [`runner_protocol::JobResult`]. `prepare`/`run`/`cleanup` matches that job-execution model
//! instead.

use std::any::Any;
use std::sync::Arc;

use async_trait::async_trait;
use runner_protocol::{JobLease, JobResult};

/// Opaque, executor-owned state produced by [`Executor::prepare`] and consumed by
/// [`Executor::run`]/[`Executor::cleanup`]. Carries the lease it was prepared for so callers
/// don't need to thread it through separately.
///
/// `run` takes `&PreparedJob` (a borrow), not owned — a deliberate refinement from the daemon's
/// original two-owned-values sketch: `cleanup` also needs the prepared state afterward (to tear
/// down whatever `prepare` created), and a value consumed by `run` would no longer be available
/// for `cleanup` to receive. Borrowing in `run` and consuming in `cleanup` lets the same
/// `PreparedJob` flow through both.
pub struct PreparedJob {
    pub lease: JobLease,
    state: Box<dyn Any + Send + Sync>,
}

impl PreparedJob {
    pub fn new<T: Send + Sync + 'static>(lease: JobLease, state: T) -> Self {
        Self {
            lease,
            state: Box::new(state),
        }
    }

    /// Downcast back to the concrete state an executor's own `prepare` stashed. Panics if called
    /// with a `PreparedJob` another executor produced — a programmer error (wrong executor
    /// dispatched to the wrong prepared job), not a data error, so a loud panic beats a silent
    /// wrong-behavior path.
    #[must_use]
    pub fn state<T: 'static>(&self) -> &T {
        self.state.downcast_ref::<T>().unwrap_or_else(|| {
            panic!(
                "PreparedJob state type mismatch for job {} — an executor's run/cleanup was called with another executor's PreparedJob",
                self.lease.job.job_id
            )
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Live output/progress callback. A trait (not a channel directly) so tests can inject a
/// Vec-collecting sink without spinning up a real channel — see `executor-oci`'s tests for the
/// pattern. `log-stream` (not yet built — see that crate's doc) is the eventual production
/// implementation: chunking, redaction, resumable upload sit behind this same interface.
pub trait EventSink: Send + Sync {
    fn emit_line(&self, stream: OutputStream, line: &str);
    fn emit_progress(&self, message: &str);
}

/// An [`EventSink`] that discards everything — the default for callers that don't need live
/// output (most tests, and any caller that only cares about the final [`JobResult`]).
pub struct NullEventSink;

impl EventSink for NullEventSink {
    fn emit_line(&self, _stream: OutputStream, _line: &str) {}
    fn emit_progress(&self, _message: &str) {}
}

#[derive(Debug, thiserror::Error)]
pub enum ExecutorError {
    #[error("job spec invalid for this executor: {0}")]
    InvalidSpec(String),
    #[error("sandbox setup failed: {0}")]
    PrepareFailed(String),
    #[error("execution failed: {0}")]
    RunFailed(String),
    #[error("cleanup failed: {0}")]
    CleanupFailed(String),
}

#[async_trait]
pub trait Executor: Send + Sync {
    /// The wire name this executor registers under — must match a
    /// [`runner_protocol::JobSpec::executor`] value and a
    /// [`runner_protocol::RunnerCapabilities::executors`] entry.
    fn kind(&self) -> &'static str;

    /// Set up whatever the job needs to run (a sandbox, a container, a VM) but do not run it yet.
    async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError>;

    /// Run the prepared job to completion, streaming live output through `events`.
    async fn run(
        &self,
        prepared: &PreparedJob,
        events: &dyn EventSink,
    ) -> Result<JobResult, ExecutorError>;

    /// Tear down whatever `prepare` created. Callers must call this even when `run` failed or
    /// errored — see `runner-core::daemon`'s dispatch loop, which always calls `cleanup` in a
    /// `finally`-shaped path regardless of `run`'s outcome.
    async fn cleanup(&self, prepared: PreparedJob) -> Result<(), ExecutorError>;
}

/// A boxed, shareable executor — what [`crate::registry::ExecutorRegistry`] stores.
pub type SharedExecutor = Arc<dyn Executor>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_job_state_round_trips_through_downcast() {
        let lease = crate::testing::test_lease("oci");
        let prepared = PreparedJob::new(lease, 42u32);
        assert_eq!(*prepared.state::<u32>(), 42);
    }

    #[test]
    #[should_panic(expected = "PreparedJob state type mismatch")]
    fn prepared_job_state_panics_on_wrong_type() {
        let lease = crate::testing::test_lease("oci");
        let prepared = PreparedJob::new(lease, 42u32);
        let _ = prepared.state::<String>();
    }

    #[test]
    fn null_event_sink_accepts_everything_without_panicking() {
        let sink = NullEventSink;
        sink.emit_line(OutputStream::Stdout, "hello");
        sink.emit_line(OutputStream::Stderr, "oops");
        sink.emit_progress("50%");
    }
}
