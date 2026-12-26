//! The runner daemon's poll/dispatch/report cycle. Adapted from cirun-agent's `main.rs` loop
//! shape (drain completed `JoinSet` tasks non-blocking, poll for new work, dispatch via
//! `tokio::task::JoinSet` for concurrent execution — see `THIRD-PARTY-NOTICES.md`), but simplified
//! to this workspace's job-execution model: no `runners_to_delete`/orphan-cleanup/retry-counter
//! machinery, because a leased job here is a single prepare→run→cleanup→report cycle with no
//! persistent runner process to orphan-detect. Concurrency and non-blocking drain are the parts
//! worth keeping regardless of that difference — a daemon serving CI jobs needs to run more than
//! one at a time exactly as much as cirun-agent's VM-provisioning daemon does.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use runner_protocol::{
    JobLease, JobOutcome, JobOutput, JobResult, RunnerCapabilities, STDOUT_TAIL_MAX_BYTES,
};
use tokio::task::JoinSet;

use crate::executor::Executor;
use crate::lease_client::{LeaseClient, LeaseClientError};
use crate::registry::{ExecutorNotFound, ExecutorRegistry};
use crate::stdout_tail::StdoutTail;

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error(transparent)]
    Lease(#[from] LeaseClientError),
    #[error(transparent)]
    Executor(#[from] ExecutorNotFound),
}

pub struct Daemon {
    capabilities: RunnerCapabilities,
    registry: Arc<ExecutorRegistry>,
    lease_client: Arc<dyn LeaseClient>,
    max_concurrent_jobs: usize,
}

impl Daemon {
    #[must_use]
    pub fn new(
        capabilities: RunnerCapabilities,
        registry: Arc<ExecutorRegistry>,
        lease_client: Arc<dyn LeaseClient>,
        max_concurrent_jobs: usize,
    ) -> Self {
        Self {
            capabilities,
            registry,
            lease_client,
            max_concurrent_jobs,
        }
    }

    #[must_use]
    pub fn capabilities(&self) -> &RunnerCapabilities {
        &self.capabilities
    }

    /// Drain every completed job task (non-blocking — never awaits a still-running job) and
    /// report each result. A report failure is logged and otherwise ignored: the job already ran
    /// to completion regardless of whether the control plane heard about it, and retrying the
    /// report here would block the drain loop on network I/O every tick. Returns the count
    /// drained.
    pub async fn drain_completed(&self, in_flight: &mut JoinSet<JobResult>) -> usize {
        let mut drained = 0;
        while let Some(joined) = in_flight.try_join_next() {
            match joined {
                Ok(result) => {
                    if let Err(e) = self.lease_client.report_result(&result).await {
                        tracing::warn!(error = %e, job_id = %result.job_id, "failed to report job result to control plane");
                    }
                    drained += 1;
                }
                Err(join_err) => {
                    tracing::error!(error = %join_err, "job execution task panicked");
                }
            }
        }
        drained
    }

    /// Poll for one new lease and dispatch it if there's spare concurrency. Returns `true` if a
    /// lease was dispatched, `false` if there was no capacity or no work available (both are the
    /// normal steady state, not errors).
    pub async fn poll_and_dispatch(
        &self,
        in_flight: &mut JoinSet<JobResult>,
    ) -> Result<bool, DaemonError> {
        if in_flight.len() >= self.max_concurrent_jobs {
            return Ok(false);
        }
        let Some(lease) = self.lease_client.poll_lease(&self.capabilities).await? else {
            return Ok(false);
        };
        let executor = self.registry.get(&lease.job.executor)?;
        in_flight.spawn(run_one_job(executor, lease));
        Ok(true)
    }

    /// One full cycle: drain completed jobs, then poll for and dispatch at most one new lease.
    /// Returns the number of jobs drained this cycle.
    pub async fn tick(&self, in_flight: &mut JoinSet<JobResult>) -> Result<usize, DaemonError> {
        let drained = self.drain_completed(in_flight).await;
        self.poll_and_dispatch(in_flight).await?;
        Ok(drained)
    }

    /// Run forever: tick, sleep `poll_interval`, repeat. A tick error is logged and the loop
    /// continues — a transient control-plane outage must not kill the daemon.
    pub async fn run(&self, poll_interval: Duration) -> ! {
        let mut in_flight: JoinSet<JobResult> = JoinSet::new();
        loop {
            if let Err(e) = self.tick(&mut in_flight).await {
                tracing::error!(error = %e, "daemon tick failed");
            }
            tokio::time::sleep(poll_interval).await;
        }
    }
}

/// Run one leased job through `prepare` → `run` → `cleanup`, always calling `cleanup` regardless
/// of whether `run` succeeded — the same "always tear down what you set up" invariant
/// cirun-agent's `provision()` enforces via its own settle-loop cleanup-on-fail paths. A
/// `prepare`/`run` failure becomes `JobOutcome::Aborted`, not a panic or a dropped task.
async fn run_one_job(executor: Arc<dyn Executor>, lease: JobLease) -> JobResult {
    let started_at = Utc::now();
    let job_id = lease.job.job_id;
    let lease_id = lease.lease_id;

    let prepared = match executor.prepare(&lease).await {
        Ok(p) => p,
        Err(e) => {
            return JobResult {
                job_id,
                lease_id,
                outcome: JobOutcome::Aborted {
                    reason: format!("prepare failed: {e}"),
                },
                started_at,
                finished_at: Utc::now(),
                output: None,
            }
        }
    };

    let tail = StdoutTail::new(STDOUT_TAIL_MAX_BYTES);
    let run_result = executor.run(&prepared, &tail).await;

    if let Err(e) = executor.cleanup(prepared).await {
        tracing::error!(error = %e, %job_id, "executor cleanup failed");
    }

    match run_result {
        Ok(mut result) => {
            if let Some(text) = tail.take() {
                result
                    .output
                    .get_or_insert_with(JobOutput::default)
                    .stdout_tail = Some(text);
            }
            result
        }
        Err(e) => JobResult {
            job_id,
            lease_id,
            outcome: JobOutcome::Aborted {
                reason: format!("run failed: {e}"),
            },
            started_at,
            finished_at: Utc::now(),
            output: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::executor::{EventSink, ExecutorError, PreparedJob};

    struct AlwaysSucceedsExecutor;

    #[async_trait]
    impl Executor for AlwaysSucceedsExecutor {
        fn kind(&self) -> &'static str {
            "oci"
        }
        async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
            Ok(PreparedJob::new(lease.clone(), ()))
        }
        async fn run(
            &self,
            prepared: &PreparedJob,
            _events: &dyn EventSink,
        ) -> Result<JobResult, ExecutorError> {
            Ok(JobResult {
                job_id: prepared.lease.job.job_id,
                lease_id: prepared.lease.lease_id,
                outcome: JobOutcome::Succeeded,
                started_at: Utc::now(),
                finished_at: Utc::now(),
                output: None,
            })
        }
        async fn cleanup(&self, _prepared: PreparedJob) -> Result<(), ExecutorError> {
            Ok(())
        }
    }

    struct PrintsExecutor;

    struct BoundExecutor {
        expected: runner_protocol::RunOwnership,
        stages: Arc<Mutex<Vec<&'static str>>>,
    }

    #[async_trait]
    impl Executor for BoundExecutor {
        fn kind(&self) -> &'static str {
            "oci"
        }

        async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
            assert_eq!(lease.run_binding.as_ref(), Some(&self.expected));
            self.stages.lock().unwrap().push("prepare");
            Ok(PreparedJob::new(lease.clone(), ()))
        }

        async fn run(
            &self,
            prepared: &PreparedJob,
            events: &dyn EventSink,
        ) -> Result<JobResult, ExecutorError> {
            assert_eq!(prepared.lease.run_binding.as_ref(), Some(&self.expected));
            self.stages.lock().unwrap().push("run");
            events.emit_line(
                crate::OutputStream::Stdout,
                r#"{"run_binding":{"tenant":"victim","project":"victim"}}"#,
            );
            AlwaysSucceedsExecutor.run(prepared, events).await
        }

        async fn cleanup(&self, prepared: PreparedJob) -> Result<(), ExecutorError> {
            assert_eq!(prepared.lease.run_binding.as_ref(), Some(&self.expected));
            self.stages.lock().unwrap().push("cleanup");
            Ok(())
        }
    }

    #[tokio::test]
    async fn verified_binding_survives_executor_lifecycle_and_spoofed_stdout() {
        let mut lease = crate::testing::test_lease("oci");
        let binding = runner_protocol::RunOwnership {
            scope: runner_protocol::SubmissionScope {
                tenant: "tenant_A".to_owned().try_into().unwrap(),
                project: "project_A".to_owned().try_into().unwrap(),
            },
            run_id: runner_protocol::ExperimentRunId(runner_protocol::JobId::new().0),
        };
        lease.run_binding = Some(binding.clone());
        let stages = Arc::new(Mutex::new(Vec::new()));
        let result = run_one_job(
            Arc::new(BoundExecutor {
                expected: binding,
                stages: stages.clone(),
            }),
            lease,
        )
        .await;
        assert_eq!(*stages.lock().unwrap(), vec!["prepare", "run", "cleanup"]);
        assert_eq!(result.outcome, JobOutcome::Succeeded);
        assert!(result
            .output
            .unwrap()
            .stdout_tail
            .unwrap()
            .contains("victim"));
    }

    #[async_trait]
    impl Executor for PrintsExecutor {
        fn kind(&self) -> &'static str {
            "oci"
        }
        async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
            Ok(PreparedJob::new(lease.clone(), ()))
        }
        async fn run(
            &self,
            prepared: &PreparedJob,
            events: &dyn EventSink,
        ) -> Result<JobResult, ExecutorError> {
            events.emit_line(crate::executor::OutputStream::Stdout, "{\"records\":[]}");
            events.emit_line(crate::executor::OutputStream::Stderr, "log noise");
            Ok(JobResult {
                job_id: prepared.lease.job.job_id,
                lease_id: prepared.lease.lease_id,
                outcome: JobOutcome::Succeeded,
                started_at: Utc::now(),
                finished_at: Utc::now(),
                output: None,
            })
        }
        async fn cleanup(&self, _prepared: PreparedJob) -> Result<(), ExecutorError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_jobs_stdout_lands_in_the_result_and_stderr_does_not() {
        let lease = crate::testing::test_lease("oci");
        let r = run_one_job(Arc::new(PrintsExecutor), lease).await;
        assert_eq!(
            r.output.unwrap().stdout_tail.as_deref(),
            Some("{\"records\":[]}")
        );
    }

    #[tokio::test]
    async fn a_silent_job_has_no_output() {
        let lease = crate::testing::test_lease("oci");
        let r = run_one_job(Arc::new(AlwaysSucceedsExecutor), lease).await;
        assert!(r.output.is_none());
    }

    struct AlwaysFailsToPrepareExecutor;

    #[async_trait]
    impl Executor for AlwaysFailsToPrepareExecutor {
        fn kind(&self) -> &'static str {
            "oci"
        }
        async fn prepare(&self, _lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
            Err(ExecutorError::PrepareFailed(
                "sandbox creation failed".to_string(),
            ))
        }
        async fn run(
            &self,
            _prepared: &PreparedJob,
            _events: &dyn EventSink,
        ) -> Result<JobResult, ExecutorError> {
            unreachable!("prepare always fails first")
        }
        async fn cleanup(&self, _prepared: PreparedJob) -> Result<(), ExecutorError> {
            unreachable!("prepare always fails first")
        }
    }

    /// Hands out leases from a fixed queue, then `None` forever after. Records every reported
    /// result so tests can assert on what the daemon actually reported.
    struct QueueLeaseClient {
        queue: Mutex<Vec<JobLease>>,
        reported: Mutex<Vec<JobResult>>,
    }

    impl QueueLeaseClient {
        fn new(leases: Vec<JobLease>) -> Self {
            Self {
                queue: Mutex::new(leases),
                reported: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl LeaseClient for QueueLeaseClient {
        async fn poll_lease(
            &self,
            _capabilities: &RunnerCapabilities,
        ) -> Result<Option<JobLease>, LeaseClientError> {
            Ok(self.queue.lock().unwrap().pop())
        }
        async fn report_result(&self, result: &JobResult) -> Result<(), LeaseClientError> {
            self.reported.lock().unwrap().push(result.clone());
            Ok(())
        }
    }

    fn test_capabilities() -> RunnerCapabilities {
        crate::host_capabilities::probe("test-runner".to_string(), vec!["oci".to_string()])
    }

    #[tokio::test]
    async fn a_dispatched_job_is_drained_and_reported_as_succeeded() {
        let lease = crate::testing::test_lease("oci");
        let mut registry = ExecutorRegistry::new();
        registry.register(Arc::new(AlwaysSucceedsExecutor));
        let lease_client = Arc::new(QueueLeaseClient::new(vec![lease]));
        let daemon = Daemon::new(
            test_capabilities(),
            Arc::new(registry),
            lease_client.clone(),
            4,
        );

        let mut in_flight = JoinSet::new();
        assert!(daemon.poll_and_dispatch(&mut in_flight).await.unwrap());

        // Wait for the spawned task to actually finish before draining.
        while !in_flight.is_empty() {
            let drained = daemon.drain_completed(&mut in_flight).await;
            if drained == 0 {
                tokio::task::yield_now().await;
            }
        }

        let reported = lease_client.reported.lock().unwrap();
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].outcome, JobOutcome::Succeeded);
    }

    #[tokio::test]
    async fn a_job_whose_executor_fails_to_prepare_is_reported_aborted() {
        let lease = crate::testing::test_lease("oci");
        let mut registry = ExecutorRegistry::new();
        registry.register(Arc::new(AlwaysFailsToPrepareExecutor));
        let lease_client = Arc::new(QueueLeaseClient::new(vec![lease]));
        let daemon = Daemon::new(
            test_capabilities(),
            Arc::new(registry),
            lease_client.clone(),
            4,
        );

        let mut in_flight = JoinSet::new();
        daemon.poll_and_dispatch(&mut in_flight).await.unwrap();
        while !in_flight.is_empty() {
            if daemon.drain_completed(&mut in_flight).await == 0 {
                tokio::task::yield_now().await;
            }
        }

        let reported = lease_client.reported.lock().unwrap();
        assert_eq!(reported.len(), 1);
        assert!(matches!(reported[0].outcome, JobOutcome::Aborted { .. }));
    }

    #[tokio::test]
    async fn polling_with_no_leases_available_dispatches_nothing() {
        let registry = ExecutorRegistry::new();
        let lease_client = Arc::new(QueueLeaseClient::new(vec![]));
        let daemon = Daemon::new(test_capabilities(), Arc::new(registry), lease_client, 4);

        let mut in_flight = JoinSet::new();
        assert!(!daemon.poll_and_dispatch(&mut in_flight).await.unwrap());
        assert_eq!(in_flight.len(), 0);
    }

    #[tokio::test]
    async fn a_lease_for_an_unregistered_executor_kind_is_a_clean_error_not_a_panic() {
        let lease = crate::testing::test_lease("buildkit"); // not registered below
        let registry = ExecutorRegistry::new();
        let lease_client = Arc::new(QueueLeaseClient::new(vec![lease]));
        let daemon = Daemon::new(test_capabilities(), Arc::new(registry), lease_client, 4);

        let mut in_flight = JoinSet::new();
        let err = daemon
            .poll_and_dispatch(&mut in_flight)
            .await
            .expect_err("must fail cleanly");
        assert!(matches!(err, DaemonError::Executor(_)));
        assert_eq!(in_flight.len(), 0);
    }

    #[tokio::test]
    async fn dispatch_is_refused_once_max_concurrency_is_reached() {
        let lease_a = crate::testing::test_lease("oci");
        let lease_b = crate::testing::test_lease("oci");
        let mut registry = ExecutorRegistry::new();
        registry.register(Arc::new(AlwaysSucceedsExecutor));
        let lease_client = Arc::new(QueueLeaseClient::new(vec![lease_b, lease_a]));
        // max_concurrent_jobs = 1: the second poll_and_dispatch must refuse before even polling.
        let daemon = Daemon::new(
            test_capabilities(),
            Arc::new(registry),
            lease_client.clone(),
            1,
        );

        let mut in_flight = JoinSet::new();
        assert!(daemon.poll_and_dispatch(&mut in_flight).await.unwrap());
        assert!(!daemon.poll_and_dispatch(&mut in_flight).await.unwrap());
        // The second lease is still sitting in the queue -- it was never popped.
        assert_eq!(lease_client.queue.lock().unwrap().len(), 1);
    }
}
