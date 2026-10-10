//! `executor-oci` — the rootless-container executor for ordinary CI command/test/lint jobs.
//!
//! ## Security posture (per-job, always on, not opt-in)
//!
//! - **Rootless where possible**: every job's container runs as a fixed non-root uid:gid
//!   (`docker_cli::NONROOT_USER`), never root — see that constant's doc for the exact scope and
//!   named limitation (the Docker *daemon* may still run as root; this crate controls what the
//!   job's own process runs as, not the daemon's own privilege level).
//! - **No Docker socket ever mounted into the job** — this crate's v1 has no mount-building logic
//!   at all yet (see "what's not here" below), so there is nothing to mount by omission; enforced
//!   further by a direct test (`docker_cli::tests::no_argument_anywhere_ever_mounts_the_docker_socket`)
//!   so a future change that adds mounts can't silently regress it.
//! - **No egress by default**: [`runner_protocol::NetworkPolicy::None`] → `--network none`.
//!   [`runner_protocol::NetworkPolicy::Allowlist`] is not enforced yet (no egress proxy exists) —
//!   treated as `--network none` too, which is strictly *more* restrictive than requested, never
//!   less. [`runner_protocol::NetworkPolicy::Unrestricted`] is only reachable for
//!   [`runner_protocol::TrustClass::Trusted`] jobs — `runner_protocol::JobSpec::validate` already
//!   refuses it on an untrusted job before this crate ever sees the spec.
//!
//! ## Attribution
//!
//! The container lifecycle (`docker create` with mount/limit/network flags, kept alive via
//! `sleep infinity`, commands run via `docker exec` so the container is reusable, `docker rm -f`
//! to tear down) is adapted from [rustwide](https://github.com/rust-lang/rustwide)'s
//! `SandboxBuilder`/`Container` (MIT OR Apache-2.0). The flag-injection defense on the image
//! field (`identifier::is_safe_docker_identifier`) is adapted from
//! [cirun-agent](https://github.com/cirunlabs/cirun-agent)'s `is_safe_docker_identifier` (MIT).
//! Full attribution and exactly what was kept/adapted/dropped from each is in this workspace's
//! `THIRD-PARTY-NOTICES.md`.
//!
//! ## Source
//!
//! A job with `JobSpec::source` gets its pinned commit fetched by `runner_core::source` (https
//! only, hooks off, HEAD verified against the pin) into a fresh directory that is mounted at
//! `/workspace` and made the working directory. It is the only host path ever mounted. A job
//! without `source` runs against the image's own filesystem as before.
//!
//! ## What's not here yet
//!
//! No `Allowlist` network enforcement (no egress proxy exists — see
//! above). No cgroup memory/OOM telemetry (rustwide has this; not adapted here, a real gap for
//! `log-stream`/observability work to pick up later).

mod docker_cli;

use async_trait::async_trait;
use chrono::Utc;
use runner_core::{EventSink, Executor, ExecutorError, PreparedJob};
use runner_protocol::{JobLease, JobOutcome, JobResult};

struct ContainerHandle {
    container_id: String,
    timeout: Option<std::time::Duration>,
    command: Vec<String>,
    /// The checked-out source. Held so the directory lives exactly as long as the container and
    /// is deleted when `cleanup` drops the handle.
    _workspace: Option<tempfile::TempDir>,
}

/// Fetch `job.source` into a fresh directory the container's fixed non-root user can write to.
async fn checkout_workspace(job: &runner_protocol::JobSpec) -> Result<Option<tempfile::TempDir>, ExecutorError> {
    let Some(src) = &job.source else { return Ok(None) };
    runner_core::source::checkout_to_tempdir(src, true)
        .await
        .map(Some)
        .map_err(|e| ExecutorError::PrepareFailed(format!("source checkout: {e}")))
}

#[derive(Default)]
pub struct OciExecutor;

impl OciExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Executor for OciExecutor {
    fn kind(&self) -> &'static str {
        "oci"
    }

    async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
        lease
            .job
            .validate()
            .map_err(|e| ExecutorError::InvalidSpec(e.to_string()))?;

        let workspace = checkout_workspace(&lease.job).await?;

        let container_id = docker_cli::create_and_start(&lease.job, workspace.as_ref().map(tempfile::TempDir::path))
            .await
            .map_err(|e| ExecutorError::PrepareFailed(e.to_string()))?;

        let handle = ContainerHandle {
            container_id,
            timeout: lease.job.timeout_secs.map(std::time::Duration::from_secs),
            command: lease.job.command.clone(),
            _workspace: workspace,
        };
        Ok(PreparedJob::new(lease.clone(), handle))
    }

    async fn run(&self, prepared: &PreparedJob, events: &dyn EventSink) -> Result<JobResult, ExecutorError> {
        let handle = prepared.state::<ContainerHandle>();
        let started_at = Utc::now();

        let outcome = docker_cli::exec_streaming(&handle.container_id, &handle.command, events, handle.timeout)
            .await
            .map_err(|e| ExecutorError::RunFailed(e.to_string()))?;

        let job_outcome = if outcome.timed_out {
            JobOutcome::TimedOut
        } else {
            JobOutcome::from_exit_code(outcome.exit_code.unwrap_or(-1))
        };

        Ok(JobResult {
            job_id: prepared.lease.job.job_id,
            lease_id: prepared.lease.lease_id,
            outcome: job_outcome,
            started_at,
            finished_at: Utc::now(),
            output: None,
        })
    }

    async fn cleanup(&self, prepared: PreparedJob) -> Result<(), ExecutorError> {
        let handle = prepared.state::<ContainerHandle>();
        docker_cli::remove(&handle.container_id)
            .await
            .map_err(|e| ExecutorError::CleanupFailed(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use runner_core::{NullEventSink, OutputStream};
    use runner_protocol::{NetworkPolicy, TrustClass};

    use super::*;

    struct CollectingSink {
        lines: std::sync::Mutex<Vec<(OutputStream, String)>>,
    }

    impl CollectingSink {
        fn new() -> Self {
            Self { lines: std::sync::Mutex::new(Vec::new()) }
        }
        fn stdout_text(&self) -> String {
            self.lines
                .lock()
                .unwrap()
                .iter()
                .filter(|(s, _)| *s == OutputStream::Stdout)
                .map(|(_, l)| l.clone())
                .collect::<Vec<_>>()
                .join("\n")
        }
    }

    impl EventSink for CollectingSink {
        fn emit_line(&self, stream: OutputStream, line: &str) {
            self.lines.lock().unwrap().push((stream, line.to_string()));
        }
        fn emit_progress(&self, _message: &str) {}
    }

    fn lease_running(command: Vec<&str>) -> JobLease {
        let mut lease = runner_core::testing::test_lease("oci");
        lease.job.command = command.into_iter().map(str::to_string).collect();
        lease
    }

    /// Real end-to-end run against the live Docker daemon on this host: create, start, exec,
    /// stream output, tear down. Not mocked -- if this test is flaky, it's a real problem with
    /// the executor, not a fake-environment artifact.
    #[tokio::test]
    async fn a_real_job_runs_end_to_end_and_streams_its_output() {
        let executor = OciExecutor::new();
        let lease = lease_running(vec!["echo", "hello from executor-oci"]);
        let sink = CollectingSink::new();

        let prepared = executor.prepare(&lease).await.expect("prepare must succeed");
        let result = executor.run(&prepared, &sink).await.expect("run must succeed");
        executor.cleanup(prepared).await.expect("cleanup must succeed");

        assert_eq!(result.outcome, JobOutcome::Succeeded);
        assert!(sink.stdout_text().contains("hello from executor-oci"), "got: {}", sink.stdout_text());
    }

    #[tokio::test]
    async fn a_nonzero_exit_is_reported_as_failed_with_the_real_exit_code() {
        let executor = OciExecutor::new();
        let lease = lease_running(vec!["sh", "-c", "exit 7"]);

        let prepared = executor.prepare(&lease).await.expect("prepare must succeed");
        let result = executor.run(&prepared, &NullEventSink).await.expect("run must succeed");
        executor.cleanup(prepared).await.expect("cleanup must succeed");

        assert_eq!(result.outcome, JobOutcome::Failed { exit_code: 7 });
    }

    #[tokio::test]
    async fn a_job_with_no_network_cannot_reach_the_network() {
        let executor = OciExecutor::new();
        // wget's built-in mini-client (busybox/alpine) against a real external host --
        // `--network none` must make this fail, not silently succeed.
        let lease = lease_running(vec!["wget", "-T", "3", "-O", "/dev/null", "http://example.com"]);

        let prepared = executor.prepare(&lease).await.expect("prepare must succeed");
        let result = executor.run(&prepared, &NullEventSink).await.expect("run must succeed");
        executor.cleanup(prepared).await.expect("cleanup must succeed");

        assert!(!result.outcome.is_success(), "no-network job must not reach the network: {:?}", result.outcome);
    }

    #[tokio::test]
    async fn a_timeout_is_reported_as_timed_out_not_hung_forever() {
        let executor = OciExecutor::new();
        let mut lease = lease_running(vec!["sleep", "30"]);
        lease.job.timeout_secs = Some(1);

        let prepared = executor.prepare(&lease).await.expect("prepare must succeed");
        let result = executor.run(&prepared, &NullEventSink).await.expect("run must succeed");
        executor.cleanup(prepared).await.expect("cleanup must succeed");

        assert_eq!(result.outcome, JobOutcome::TimedOut);
    }

    #[tokio::test]
    async fn cleanup_removes_the_container_so_it_no_longer_exists() {
        let executor = OciExecutor::new();
        let lease = lease_running(vec!["true"]);

        let prepared = executor.prepare(&lease).await.expect("prepare must succeed");
        let container_id = prepared.state::<ContainerHandle>().container_id.clone();
        let _ = executor.run(&prepared, &NullEventSink).await;
        executor.cleanup(prepared).await.expect("cleanup must succeed");

        let inspect = tokio::process::Command::new("docker")
            .args(["inspect", &container_id])
            .output()
            .await
            .expect("spawn docker inspect");
        assert!(!inspect.status.success(), "container must be gone after cleanup");
    }

    #[tokio::test]
    async fn an_untrusted_job_requesting_unrestricted_network_is_rejected_before_touching_docker() {
        let executor = OciExecutor::new();
        let mut lease = lease_running(vec!["true"]);
        lease.job.trust_class = TrustClass::Untrusted;
        lease.job.network = NetworkPolicy::Unrestricted;

        // Not `.expect_err(...)`: that requires the Ok type (`PreparedJob`) to implement
        // `Debug`, which it deliberately doesn't (its state is an opaque `Box<dyn Any>`).
        match executor.prepare(&lease).await {
            Err(e) => assert!(matches!(e, ExecutorError::InvalidSpec(_))),
            Ok(_) => panic!("expected InvalidSpec"),
        }
    }

    #[tokio::test]
    async fn an_empty_image_is_rejected_before_touching_docker() {
        let executor = OciExecutor::new();
        let mut lease = lease_running(vec!["true"]);
        lease.job.image = String::new();

        match executor.prepare(&lease).await {
            Err(e) => assert!(matches!(e, ExecutorError::InvalidSpec(_))),
            Ok(_) => panic!("expected InvalidSpec"),
        }
    }

    #[test]
    fn kind_is_oci() {
        assert_eq!(OciExecutor::new().kind(), "oci");
    }
}
