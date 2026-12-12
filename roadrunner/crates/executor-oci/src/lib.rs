//! `executor-oci` — the rootless-container executor for ordinary CI command/test/lint jobs.
//!
//! ## Security posture (per-job, always on, not opt-in)
//!
//! - **Rootless where possible**: every job's container runs as a fixed non-root uid:gid
//!   (`docker_cli::NONROOT_USER`), never root — see that constant's doc for the exact scope and
//!   named limitation (the Docker *daemon* may still run as root; this crate controls what the
//!   job's own process runs as, not the daemon's own privilege level).
//! - **Immutable inputs, bounded writes**: images require a full SHA-256 digest; source mounts
//!   and the container root are read-only. `/tmp` is an explicit 64 MiB writable tmpfs.
//! - **Least privilege and finite budgets**: all capabilities dropped, no-new-privileges,
//!   256 PIDs, memory/swap and CPU ceilings always applied, including when omitted by a job.
//! - **No Docker socket ever mounted into the job**, asserted directly by argv tests.
//! - **No egress by default**: [`runner_protocol::NetworkPolicy::None`] → `--network none`.
//!   [`runner_protocol::NetworkPolicy::Allowlist`] is enforced by `egress-proxy`: the container joins a
//!   per-job `--internal` Docker network (no route out) whose only reachable peer is a CONNECT proxy on
//!   the host side, which allows exactly the listed `host[:port]` (default 443), denies everything
//!   else, refuses names that resolve to private addresses unless the operator set
//!   [`EgressConfig::allow_private`], and logs every decision. `HTTPS_PROXY` points at it. An empty
//!   list is `--network none`. [`runner_protocol::NetworkPolicy::Unrestricted`] is only reachable for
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
//! `/workspace` read-only and made the working directory. It is the only host path ever mounted.
//! Jobs must direct writable output and HOME into `/tmp`; builds that require in-tree writes
//! must adapt rather than disabling the protection. Scratch permits executable build outputs,
//! but is nosuid/nodev and consumes the container memory budget.
//!
//! ## What's not here yet
//!
//! No plain-HTTP proxying (the proxy is CONNECT-only, so an `http://` URL is refused; use
//! https). Proxy decisions go to `tracing`, not yet to iotaDB. No cgroup memory/OOM telemetry (rustwide has this; not adapted here, a real gap for
//! `log-stream`/observability work to pick up later).

mod docker_cli;
mod egress;

pub use egress::EgressConfig;

use async_trait::async_trait;
use chrono::Utc;
use runner_core::{EventSink, Executor, ExecutorError, PreparedJob};
use runner_protocol::{JobLease, JobOutcome, JobResult};

struct ContainerHandle {
    container_id: String,
    /// The job's egress proxy and network, torn down after the container. `None` unless `Allowlist`.
    egress: std::sync::Mutex<Option<egress::EgressGuard>>,
    timeout: Option<std::time::Duration>,
    command: Vec<String>,
    /// The checked-out source. Held so the directory lives exactly as long as the container and
    /// is deleted when `cleanup` drops the handle.
    _workspace: Option<tempfile::TempDir>,
}

/// Fetch `job.source` into a fresh directory readable by the fixed non-root container user.
async fn checkout_workspace(
    job: &runner_protocol::JobSpec,
) -> Result<Option<tempfile::TempDir>, ExecutorError> {
    let Some(src) = &job.source else {
        return Ok(None);
    };
    runner_core::source::checkout_to_tempdir(src, true)
        .await
        .map(Some)
        .map_err(|e| ExecutorError::PrepareFailed(format!("source checkout: {e}")))
}

#[derive(Default)]
pub struct OciExecutor {
    egress: EgressConfig,
}

impl OciExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Operator egress settings for `NetworkPolicy::Allowlist` jobs.
    #[must_use]
    pub fn with_egress(mut self, egress: EgressConfig) -> Self {
        self.egress = egress;
        self
    }
}

#[async_trait]
impl Executor for OciExecutor {
    fn kind(&self) -> &'static str {
        "oci"
    }

    async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
        docker_cli::validate_spec(&lease.job)
            .map_err(|e| ExecutorError::InvalidSpec(e.to_string()))?;

        let workspace = checkout_workspace(&lease.job).await?;

        let guard = match &lease.job.network {
            runner_protocol::NetworkPolicy::Allowlist { hosts } if !hosts.is_empty() => {
                Some(egress::EgressGuard::start(lease.job.job_id, hosts, &self.egress).await?)
            }
            _ => None,
        };
        let attach = guard.as_ref().map(egress::EgressGuard::attach);

        let container_id = match docker_cli::create_and_start(
            &lease.job,
            workspace.as_ref().map(tempfile::TempDir::path),
            attach.as_ref(),
        )
        .await
        {
            Ok(id) => id,
            Err(e) => {
                if let Some(g) = guard {
                    let _ = g.stop().await;
                }
                return Err(ExecutorError::PrepareFailed(e.to_string()));
            }
        };

        let handle = ContainerHandle {
            egress: std::sync::Mutex::new(guard),
            container_id,
            timeout: lease.job.timeout_secs.map(std::time::Duration::from_secs),
            command: lease.job.command.clone(),
            _workspace: workspace,
        };
        Ok(PreparedJob::new(lease.clone(), handle))
    }

    async fn run(
        &self,
        prepared: &PreparedJob,
        events: &dyn EventSink,
    ) -> Result<JobResult, ExecutorError> {
        let handle = prepared.state::<ContainerHandle>();
        let started_at = Utc::now();

        let outcome = docker_cli::exec_streaming(
            &handle.container_id,
            &handle.command,
            events,
            handle.timeout,
        )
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
        let removed = docker_cli::remove(&handle.container_id)
            .await
            .map_err(|e| ExecutorError::CleanupFailed(e.to_string()));
        let guard = handle
            .egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(g) = guard {
            g.stop().await?;
        }
        removed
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
            Self {
                lines: std::sync::Mutex::new(Vec::new()),
            }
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
        // Alpine 3.20 index observed from mirror.gcr.io on 2026-12-02; no mutable tag.
        lease.job.image =
            "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
                .to_string();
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

        let prepared = executor
            .prepare(&lease)
            .await
            .expect("prepare must succeed");
        let result = executor
            .run(&prepared, &sink)
            .await
            .expect("run must succeed");
        executor
            .cleanup(prepared)
            .await
            .expect("cleanup must succeed");

        assert_eq!(result.outcome, JobOutcome::Succeeded);
        assert!(
            sink.stdout_text().contains("hello from executor-oci"),
            "got: {}",
            sink.stdout_text()
        );
    }

    #[tokio::test]
    async fn a_nonzero_exit_is_reported_as_failed_with_the_real_exit_code() {
        let executor = OciExecutor::new();
        let lease = lease_running(vec!["sh", "-c", "exit 7"]);

        let prepared = executor
            .prepare(&lease)
            .await
            .expect("prepare must succeed");
        let result = executor
            .run(&prepared, &NullEventSink)
            .await
            .expect("run must succeed");
        executor
            .cleanup(prepared)
            .await
            .expect("cleanup must succeed");

        assert_eq!(result.outcome, JobOutcome::Failed { exit_code: 7 });
    }

    #[tokio::test]
    async fn a_job_with_no_network_cannot_reach_the_network() {
        let executor = OciExecutor::new();
        // wget's built-in mini-client (busybox/alpine) against a real external host --
        // `--network none` must make this fail, not silently succeed.
        let lease = lease_running(vec![
            "wget",
            "-T",
            "3",
            "-O",
            "/dev/null",
            "http://example.com",
        ]);

        let prepared = executor
            .prepare(&lease)
            .await
            .expect("prepare must succeed");
        let result = executor
            .run(&prepared, &NullEventSink)
            .await
            .expect("run must succeed");
        executor
            .cleanup(prepared)
            .await
            .expect("cleanup must succeed");

        assert!(
            !result.outcome.is_success(),
            "no-network job must not reach the network: {:?}",
            result.outcome
        );
    }

    #[tokio::test]
    async fn a_timeout_is_reported_as_timed_out_not_hung_forever() {
        let executor = OciExecutor::new();
        let mut lease = lease_running(vec!["sleep", "30"]);
        lease.job.timeout_secs = Some(1);

        let prepared = executor
            .prepare(&lease)
            .await
            .expect("prepare must succeed");
        let result = executor
            .run(&prepared, &NullEventSink)
            .await
            .expect("run must succeed");
        executor
            .cleanup(prepared)
            .await
            .expect("cleanup must succeed");

        assert_eq!(result.outcome, JobOutcome::TimedOut);
    }

    #[tokio::test]
    async fn cleanup_removes_the_container_so_it_no_longer_exists() {
        let executor = OciExecutor::new();
        let lease = lease_running(vec!["true"]);

        let prepared = executor
            .prepare(&lease)
            .await
            .expect("prepare must succeed");
        let container_id = prepared.state::<ContainerHandle>().container_id.clone();
        let _ = executor.run(&prepared, &NullEventSink).await;
        executor
            .cleanup(prepared)
            .await
            .expect("cleanup must succeed");

        let inspect = tokio::process::Command::new("docker")
            .args(["inspect", &container_id])
            .output()
            .await
            .expect("spawn docker inspect");
        assert!(
            !inspect.status.success(),
            "container must be gone after cleanup"
        );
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

    #[tokio::test]
    async fn invalid_oci_inputs_are_rejected_before_touching_docker() {
        let executor = OciExecutor::new();
        for image in ["alpine:3.20", "alpine@sha256:abc", "--privileged"] {
            let mut lease = lease_running(vec!["true"]);
            lease.job.image = image.to_string();
            assert!(matches!(
                executor.prepare(&lease).await,
                Err(ExecutorError::InvalidSpec(_))
            ));
        }
        let mut lease = lease_running(vec!["true"]);
        lease.job.resources.cpu_limit = Some(f32::NAN);
        assert!(matches!(
            executor.prepare(&lease).await,
            Err(ExecutorError::InvalidSpec(_))
        ));
        lease.job.resources.cpu_limit = None;
        lease.job.resources.memory_limit_bytes = Some(0);
        assert!(matches!(
            executor.prepare(&lease).await,
            Err(ExecutorError::InvalidSpec(_))
        ));
    }

    #[test]
    fn kind_is_oci() {
        assert_eq!(OciExecutor::new().kind(), "oci");
    }

    // ---- Allowlist egress, against the live Docker daemon: a real internal network and a real proxy ----

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// A TCP echo server on the host; `hits` counts accepted connections so a denial can be proven
    /// to have never reached it.
    async fn echo() -> (u16, Arc<AtomicUsize>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                h.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut b = [0u8; 256];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, hits)
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<egress_proxy::ConnectionEvent>>);
    impl egress_proxy::ConnectionLog for Recorder {
        fn record(&self, e: &egress_proxy::ConnectionEvent) {
            self.0.lock().unwrap().push(e.clone());
        }
    }

    /// Run `script` in an Alpine container whose network is `Allowlist{hosts}`; returns (stdout, exit code).
    async fn run_allowlisted(hosts: &[String], log: Arc<Recorder>, script: &str) -> (String, i32) {
        let executor = OciExecutor::new().with_egress(EgressConfig {
            allow_private: true,
            log: Some(log),
        });
        let mut lease = lease_running(vec!["sh", "-c", script]);
        lease.job.network = NetworkPolicy::Allowlist {
            hosts: hosts.to_vec(),
        };
        let sink = CollectingSink::new();
        let prepared = executor.prepare(&lease).await.expect("prepare");
        let result = executor.run(&prepared, &sink).await.expect("run");
        executor.cleanup(prepared).await.expect("cleanup");
        let code = match result.outcome {
            JobOutcome::Succeeded => 0,
            JobOutcome::Failed { exit_code } => exit_code,
            other => panic!("{other:?}"),
        };
        (sink.stdout_text(), code)
    }

    /// `CONNECT <target>` through the job's own HTTPS_PROXY, then send `ping`.
    fn via_proxy(target: &str) -> String {
        format!(
            "p=${{HTTPS_PROXY#http://}}; h=${{p%:*}}; q=${{p#*:}}; printf 'CONNECT {target} HTTP/1.1\\r\\n\\r\\nping' | nc -w 3 $h $q"
        )
    }

    #[tokio::test]
    async fn an_allowlisted_host_is_reachable_through_the_proxy_and_the_decision_is_logged() {
        let (port, hits) = echo().await;
        let target = format!("127.0.0.1:{port}");
        let log = Arc::new(Recorder::default());
        let (out, _) = run_allowlisted(
            std::slice::from_ref(&target),
            log.clone(),
            &via_proxy(&target),
        )
        .await;
        assert!(out.contains("200"), "got: {out}");
        assert!(out.contains("ping"), "the tunnel carried the bytes: {out}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let ev = log.0.lock().unwrap();
        assert!(ev
            .iter()
            .any(|e| e.decision == egress_proxy::Decision::Allowed && e.target == target));
    }

    // Negative controls for the case above: same container, same proxy, a destination not listed.
    #[tokio::test]
    async fn a_host_not_on_the_allowlist_is_refused_and_never_dialled() {
        let (port, hits) = echo().await;
        let target = format!("127.0.0.1:{port}");
        let log = Arc::new(Recorder::default());
        let (out, _) = run_allowlisted(
            &["only.example:443".to_string()],
            log.clone(),
            &via_proxy(&target),
        )
        .await;
        assert!(out.contains("403"), "got: {out}");
        assert!(!out.contains("ping"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the denied target must never be dialled"
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let ev = log.0.lock().unwrap();
        assert!(ev.iter().any(|e| e.decision
            == egress_proxy::Decision::Denied(egress_proxy::DenyReason::NotAllowlisted)));
    }

    #[tokio::test]
    async fn bypassing_the_proxy_has_no_route() {
        // An allowlist job still has no direct route: a raw connect to a public address fails.
        let log = Arc::new(Recorder::default());
        let (out, code) = run_allowlisted(
            &["only.example:443".to_string()],
            log,
            "nc -w 3 1.1.1.1 443 && echo CONNECTED || echo BLOCKED",
        )
        .await;
        assert!(
            out.contains("BLOCKED") && !out.contains("CONNECTED"),
            "code {code}, got: {out}"
        );
    }

    #[tokio::test]
    async fn cleanup_removes_the_network_and_stops_the_proxy() {
        let executor = OciExecutor::new();
        let mut lease = lease_running(vec!["true"]);
        let name = format!("lore-job-{}", lease.job.job_id);
        lease.job.network = NetworkPolicy::Allowlist {
            hosts: vec!["only.example".to_string()],
        };
        let prepared = executor.prepare(&lease).await.expect("prepare");
        let listed = |n: &str| {
            let out = std::process::Command::new("docker")
                .args(["network", "ls", "--filter", &format!("name={n}"), "-q"])
                .output()
                .unwrap();
            !String::from_utf8_lossy(&out.stdout).trim().is_empty()
        };
        assert!(
            listed(&name),
            "the per-job network exists while the job lives"
        );
        executor.cleanup(prepared).await.expect("cleanup");
        assert!(!listed(&name), "and is gone after cleanup");
    }

    #[tokio::test]
    async fn an_invalid_allowlist_entry_fails_the_job_before_any_network_is_made() {
        let executor = OciExecutor::new();
        let mut lease = lease_running(vec!["true"]);
        lease.job.network = NetworkPolicy::Allowlist {
            hosts: vec!["*.example.com".to_string()],
        };
        match executor.prepare(&lease).await {
            Err(e) => assert!(matches!(e, ExecutorError::InvalidSpec(_)), "{e:?}"),
            Ok(_) => panic!("a wildcard entry must be refused"),
        }
    }
}
