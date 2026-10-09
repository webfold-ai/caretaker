//! `lease-client-sangdb` — a [`runner_core::LeaseClient`] backed by sangdb's real, tested
//! Temporal-equivalent workflow engine (`sangdb::workflow`), exposed over `sangdb`'s existing
//! RESP2 wire via the `WF*` commands (`WFSTART`/`WFSIGNAL`/`WFPOLLWFTASK`/`WFCOMPLETEWFTASK`/
//! `WFPOLLACTIVITY`/`WFCOMPLETEACTIVITY`/`WFFAILACTIVITY`/`WFQUERY`/`WFDESCRIBE`).
//!
//! ## Why this replaced the original BRPOP + SET-NX-EX protocol
//!
//! The first version of this crate hand-rolled a lease protocol on top of sangdb's plain list/
//! string commands: `BRPOP` as a hint, `SET <key> <runner_id> NX EX <ttl>` as the atomic claim
//! arbiter. `sangdb::workflow::api::Service::poll_activity_task`/`respond_activity_task_completed`
//! already give exactly-once dispatch via the engine's own `VecDeque` pop, guarded by the
//! engine's own mutex — there is no separate claim step, TTL, or renewal loop to get right.
//!
//! ## The model: one pipeline run is one Workflow, one step is one Activity
//!
//! A "job" and a "pipeline run" are the same thing here: an ordered `Vec<JobSpec>` of one or more
//! steps, executed strictly in sequence — the next step is only scheduled once the previous one's
//! `ActivityTaskCompleted` appears in history, and a step that fails (`ActivityTaskFailed`) stops
//! the run rather than continuing (real CI semantics: don't run step 3 if step 2 failed).
//! [`SangdbLeaseClient::submit_job`] is the single-step case; [`SangdbLeaseClient::submit_pipeline`]
//! is the general one — `submit_job` is defined in terms of it, not the other way around.
//!
//! `sangdb::workflow`'s `Event`/`Command` types are a faithful re-derivation of Temporal's *state
//! machine* shapes — they carry no arbitrary payload (an `Event` is `{event_id, kind, ref_id,
//! timer_id}`; `Command::ScheduleActivity` carries no fields at all). A step's `JobSpec` doesn't
//! fit inside that state machine, so it rides alongside it as ordinary signed sangdb keys:
//! - `{pipeline_key_prefix}{wf_id}` → the signed, full `Vec<JobSpec>` for the run, written once at
//!   submission.
//! - `{step_key_prefix}{wf_id}` → the signed `JobSpec` for whichever step is *currently* scheduled,
//!   overwritten by [`Self::drive_one_workflow_task`] each time it decides to schedule the next
//!   step. Safe to overwrite rather than key per-step: this model never has more than one activity
//!   in flight per workflow, so there is exactly one live value at any time.
//!
//! This is the same "large payload sidecar, small reference in the durable log" pattern real
//! Temporal uses via its data converters/remote codecs — not a workaround, the standard shape.
//!
//! Because the workflow logic here (schedule the next step, or fail, or finish) is trivial and
//! deterministic — a pure function of history plus the step list, see [`decide_next`] — this crate
//! plays *both* Temporal roles in one process rather than needing a separate workflow-worker:
//! [`SangdbLeaseClient::poll_lease`] first drives at most one pending workflow decision before
//! polling for an activity task to hand back to [`runner_core::Daemon`] as a [`JobLease`].
//!
//! ## What's v1 here, named plainly
//!
//! - **One shared task queue, not capability-routed** — a real per-executor-kind or per-tenant
//!   queue scheme is a deliberate follow-up.
//! - **A fresh TCP connection per operation**, not pooled — a real, valid future optimization, not
//!   a correctness requirement right now.
//! - **`in_flight`'s job-id → `(wf_id, scheduled_id)` map is in-memory, not durable.** A crash
//!   mid-job loses that mapping — but so does `Daemon`'s own `JoinSet` of running tasks; a crash
//!   already loses in-flight work regardless of this map, so it adds no new failure mode.
//! - **No signal/cancel/timeout support** — `sangdb::workflow`'s `Command`/`EventType` already
//!   model timers and cancellation; wiring them up (e.g. a per-step timeout as a workflow timer)
//!   is a real, named follow-up, not built here.
//! - **No branching/parallel steps** — strictly sequential, matching a `PipelineSpec.steps`
//!   ordered list. Fan-out/fan-in is a different, harder decision function, not attempted here.

mod resp_client;

use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use async_trait::async_trait;
use resp_client::{RespConnection, RespReply, RespScalar};
use runner_core::{LeaseClient, LeaseClientError};
use runner_protocol::{envelope, JobId, JobLease, JobOutcome, JobResult, JobSpec, LeaseId, RunnerCapabilities};
use sangdb::workflow::replay::{Event, EventType};
use sangdb::workflow::Command;

#[derive(Clone, Debug)]
pub struct SangdbConfig {
    /// `host:port` sangdb's RESP face is listening on.
    pub addr: String,
    /// The Temporal task queue this daemon serves — both the workflow decisions it drives and
    /// the activity (step) tasks it executes come from this one queue.
    pub task_queue: String,
    /// Prefix for the full step-list sidecar key: the real key is `{pipeline_key_prefix}{wf_id}`.
    pub pipeline_key_prefix: String,
    /// Prefix for the currently-scheduled-step sidecar key: `{step_key_prefix}{wf_id}`.
    pub step_key_prefix: String,
    /// A plain list every completed [`JobResult`] is also `RPUSH`ed onto, purely for manual
    /// visibility (`examples/peek_results.rs`) — `sangdb::workflow`'s durable log, queryable via
    /// `WFQUERY`/`WFDESCRIBE`, is the actual source of truth, not this list.
    pub results_key: String,
    /// Prefix for the keyed-by-run result sidecar: `{result_key_prefix}{wf_id}` holds the signed
    /// [`JobResult`] for a specific run, overwritten each time [`Self::report_result`] resolves
    /// one — unlike `results_key`'s shared list, this is safe for a producer to poll for *its own*
    /// run's result without racing other concurrent consumers. See [`Self::await_result`].
    pub result_key_prefix: String,
    /// HMAC-SHA256 key used to sign the sidecar keys and outgoing results, and verify incoming
    /// step specs.
    pub signing_key: Vec<u8>,
    /// Per-RESP-round-trip network timeout. `WF*` commands never block server-side (unlike the
    /// old `BRPOP`-based protocol) — this is a safety net against a hung connection, not a
    /// polling-cadence parameter; `Daemon`'s own tick interval provides the polling cadence.
    pub request_timeout: Duration,
}

impl SangdbConfig {
    #[must_use]
    pub fn new(addr: impl Into<String>, task_queue: impl Into<String>, signing_key: Vec<u8>) -> Self {
        Self {
            addr: addr.into(),
            task_queue: task_queue.into(),
            pipeline_key_prefix: "lore:pipeline:".to_string(),
            step_key_prefix: "lore:step:".to_string(),
            results_key: "lore:results".to_string(),
            result_key_prefix: "lore:result:".to_string(),
            signing_key,
            request_timeout: Duration::from_secs(5),
        }
    }
}

/// What a pending pipeline run's execution history says to do next — a pure function of the
/// history plus how many steps the run has in total. See [`decide_next`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    /// Schedule step `index` (0-based) — nothing has scheduled it yet.
    ScheduleStep(usize),
    /// The most recently scheduled step hasn't resolved (completed or failed) yet — nothing to
    /// decide this wake; wait for the next one (an activity completion/failure).
    WaitForActivity,
    /// Every step has completed in order — close the run successfully.
    CompleteWorkflow,
    /// The most recently scheduled step failed — stop, do not schedule the next step.
    FailWorkflow,
}

/// The whole "workflow" for a pipeline run, decided purely from its history and step count:
/// schedule the next unscheduled step; wait if the current one is still pending; fail the run the
/// moment a step fails; complete once every step has succeeded. Pure and deterministic —
/// Temporal's own replay-safety requirement — which is exactly why running it inline in the same
/// process that also executes activities is safe here.
fn decide_next(history: &[Event], step_count: usize) -> Decision {
    let scheduled: Vec<&Event> = history.iter().filter(|e| e.kind == EventType::ActivityTaskScheduled).collect();
    let Some(last_scheduled) = scheduled.last() else {
        return if step_count > 0 { Decision::ScheduleStep(0) } else { Decision::CompleteWorkflow };
    };
    let resolution = history
        .iter()
        .find(|e| e.ref_id == last_scheduled.event_id && matches!(e.kind, EventType::ActivityTaskCompleted | EventType::ActivityTaskFailed));
    match resolution {
        None => Decision::WaitForActivity,
        Some(e) if e.kind == EventType::ActivityTaskFailed => Decision::FailWorkflow,
        Some(_) => {
            let n_scheduled = scheduled.len();
            if n_scheduled < step_count {
                Decision::ScheduleStep(n_scheduled)
            } else {
                Decision::CompleteWorkflow
            }
        }
    }
}

pub struct SangdbLeaseClient {
    cfg: SangdbConfig,
    /// `job_id` (a step's own id, not the workflow/run id) → `(wf_id, scheduled_id)`, so
    /// [`Self::report_result`] knows which run and which activity within it to resolve. See the
    /// crate doc's "what's v1" section for why in-memory-only is fine here.
    in_flight: StdMutex<HashMap<JobId, (String, i64)>>,
}

impl SangdbLeaseClient {
    #[must_use]
    pub fn new(cfg: SangdbConfig) -> Self {
        Self { cfg, in_flight: StdMutex::new(HashMap::new()) }
    }

    async fn connect(&self) -> Result<RespConnection, LeaseClientError> {
        RespConnection::connect(&self.cfg.addr).await.map_err(|e| LeaseClientError::Request(format!("sangdb connect: {e}")))
    }

    /// Start a single-step run: exactly [`Self::submit_pipeline`] with one step, but keeping the
    /// step's own `job_id` as the workflow id too — a convenient, natural identity for the common
    /// case where a "job" and a "run" are the same thing.
    pub async fn submit_job(&self, spec: &JobSpec) -> Result<(), LeaseClientError> {
        self.submit_pipeline_with_id(&spec.job_id.to_string(), &[spec.clone()]).await
    }

    /// Start a multi-step pipeline run: sign and store the full step list, then `WFSTART` a fresh
    /// workflow on this client's task queue. Returns the new run's workflow id. Steps execute
    /// strictly in order; a failed step stops the run — see [`decide_next`].
    pub async fn submit_pipeline(&self, steps: &[JobSpec]) -> Result<String, LeaseClientError> {
        if steps.is_empty() {
            return Err(LeaseClientError::Request("submit_pipeline requires at least one step".to_string()));
        }
        let wf_id = JobId::new().to_string();
        self.submit_pipeline_with_id(&wf_id, steps).await?;
        Ok(wf_id)
    }

    async fn submit_pipeline_with_id(&self, wf_id: &str, steps: &[JobSpec]) -> Result<(), LeaseClientError> {
        let signed = envelope::sign(steps.to_vec(), &self.cfg.signing_key)
            .map_err(|e| LeaseClientError::Request(format!("failed to sign pipeline steps: {e}")))?;
        let bytes = serde_json::to_vec(&signed).map_err(|e| LeaseClientError::Request(format!("failed to serialize pipeline steps: {e}")))?;
        let pipeline_key = format!("{}{}", self.cfg.pipeline_key_prefix, wf_id);

        let mut conn = self.connect().await?;
        conn.command(&[b"SET", pipeline_key.as_bytes(), &bytes], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb set pipeline steps: {e}")))?;

        let mut conn = self.connect().await?;
        conn.command(&[b"WFSTART", wf_id.as_bytes(), self.cfg.task_queue.as_bytes()], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb wfstart: {e}")))?;
        Ok(())
    }

    async fn fetch_pipeline_steps(&self, wf_id: &str) -> Result<Vec<JobSpec>, LeaseClientError> {
        let pipeline_key = format!("{}{}", self.cfg.pipeline_key_prefix, wf_id);
        let mut conn = self.connect().await?;
        let reply = conn
            .command(&[b"GET", pipeline_key.as_bytes()], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb get pipeline steps: {e}")))?;
        let RespReply::Bulk(Some(bytes)) = reply else {
            return Err(LeaseClientError::MalformedResponse(format!("pipeline step-list sidecar missing for workflow {wf_id}")));
        };
        let signed: envelope::SignedEnvelope<Vec<JobSpec>> = serde_json::from_slice(&bytes)
            .map_err(|e| LeaseClientError::MalformedResponse(format!("pipeline steps parse: {e}")))?;
        envelope::verify(&signed, &self.cfg.signing_key)
            .map_err(|_| LeaseClientError::MalformedResponse(format!("pipeline steps signature invalid for workflow {wf_id}")))?;
        Ok(signed.payload)
    }

    /// Drive at most one pending workflow decision on this client's task queue — the trivial
    /// "workflow worker" half described in the crate doc. Non-blocking: `WFPOLLWFTASK` returns
    /// immediately whether or not anything is due, so this is safe to call on every
    /// [`Self::poll_lease`] without adding latency when there's nothing to decide.
    async fn drive_one_workflow_task(&self) -> Result<(), LeaseClientError> {
        let mut conn = self.connect().await?;
        let reply = conn
            .command(&[b"WFPOLLWFTASK", self.cfg.task_queue.as_bytes()], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb wfpollwftask: {e}")))?;

        let (wf_id, history_bytes) = match reply {
            RespReply::Bulk(None) => return Ok(()),
            RespReply::Array(Some(items)) => {
                let mut it = items.into_iter();
                let (Some(RespScalar::Bulk(Some(wf_id))), Some(RespScalar::Bulk(Some(history)))) = (it.next(), it.next()) else {
                    return Err(LeaseClientError::MalformedResponse("WFPOLLWFTASK reply missing wf_id/history".to_string()));
                };
                (wf_id, history)
            }
            other => return Err(LeaseClientError::MalformedResponse(format!("unexpected WFPOLLWFTASK reply: {other:?}"))),
        };
        let wf_id_str = String::from_utf8(wf_id.clone()).map_err(|e| LeaseClientError::MalformedResponse(format!("wf_id not utf8: {e}")))?;

        let history: Vec<Event> = serde_json::from_slice(&history_bytes)
            .map_err(|e| LeaseClientError::MalformedResponse(format!("workflow history parse: {e}")))?;
        let steps = self.fetch_pipeline_steps(&wf_id_str).await?;

        let commands = match decide_next(&history, steps.len()) {
            Decision::WaitForActivity => return Ok(()),
            Decision::FailWorkflow => vec![Command::FailWorkflow],
            Decision::CompleteWorkflow => vec![Command::CompleteWorkflow],
            Decision::ScheduleStep(index) => {
                let step_key = format!("{}{}", self.cfg.step_key_prefix, wf_id_str);
                let signed = envelope::sign(steps[index].clone(), &self.cfg.signing_key)
                    .map_err(|e| LeaseClientError::Request(format!("failed to sign current step: {e}")))?;
                let bytes = serde_json::to_vec(&signed).map_err(|e| LeaseClientError::Request(format!("failed to serialize current step: {e}")))?;
                let mut conn = self.connect().await?;
                conn.command(&[b"SET", step_key.as_bytes(), &bytes], self.cfg.request_timeout)
                    .await
                    .map_err(|e| LeaseClientError::Request(format!("sangdb set current step: {e}")))?;
                vec![Command::ScheduleActivity]
            }
        };
        let commands_json = serde_json::to_vec(&commands).map_err(|e| LeaseClientError::Request(format!("commands serialize: {e}")))?;

        let mut conn = self.connect().await?;
        conn.command(&[b"WFCOMPLETEWFTASK", &wf_id, &commands_json], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb wfcompletewftask: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl LeaseClient for SangdbLeaseClient {
    async fn poll_lease(&self, capabilities: &RunnerCapabilities) -> Result<Option<JobLease>, LeaseClientError> {
        self.drive_one_workflow_task().await?;

        let mut conn = self.connect().await?;
        let reply = conn
            .command(&[b"WFPOLLACTIVITY", self.cfg.task_queue.as_bytes()], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb wfpollactivity: {e}")))?;

        let (wf_id, scheduled_id) = match reply {
            RespReply::Bulk(None) => return Ok(None),
            RespReply::Array(Some(items)) => {
                let mut it = items.into_iter();
                let (Some(RespScalar::Bulk(Some(wf_id))), Some(RespScalar::Integer(scheduled_id))) = (it.next(), it.next()) else {
                    return Err(LeaseClientError::MalformedResponse("WFPOLLACTIVITY reply missing wf_id/scheduled_id".to_string()));
                };
                let wf_id = String::from_utf8(wf_id).map_err(|e| LeaseClientError::MalformedResponse(format!("wf_id not utf8: {e}")))?;
                (wf_id, scheduled_id)
            }
            other => return Err(LeaseClientError::MalformedResponse(format!("unexpected WFPOLLACTIVITY reply: {other:?}"))),
        };

        let step_key = format!("{}{}", self.cfg.step_key_prefix, wf_id);
        let mut conn = self.connect().await?;
        let reply = conn
            .command(&[b"GET", step_key.as_bytes()], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb get current step: {e}")))?;
        let RespReply::Bulk(Some(bytes)) = reply else {
            return Err(LeaseClientError::MalformedResponse(format!("current-step sidecar missing for workflow {wf_id}")));
        };
        let signed: envelope::SignedEnvelope<JobSpec> = serde_json::from_slice(&bytes)
            .map_err(|e| LeaseClientError::MalformedResponse(format!("current step parse: {e}")))?;
        envelope::verify(&signed, &self.cfg.signing_key)
            .map_err(|_| LeaseClientError::MalformedResponse(format!("current step signature invalid for workflow {wf_id}")))?;
        let job = signed.payload;

        self.in_flight.lock().unwrap().insert(job.job_id, (wf_id, scheduled_id));

        let now = chrono::Utc::now();
        Ok(Some(JobLease {
            lease_id: LeaseId::new(),
            job,
            runner_id: capabilities.runner_id.clone(),
            granted_at: now,
            // Vestigial under this model: the engine's own activity dispatch, not a client-side
            // TTL, is what guarantees exactly-once delivery now. Populated because `JobLease`'s
            // shape is shared with `executor-oci` and the rest of `runner-core`.
            expires_at: now + chrono::Duration::hours(1),
        }))
    }

    async fn report_result(&self, result: &JobResult) -> Result<(), LeaseClientError> {
        let Some((wf_id, scheduled_id)) = self.in_flight.lock().unwrap().remove(&result.job_id) else {
            return Err(LeaseClientError::Request(format!(
                "report_result for job {} has no tracked activity in this process -- poll_lease was never called for it here",
                result.job_id
            )));
        };

        let signed = envelope::sign(result.clone(), &self.cfg.signing_key)
            .map_err(|e| LeaseClientError::Request(format!("failed to sign job result: {e}")))?;
        let bytes = serde_json::to_vec(&signed).map_err(|e| LeaseClientError::Request(format!("failed to serialize signed result: {e}")))?;

        // The shared visibility list (best-effort, any consumer may drain it)...
        let mut conn = self.connect().await?;
        conn.command(&[b"RPUSH", self.cfg.results_key.as_bytes(), &bytes], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb rpush results: {e}")))?;
        // ...and the keyed-by-run sidecar a producer can safely poll for *this run's* result
        // specifically without racing other concurrent consumers of the shared list above.
        let result_key = format!("{}{}", self.cfg.result_key_prefix, wf_id);
        let mut conn = self.connect().await?;
        conn.command(&[b"SET", result_key.as_bytes(), &bytes], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb set keyed result: {e}")))?;

        let resp_cmd: &[u8] = if matches!(result.outcome, JobOutcome::Succeeded) { b"WFCOMPLETEACTIVITY" } else { b"WFFAILACTIVITY" };
        let mut conn = self.connect().await?;
        conn.command(&[resp_cmd, wf_id.as_bytes(), scheduled_id.to_string().as_bytes()], self.cfg.request_timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("sangdb {}: {e}", String::from_utf8_lossy(resp_cmd))))?;
        Ok(())
    }
}

/// What went wrong waiting for a run's result — distinct from [`LeaseClientError`] because
/// "nobody claimed/finished this run before the deadline" is a normal, expected outcome for a
/// caller to branch on, not a malformed-response or request failure.
#[derive(Debug, thiserror::Error)]
pub enum AwaitResultError {
    #[error(transparent)]
    Lease(#[from] LeaseClientError),
    #[error("no result for run {0} within the deadline")]
    TimedOut(String),
}

impl SangdbLeaseClient {
    /// Poll for a specific run's result (by workflow/run id), signed and verified, until it
    /// appears or `timeout` elapses. The producer-side counterpart to [`Self::submit_job`]/
    /// [`Self::submit_pipeline`] — a caller that started a run and wants to actually wait for its
    /// outcome (e.g. a CI pipeline step) calls this rather than draining the shared results list,
    /// which is not safe to do when other concurrent runs may also be reporting into it.
    pub async fn await_result(&self, wf_id: &str, poll_interval: Duration, timeout: Duration) -> Result<JobResult, AwaitResultError> {
        let result_key = format!("{}{}", self.cfg.result_key_prefix, wf_id);
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let mut conn = self.connect().await?;
            let reply = conn
                .command(&[b"GET", result_key.as_bytes()], self.cfg.request_timeout)
                .await
                .map_err(|e| LeaseClientError::Request(format!("sangdb get keyed result: {e}")))?;
            if let RespReply::Bulk(Some(bytes)) = reply {
                let signed: envelope::SignedEnvelope<JobResult> = serde_json::from_slice(&bytes)
                    .map_err(|e| LeaseClientError::MalformedResponse(format!("result parse: {e}")))?;
                envelope::verify(&signed, &self.cfg.signing_key)
                    .map_err(|_| LeaseClientError::MalformedResponse(format!("result signature invalid for run {wf_id}")))?;
                return Ok(signed.payload);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(AwaitResultError::TimedOut(wf_id.to_string()));
            }
            tokio::time::sleep(poll_interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use runner_protocol::{NetworkPolicy, ResourceLimits, TrustClass};
    use sangdb::resp::new_state_with_workflow;
    use sangdb::resp::serve;

    use super::*;

    const SIGNING_KEY: &[u8] = b"lease-client-sangdb-test-key";

    async fn spawn_sangdb() -> (String, std::path::PathBuf) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let path = std::env::temp_dir().join(format!("lease-client-sangdb-test-{}-{}.kvlog", std::process::id(), addr.port()));
        let _ = std::fs::remove_file(&path);
        let state = std::sync::Arc::new(new_state_with_workflow(&path).expect("open workflow store"));
        drop(listener); // serve() binds its own listener; free the port first
        let addr_str = addr.to_string();
        let serve_addr = addr_str.clone();
        tokio::spawn(async move {
            serve(serve_addr, state).await.expect("sangdb serve");
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        (addr_str, path)
    }

    fn test_spec(command: &str) -> JobSpec {
        JobSpec {
            job_id: JobId::new(),
            executor: "oci".to_string(),
            image: "alpine:3.20".to_string(),
            command: vec!["sh".to_string(), "-c".to_string(), command.to_string()],
            env: Vec::new(),
            workdir: None,
            trust_class: TrustClass::Trusted,
            network: NetworkPolicy::None,
            resources: ResourceLimits::default(),
            timeout_secs: Some(30),
            source: None,
        }
    }

    fn test_capabilities() -> RunnerCapabilities {
        runner_core::host_capabilities::probe("r1".to_string(), vec!["oci".to_string()])
    }

    fn succeeded(job_id: JobId, lease_id: LeaseId) -> JobResult {
        JobResult { job_id, lease_id, outcome: JobOutcome::Succeeded, started_at: chrono::Utc::now(), finished_at: chrono::Utc::now(), output: None }
    }

    fn failed(job_id: JobId, lease_id: LeaseId) -> JobResult {
        JobResult {
            job_id,
            lease_id,
            outcome: JobOutcome::Failed { exit_code: 1 },
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            output: None,
        }
    }

    #[tokio::test]
    async fn a_submitted_job_is_discovered_verified_and_claimed_as_a_lease() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr, "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        let spec = test_spec("echo hi");

        client.submit_job(&spec).await.expect("submit_job");
        let lease = client.poll_lease(&test_capabilities()).await.expect("poll_lease").expect("must find the job");
        assert_eq!(lease.job, spec);
        assert_eq!(lease.runner_id, "r1");

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn polling_with_nothing_submitted_returns_none_not_an_error() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr, "empty-tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        assert_eq!(client.poll_lease(&test_capabilities()).await.expect("must not error"), None);
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn a_pipeline_step_sidecar_tampered_after_signing_is_rejected_not_claimed() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr.clone(), "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg.clone());
        let spec = test_spec("echo hi");
        client.submit_job(&spec).await.expect("submit_job");

        // Tamper the step-list sidecar directly, bypassing submit_job's signing.
        let pipeline_key = format!("{}{}", cfg.pipeline_key_prefix, spec.job_id);
        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        conn.command(&[b"SET", pipeline_key.as_bytes(), b"not even json"], Duration::from_secs(2))
            .await
            .expect("set");

        let err = client.poll_lease(&test_capabilities()).await.expect_err("tampered sidecar must be rejected");
        assert!(matches!(err, LeaseClientError::MalformedResponse(_)));
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn a_full_job_lifecycle_completes_the_underlying_workflow() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr.clone(), "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        let spec = test_spec("echo hi");
        client.submit_job(&spec).await.expect("submit_job");

        let lease = client.poll_lease(&test_capabilities()).await.expect("poll_lease").expect("must find the job");
        let result = succeeded(lease.job.job_id, lease.lease_id);
        client.report_result(&result).await.expect("report_result");

        // One more poll drives the workflow's final decision (CompleteWorkflow) and finds no more
        // activity work.
        assert_eq!(client.poll_lease(&test_capabilities()).await.expect("poll_lease"), None);

        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"WFQUERY", spec.job_id.to_string().as_bytes()], Duration::from_secs(2)).await.expect("wfquery");
        let RespReply::Bulk(Some(bytes)) = reply else { panic!("expected a bulk reply") };
        let state: sangdb::workflow::replay::MutableState = serde_json::from_slice(&bytes).expect("parse state");
        assert_eq!(state.status, sangdb::workflow::replay::WfStatus::Completed);

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn a_multi_step_pipeline_runs_every_step_in_order_and_completes() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr.clone(), "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        let steps = vec![test_spec("echo one"), test_spec("echo two"), test_spec("echo three")];
        let wf_id = client.submit_pipeline(&steps).await.expect("submit_pipeline");

        for (i, expected) in steps.iter().enumerate() {
            let lease = client.poll_lease(&test_capabilities()).await.expect("poll_lease").unwrap_or_else(|| panic!("must find step {i}"));
            assert_eq!(lease.job, *expected, "step {i} must be the {i}-th spec, in order");
            let result = succeeded(lease.job.job_id, lease.lease_id);
            client.report_result(&result).await.expect("report_result");
        }

        // one more poll drives the final CompleteWorkflow decision
        assert_eq!(client.poll_lease(&test_capabilities()).await.expect("poll_lease"), None);

        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"WFQUERY", wf_id.as_bytes()], Duration::from_secs(2)).await.expect("wfquery");
        let RespReply::Bulk(Some(bytes)) = reply else { panic!("expected a bulk reply") };
        let state: sangdb::workflow::replay::MutableState = serde_json::from_slice(&bytes).expect("parse state");
        assert_eq!(state.status, sangdb::workflow::replay::WfStatus::Completed);

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn a_failed_step_stops_the_pipeline_before_the_next_step() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr.clone(), "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        let steps = vec![test_spec("echo one"), test_spec("false"), test_spec("echo never runs")];
        let wf_id = client.submit_pipeline(&steps).await.expect("submit_pipeline");

        // step 0 succeeds
        let lease = client.poll_lease(&test_capabilities()).await.expect("poll_lease").expect("step 0");
        assert_eq!(lease.job, steps[0]);
        client.report_result(&succeeded(lease.job.job_id, lease.lease_id)).await.expect("report_result");

        // step 1 fails
        let lease = client.poll_lease(&test_capabilities()).await.expect("poll_lease").expect("step 1");
        assert_eq!(lease.job, steps[1]);
        client.report_result(&failed(lease.job.job_id, lease.lease_id)).await.expect("report_result");

        // step 2 must never be offered
        assert_eq!(client.poll_lease(&test_capabilities()).await.expect("poll_lease"), None, "a failed step must stop the pipeline");

        let mut conn = RespConnection::connect(&addr).await.expect("connect");
        let reply = conn.command(&[b"WFQUERY", wf_id.as_bytes()], Duration::from_secs(2)).await.expect("wfquery");
        let RespReply::Bulk(Some(bytes)) = reply else { panic!("expected a bulk reply") };
        let state: sangdb::workflow::replay::MutableState = serde_json::from_slice(&bytes).expect("parse state");
        assert_eq!(state.status, sangdb::workflow::replay::WfStatus::Failed);

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn submit_pipeline_rejects_an_empty_step_list() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr, "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        let err = client.submit_pipeline(&[]).await.expect_err("must reject an empty pipeline");
        assert!(matches!(err, LeaseClientError::Request(_)));
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn reporting_a_result_for_an_untracked_job_is_a_clean_error_not_a_panic() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr, "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        let result = succeeded(JobId::new(), LeaseId::new());
        let err = client.report_result(&result).await.expect_err("must fail cleanly");
        assert!(matches!(err, LeaseClientError::Request(_)));
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn a_producer_can_await_its_own_runs_result() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr, "tq", SIGNING_KEY.to_vec());
        let producer = SangdbLeaseClient::new(cfg.clone());
        let runner = SangdbLeaseClient::new(cfg);
        let spec = test_spec("echo hi");
        producer.submit_job(&spec).await.expect("submit_job");

        // race the wait against the runner actually doing the work, like a real deployment would
        let wf_id = spec.job_id.to_string();
        let wait = producer.await_result(&wf_id, Duration::from_millis(20), Duration::from_secs(5));
        let run = async {
            let lease = runner.poll_lease(&test_capabilities()).await.expect("poll_lease").expect("must find the job");
            runner.report_result(&succeeded(lease.job.job_id, lease.lease_id)).await.expect("report_result");
        };
        let (result, ()) = tokio::join!(wait, run);
        assert_eq!(result.expect("await_result").outcome, JobOutcome::Succeeded);

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn awaiting_a_result_that_never_comes_times_out_cleanly() {
        let (addr, path) = spawn_sangdb().await;
        let cfg = SangdbConfig::new(addr, "tq", SIGNING_KEY.to_vec());
        let client = SangdbLeaseClient::new(cfg);
        let err = client
            .await_result("no-such-run", Duration::from_millis(20), Duration::from_millis(100))
            .await
            .expect_err("must time out, not hang");
        assert!(matches!(err, AwaitResultError::TimedOut(_)));
        std::fs::remove_file(&path).ok();
    }

    mod decide_next_tests {
        use super::*;

        fn ev(event_id: i64, kind: EventType, ref_id: i64) -> Event {
            Event { event_id, kind, ref_id, timer_id: String::new() }
        }

        #[test]
        fn schedules_the_first_step_of_a_fresh_run() {
            assert_eq!(decide_next(&[], 3), Decision::ScheduleStep(0));
        }

        #[test]
        fn waits_while_the_current_step_is_still_pending() {
            let h = vec![ev(1, EventType::ActivityTaskScheduled, 0)];
            assert_eq!(decide_next(&h, 3), Decision::WaitForActivity);
        }

        #[test]
        fn schedules_the_next_step_once_the_current_one_completes() {
            let h = vec![ev(1, EventType::ActivityTaskScheduled, 0), ev(2, EventType::ActivityTaskCompleted, 1)];
            assert_eq!(decide_next(&h, 3), Decision::ScheduleStep(1));
        }

        #[test]
        fn completes_once_every_step_has_succeeded() {
            let h = vec![ev(1, EventType::ActivityTaskScheduled, 0), ev(2, EventType::ActivityTaskCompleted, 1)];
            assert_eq!(decide_next(&h, 1), Decision::CompleteWorkflow);
        }

        #[test]
        fn fails_the_run_the_moment_a_step_fails_without_scheduling_the_next_one() {
            let h = vec![ev(1, EventType::ActivityTaskScheduled, 0), ev(2, EventType::ActivityTaskFailed, 1)];
            assert_eq!(decide_next(&h, 5), Decision::FailWorkflow);
        }
    }
}
