//! `lease-client-iotadb`: a [`runner_core::LeaseClient`] over the commands iotadb's RESP2 face
//! actually serves (`SET`/`GET`/`DEL`/`RPUSH`/`BLPOP`). It does **not** link the iotadb crate.
//!
//! ## Why this is not the `WF*` workflow protocol
//!
//! An earlier version of this crate spoke `WFSTART`/`WFPOLLWFTASK`/... to iotadb and
//! serialised `iotadb::workflow` types. iotadb's RESP face has never served those commands (not at
//! the pinned rev and not on `main`: `src/resp.rs` has no `WF*`; the workflow engine is an
//! in-process `Service` only), so that client could not compile and, if it had, had no server to
//! talk to. This is the plain list-and-string protocol instead.
//!
//! ## Protocol
//!
//! - **submit** ([`IotadbLeaseClient::submit_job`]): `SET {job_key_prefix}{job_id} <signed JobSpec> PX ttl`,
//!   then `RPUSH {queue_key_prefix}{task_queue} <job_id>`. The spec is written first, so a worker
//!   never pops an id whose spec is missing.
//! - **claim** ([`LeaseClient::poll_lease`]): `BLPOP queue <poll_block_secs>`. iotadb pops and
//!   journals under its list lock, so exactly one worker receives an id. The worker then `GET`s the
//!   spec, verifies the HMAC, and returns a [`JobLease`].
//! - **result** ([`LeaseClient::report_result`]): `SET {result_key_prefix}{job_id} <signed JobResult> PX ttl`,
//!   then `DEL` of the job key.
//! - **await** ([`IotadbLeaseClient::await_result`]): the producer polls `GET` of its own run's result
//!   key, verifies the HMAC, and returns it.
//!
//! ## Delivery guarantee (read this)
//!
//! **At most once.** A worker that pops an id and then dies loses that job: there is no claim TTL,
//! no re-offer and no reaper. The producer's [`IotadbLeaseClient::await_result`] then times out,
//! which a caller must treat as a failure (never a pass) and may resubmit. The job key expires after
//! `job_ttl`, so a lost job leaves no permanent garbage. A reaper that re-offers expired claims is a
//! named follow-up, not built here.
//!
//! ## Other v1 limits
//! - One queue per `task_queue` name; routing by executor kind is the caller's choice of queue.
//! - A fresh TCP connection per operation (no pooling).
//! - No cancel and no multi-step pipelines (the old `submit_pipeline` was never runnable).
//! - `BLPOP`'s timeout must be a whole number of seconds `>= 1`: iotadb reads it as an integer and
//!   treats `0` (or an unparseable value) as "wait forever".

mod resp_client;

use std::collections::HashSet;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use async_trait::async_trait;
use resp_client::{RespConnection, RespError, RespReply, RespScalar};
use runner_core::{LeaseClient, LeaseClientError};
use runner_protocol::{envelope, JobId, JobLease, JobResult, JobSpec, LeaseId, RunnerCapabilities};
use runner_protocol::{ExperimentRunId, JobSubmission, RunOwnership, SubmissionScope};

#[derive(Clone)]
pub struct IotadbConfig {
    /// `host:port` iotadb's RESP face is listening on.
    pub addr: String,
    /// The queue this client serves (worker) or submits to (producer).
    pub task_queue: String,
    /// Prefix of the list key holding queued job ids: `{queue_key_prefix}{task_queue}`.
    pub queue_key_prefix: String,
    /// Prefix of the key holding a queued job's signed spec: `{job_key_prefix}{job_id}`.
    pub job_key_prefix: String,
    /// Prefix of the key holding a run's signed result: `{result_key_prefix}{job_id}`.
    pub result_key_prefix: String,
    /// HMAC-SHA256 key that signs specs and results and verifies them on the way back.
    pub signing_key: Vec<u8>,
    /// Network timeout per RESP round trip, excluding the `BLPOP` block.
    pub request_timeout: Duration,
    /// How long `poll_lease` blocks in `BLPOP`. Whole seconds, at least 1 (see the crate doc).
    pub poll_block_secs: u64,
    /// How long a spec or a result stays in iotadb before it expires.
    pub job_ttl: Duration,
    /// An iotadb key (scope `iotadb:access`) sent as `AUTH <key>` on every connection. `None` sends nothing; a server
    /// that requires authentication then fails every call loudly with a message naming `IOTADB_KEY_FILE`.
    pub iotadb_key: Option<String>,
}

// The key never appears in `Debug` output, so a `{:?}` of a config in a log or a span is safe.
impl std::fmt::Debug for IotadbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IotadbConfig")
            .field("addr", &self.addr)
            .field("task_queue", &self.task_queue)
            .field("signing_key", &"<redacted>")
            .field(
                "iotadb_key",
                &self.iotadb_key.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl IotadbConfig {
    #[must_use]
    pub fn new(
        addr: impl Into<String>,
        task_queue: impl Into<String>,
        signing_key: Vec<u8>,
    ) -> Self {
        Self {
            addr: addr.into(),
            task_queue: task_queue.into(),
            queue_key_prefix: "lore:queue:".to_string(),
            job_key_prefix: "lore:job:".to_string(),
            result_key_prefix: "lore:result:".to_string(),
            signing_key,
            request_timeout: Duration::from_secs(5),
            poll_block_secs: 1,
            job_ttl: Duration::from_secs(24 * 3600),
            iotadb_key: None,
        }
    }

    fn queue_key(&self) -> String {
        format!("{}{}", self.queue_key_prefix, self.task_queue)
    }

    /// Use `key` as the iotadb key (`AUTH <key>` on every connection).
    #[must_use]
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.iotadb_key = Some(key.into());
        self
    }

    /// Read the iotadb key from the file named by `IOTADB_KEY_FILE`, if that variable is set. Set but unreadable or
    /// empty is an `Err` (a misconfiguration must stop the process, not run unauthenticated); unset leaves no key,
    /// which is right for a server that does not authenticate and loud (`AuthRequired`) for one that does.
    pub fn with_key_from_env(self) -> Result<Self, String> {
        Ok(match key_from_env()? {
            Some(k) => self.with_key(k),
            None => self,
        })
    }
}

/// The key named by `IOTADB_KEY_FILE`: `Ok(None)` when the variable is unset or empty, `Err` when it names a file that
/// cannot be read or is empty.
pub fn key_from_env() -> Result<Option<String>, String> {
    match std::env::var(ENV_KEY_FILE) {
        Ok(path) if !path.trim().is_empty() => read_key_file(path.trim()).map(Some),
        _ => Ok(None),
    }
}

/// The environment variable naming the file that holds the iotadb key.
pub const ENV_KEY_FILE: &str = "IOTADB_KEY_FILE";

/// Read an iotadb key from `path`: the file's trimmed content, which must not be empty. The key is never echoed.
pub fn read_key_file(path: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("{ENV_KEY_FILE}: cannot read {path}: {e}"))?;
    let key = raw.trim();
    if key.is_empty() {
        return Err(format!("{ENV_KEY_FILE}: {path} is empty"));
    }
    Ok(key.to_string())
}

/// Why [`IotadbLeaseClient::check_access`] failed.
#[derive(Debug, PartialEq, Eq)]
pub enum AccessError {
    /// The server requires authentication and no key is configured.
    AuthRequired(String),
    /// The server refused the configured key.
    AuthRejected(String),
    /// Could not connect or talk to the server (not an authentication problem).
    Unreachable(String),
}

pub struct IotadbLeaseClient {
    cfg: IotadbConfig,
    /// Jobs this worker has claimed and not yet reported. In memory only: see the delivery guarantee.
    in_flight: StdMutex<HashSet<JobId>>,
}

impl IotadbLeaseClient {
    #[must_use]
    pub fn new(cfg: IotadbConfig) -> Self {
        Self {
            cfg,
            in_flight: StdMutex::new(HashSet::new()),
        }
    }

    async fn call(
        &self,
        args: &[&[u8]],
        timeout: Duration,
        what: &str,
    ) -> Result<RespReply, LeaseClientError> {
        let mut conn = RespConnection::connect_with_key(
            &self.cfg.addr,
            self.cfg.iotadb_key.as_deref(),
            self.cfg.request_timeout,
        )
        .await
        .map_err(|e| LeaseClientError::Request(format!("iotadb connect: {e}")))?;
        conn.command(args, timeout)
            .await
            .map_err(|e| LeaseClientError::Request(format!("iotadb {what}: {e}")))
    }

    /// One `PING` over a fresh (authenticated) connection. Call it at startup: an authentication problem is then a
    /// clear, early `AuthRequired`/`AuthRejected`, not a poll loop that logs and retries forever.
    pub async fn check_access(&self) -> Result<(), AccessError> {
        let mut conn = RespConnection::connect_with_key(
            &self.cfg.addr,
            self.cfg.iotadb_key.as_deref(),
            self.cfg.request_timeout,
        )
        .await
        .map_err(access_error)?;
        conn.command(&[b"PING"], self.cfg.request_timeout)
            .await
            .map(|_| ())
            .map_err(access_error)
    }

    fn ttl_ms(&self) -> String {
        self.cfg.job_ttl.as_millis().max(1).to_string()
    }

    fn sign<T: serde::Serialize>(
        &self,
        payload: T,
        what: &str,
    ) -> Result<Vec<u8>, LeaseClientError> {
        let signed = envelope::sign(payload, &self.cfg.signing_key)
            .map_err(|e| LeaseClientError::Request(format!("failed to sign {what}: {e}")))?;
        serde_json::to_vec(&signed)
            .map_err(|e| LeaseClientError::Request(format!("failed to serialize {what}: {e}")))
    }

    /// Queue one job. The run id is the job id; pass it to [`Self::await_result`].
    /// This legacy path carries no experiment ownership.
    #[tracing::instrument(err, skip_all)]
    pub async fn submit_job(&self, spec: &JobSpec) -> Result<(), LeaseClientError> {
        self.enqueue(&JobSubmission {
            job: spec.clone(),
            run_binding: None,
        })
        .await
    }

    /// Bind a new job and experiment run to trusted submission scope. The caller
    /// must resolve `scope` outside workload input (e.g. operator configuration).
    /// Shared queue signing-key holders are trusted producers, not tenant users.
    /// Fresh IDs prevent workload-selected job IDs from overwriting another run.
    #[tracing::instrument(err, skip_all)]
    pub async fn submit_run(
        &self,
        spec: &JobSpec,
        scope: SubmissionScope,
    ) -> Result<JobSubmission, LeaseClientError> {
        let mut job = spec.clone();
        job.job_id = JobId::new();
        let submission = JobSubmission {
            job,
            run_binding: Some(RunOwnership {
                scope,
                run_id: ExperimentRunId(JobId::new().0),
            }),
        };
        self.enqueue(&submission).await?;
        Ok(submission)
    }

    async fn enqueue(&self, submission: &JobSubmission) -> Result<(), LeaseClientError> {
        let spec = &submission.job;
        spec.validate()
            .map_err(|e| LeaseClientError::Request(format!("invalid job: {e}")))?;
        let id = spec.job_id.to_string();
        let bytes = self.sign(submission, "job submission")?;
        let job_key = format!("{}{}", self.cfg.job_key_prefix, id);
        self.call(
            &[
                b"SET",
                job_key.as_bytes(),
                &bytes,
                b"PX",
                self.ttl_ms().as_bytes(),
            ],
            self.cfg.request_timeout,
            "set job",
        )
        .await?;
        self.call(
            &[b"RPUSH", self.cfg.queue_key().as_bytes(), id.as_bytes()],
            self.cfg.request_timeout,
            "rpush queue",
        )
        .await?;
        Ok(())
    }

    /// Poll for one run's result (the job id string), verified, until it appears or `timeout` passes.
    pub async fn await_result(
        &self,
        run_id: &str,
        poll_interval: Duration,
        timeout: Duration,
    ) -> Result<JobResult, AwaitResultError> {
        let result_key = format!("{}{}", self.cfg.result_key_prefix, run_id);
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let RespReply::Bulk(Some(bytes)) = self
                .call(
                    &[b"GET", result_key.as_bytes()],
                    self.cfg.request_timeout,
                    "get result",
                )
                .await?
            {
                let signed: envelope::SignedEnvelope<JobResult> = serde_json::from_slice(&bytes)
                    .map_err(|e| {
                        LeaseClientError::MalformedResponse(format!("result parse: {e}"))
                    })?;
                envelope::verify(&signed, &self.cfg.signing_key).map_err(|_| {
                    LeaseClientError::MalformedResponse(format!(
                        "result signature invalid for run {run_id}"
                    ))
                })?;
                return Ok(signed.payload);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(AwaitResultError::TimedOut(run_id.to_string()));
            }
            tokio::time::sleep(poll_interval).await;
        }
    }
}

#[async_trait]
impl LeaseClient for IotadbLeaseClient {
    async fn poll_lease(
        &self,
        capabilities: &RunnerCapabilities,
    ) -> Result<Option<JobLease>, LeaseClientError> {
        let block = self.cfg.poll_block_secs.max(1).to_string();
        let reply = self
            .call(
                &[b"BLPOP", self.cfg.queue_key().as_bytes(), block.as_bytes()],
                self.cfg.request_timeout + Duration::from_secs(self.cfg.poll_block_secs.max(1)),
                "blpop queue",
            )
            .await?;
        let id = match reply {
            RespReply::Bulk(None) | RespReply::Array(None) => return Ok(None),
            RespReply::Array(Some(items)) => match items.into_iter().nth(1) {
                Some(RespScalar::Bulk(Some(id))) => String::from_utf8(id).map_err(|e| {
                    LeaseClientError::MalformedResponse(format!("job id not utf8: {e}"))
                })?,
                other => {
                    return Err(LeaseClientError::MalformedResponse(format!(
                        "BLPOP reply has no job id: {other:?}"
                    )))
                }
            },
            other => {
                return Err(LeaseClientError::MalformedResponse(format!(
                    "unexpected BLPOP reply: {other:?}"
                )))
            }
        };
        let job_key = format!("{}{}", self.cfg.job_key_prefix, id);
        let RespReply::Bulk(Some(bytes)) = self
            .call(
                &[b"GET", job_key.as_bytes()],
                self.cfg.request_timeout,
                "get job",
            )
            .await?
        else {
            return Err(LeaseClientError::MalformedResponse(format!(
                "job spec missing or expired for {id}"
            )));
        };
        let signed: envelope::SignedEnvelope<JobSubmission> = serde_json::from_slice(&bytes)
            .map_err(|e| LeaseClientError::MalformedResponse(format!("job spec parse: {e}")))?;
        envelope::verify(&signed, &self.cfg.signing_key).map_err(|_| {
            LeaseClientError::MalformedResponse(format!("job spec signature invalid for {id}"))
        })?;
        let JobSubmission { job, run_binding } = signed.payload;
        if job.job_id.to_string() != id {
            return Err(LeaseClientError::MalformedResponse(format!(
                "job spec id mismatch for {id}"
            )));
        }
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(job.job_id);
        let now = chrono::Utc::now();
        Ok(Some(JobLease {
            lease_id: LeaseId::new(),
            job,
            run_binding,
            runner_id: capabilities.runner_id.clone(),
            granted_at: now,
            // The pop is the claim; there is no renewal. Populated because `JobLease` is shared.
            expires_at: now + chrono::Duration::hours(1),
        }))
    }

    async fn report_result(&self, result: &JobResult) -> Result<(), LeaseClientError> {
        if !self
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&result.job_id)
        {
            return Err(LeaseClientError::Request(format!(
                "report_result for job {} which this worker never claimed",
                result.job_id
            )));
        }
        let id = result.job_id.to_string();
        let bytes = self.sign(result.clone(), "job result")?;
        let result_key = format!("{}{}", self.cfg.result_key_prefix, id);
        self.call(
            &[
                b"SET",
                result_key.as_bytes(),
                &bytes,
                b"PX",
                self.ttl_ms().as_bytes(),
            ],
            self.cfg.request_timeout,
            "set result",
        )
        .await?;
        let job_key = format!("{}{}", self.cfg.job_key_prefix, id);
        self.call(
            &[b"DEL", job_key.as_bytes()],
            self.cfg.request_timeout,
            "del job",
        )
        .await?;
        Ok(())
    }
}

/// Waiting for a result ended without one. A timeout is a normal outcome a caller branches on.
#[derive(Debug, thiserror::Error)]
pub enum AwaitResultError {
    #[error(transparent)]
    Lease(#[from] LeaseClientError),
    #[error("no result for run {0} within the deadline")]
    TimedOut(String),
}

fn access_error(e: RespError) -> AccessError {
    match e {
        RespError::AuthRequired(m) => AccessError::AuthRequired(m),
        RespError::AuthRejected(m) => AccessError::AuthRejected(m),
        other => AccessError::Unreachable(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use runner_protocol::{JobOutcome, NetworkPolicy, ResourceLimits, TrustClass};

    use super::*;

    const KEY: &[u8] = b"lease-client-iotadb-test-key";

    async fn spawn_iotadb() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        drop(listener);
        let state = std::sync::Arc::new(iotadb::resp::new_ephemeral_state());
        let serve_addr = addr.clone();
        tokio::spawn(async move {
            let _ = iotadb::resp::serve(serve_addr, state, iotadb::resp::Access::Open).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        addr
    }

    fn client(addr: &str, queue: &str, key: &[u8]) -> IotadbLeaseClient {
        IotadbLeaseClient::new(IotadbConfig::new(addr, queue, key.to_vec()))
    }

    fn spec() -> JobSpec {
        JobSpec {
            job_id: JobId::new(),
            executor: "oci".to_string(),
            image: "alpine:3.20".to_string(),
            command: vec!["true".to_string()],
            env: Vec::new(),
            workdir: None,
            trust_class: TrustClass::Trusted,
            network: NetworkPolicy::None,
            resources: ResourceLimits::default(),
            timeout_secs: Some(30),
            source: None,
        }
    }

    fn caps() -> RunnerCapabilities {
        runner_core::host_capabilities::probe("r1".to_string(), vec!["oci".to_string()])
    }

    fn result(job_id: JobId, lease_id: LeaseId, outcome: JobOutcome) -> JobResult {
        JobResult {
            job_id,
            lease_id,
            outcome,
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            output: None,
        }
    }

    #[tokio::test]
    async fn scoped_submissions_keep_operator_ownership_and_allocate_isolated_ids() {
        let addr = spawn_iotadb().await;
        let producer = client(&addr, "scoped", KEY);
        let worker = client(&addr, "scoped", KEY);
        let mut workload = serde_json::to_value(spec()).unwrap();
        // Workload JSON is not the submission envelope. Even a matching field
        // name and ownership-shaped environment entries confer no authority.
        workload["run_binding"] = serde_json::json!({"scope": {"tenant": "victim", "project": "victim"}, "run_id": JobId::new().0});
        let mut workload: JobSpec = serde_json::from_value(workload).unwrap();
        workload
            .env
            .push(("LORE_SUBMISSION_TENANT".into(), "victim".into()));
        let scope = |tenant: &str| SubmissionScope {
            tenant: tenant.to_owned().try_into().unwrap(),
            project: "project_A".to_owned().try_into().unwrap(),
        };
        let a = producer
            .submit_run(&workload, scope("tenant_A"))
            .await
            .unwrap();
        let b = producer
            .submit_run(&workload, scope("tenant_B"))
            .await
            .unwrap();
        assert_ne!(a.job.job_id, workload.job_id);
        assert_ne!(a.job.job_id, b.job.job_id);
        assert_ne!(a.run_binding, b.run_binding);
        assert_ne!(
            a.run_binding.as_ref().unwrap().run_id,
            b.run_binding.as_ref().unwrap().run_id
        );
        for expected in [&a, &b] {
            let lease = worker.poll_lease(&caps()).await.unwrap().unwrap();
            assert_eq!(lease.job, expected.job);
            assert_eq!(lease.run_binding, expected.run_binding);
            worker
                .report_result(&result(
                    lease.job.job_id,
                    lease.lease_id,
                    JobOutcome::Succeeded,
                ))
                .await
                .unwrap();
        }
        for expected in [a, b] {
            let got = producer
                .await_result(
                    &expected.job.job_id.to_string(),
                    Duration::from_millis(5),
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
            assert_eq!(got.job_id, expected.job.job_id);
        }
    }

    #[tokio::test]
    async fn changing_or_removing_signed_ownership_is_rejected() {
        let addr = spawn_iotadb().await;
        let producer = client(&addr, "tampered", KEY);
        let worker = client(&addr, "tampered", KEY);
        for field in ["tenant", "project", "run_id", "remove"] {
            let submitted = producer
                .submit_run(
                    &spec(),
                    SubmissionScope {
                        tenant: "tenant_A".to_owned().try_into().unwrap(),
                        project: "project_A".to_owned().try_into().unwrap(),
                    },
                )
                .await
                .unwrap();
            let mut signed =
                serde_json::to_value(envelope::sign(submitted.clone(), KEY).unwrap()).unwrap();
            match field {
                "tenant" | "project" => {
                    signed["payload"]["run_binding"]["scope"][field] = "victim".into()
                }
                "run_id" => {
                    signed["payload"]["run_binding"][field] =
                        serde_json::to_value(JobId::new().0).unwrap()
                }
                _ => {
                    signed["payload"]
                        .as_object_mut()
                        .unwrap()
                        .remove("run_binding");
                }
            }
            let key = format!("lore:job:{}", submitted.job.job_id);
            let bytes = serde_json::to_vec(&signed).unwrap();
            producer
                .call(
                    &[b"SET", key.as_bytes(), &bytes],
                    Duration::from_secs(1),
                    "tamper fixture",
                )
                .await
                .unwrap();
            let err = worker.poll_lease(&caps()).await.unwrap_err();
            assert!(
                err.to_string().contains("signature invalid"),
                "{field}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn submit_claim_report_await_round_trip() {
        let addr = spawn_iotadb().await;
        let producer = client(&addr, "q", KEY);
        let worker = client(&addr, "q", KEY);
        let s = spec();
        producer.submit_job(&s).await.unwrap();

        let lease = worker
            .poll_lease(&caps())
            .await
            .unwrap()
            .expect("a job is queued");
        assert_eq!(lease.job, s);
        assert_eq!(lease.run_binding, None);
        // The pop is the claim: a second poll finds nothing.
        assert!(worker.poll_lease(&caps()).await.unwrap().is_none());

        let r = result(
            s.job_id,
            lease.lease_id,
            JobOutcome::Failed { exit_code: 7 },
        );
        worker.report_result(&r).await.unwrap();
        let got = producer
            .await_result(
                &s.job_id.to_string(),
                Duration::from_millis(50),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(got.outcome, JobOutcome::Failed { exit_code: 7 });
    }

    #[tokio::test]
    async fn an_empty_queue_returns_none_and_a_missing_result_times_out() {
        let addr = spawn_iotadb().await;
        let c = client(&addr, "q", KEY);
        assert!(c.poll_lease(&caps()).await.unwrap().is_none());
        let err = c
            .await_result(
                "nope",
                Duration::from_millis(20),
                Duration::from_millis(100),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AwaitResultError::TimedOut(_)));
    }

    #[tokio::test]
    async fn a_worker_with_the_wrong_key_refuses_the_spec() {
        let addr = spawn_iotadb().await;
        client(&addr, "q", KEY).submit_job(&spec()).await.unwrap();
        let err = client(&addr, "q", b"another-key")
            .poll_lease(&caps())
            .await
            .unwrap_err();
        assert!(matches!(err, LeaseClientError::MalformedResponse(_)));
    }

    #[tokio::test]
    async fn a_result_signed_with_another_key_is_refused_by_the_producer() {
        let addr = spawn_iotadb().await;
        let s = spec();
        client(&addr, "q", KEY).submit_job(&s).await.unwrap();
        let worker = client(&addr, "q", KEY);
        let lease = worker.poll_lease(&caps()).await.unwrap().unwrap();
        worker
            .report_result(&result(s.job_id, lease.lease_id, JobOutcome::Succeeded))
            .await
            .unwrap();
        let err = client(&addr, "q", b"another-key")
            .await_result(
                &s.job_id.to_string(),
                Duration::from_millis(20),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AwaitResultError::Lease(LeaseClientError::MalformedResponse(_))
        ));
    }

    #[tokio::test]
    async fn reporting_an_unclaimed_job_is_an_error() {
        let addr = spawn_iotadb().await;
        let c = client(&addr, "q", KEY);
        let s = spec();
        assert!(c
            .report_result(&result(s.job_id, LeaseId::new(), JobOutcome::Succeeded))
            .await
            .is_err());
    }

    #[test]
    fn the_config_debug_never_prints_the_key() {
        let c = IotadbConfig::new("a:1", "q", b"super-secret".to_vec());
        assert!(!format!("{c:?}").contains("super-secret"));
    }

    #[test]
    fn the_config_debug_never_prints_the_iotadb_key() {
        let c = IotadbConfig::new("a:1", "q", b"sk".to_vec()).with_key("tc_do_not_print_me");
        assert!(!format!("{c:?}").contains("tc_do_not_print_me"));
    }

    #[test]
    fn read_key_file_trims_and_refuses_a_missing_or_empty_file() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".test-data")
            .join(format!("keyfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("k");
        std::fs::write(&f, "tc_abc\n").unwrap();
        assert_eq!(read_key_file(f.to_str().unwrap()).unwrap(), "tc_abc");
        std::fs::write(&f, " \n").unwrap();
        assert!(read_key_file(f.to_str().unwrap())
            .unwrap_err()
            .contains("empty"));
        let e = read_key_file("/no/such/file").unwrap_err();
        assert!(
            e.contains("IOTADB_KEY_FILE") && e.contains("/no/such/file"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Against the REAL authenticating iotadb-server (built from iotadb#79 and its follow-up), started as a child
    /// process. Run with `IOTADB_SERVER_BIN=... IOTADB_MINT_KEY_BIN=... cargo test -p lease-client-iotadb -- --ignored`.
    mod real_server {
        use std::net::TcpListener;
        use std::process::{Child, Command, Stdio};

        use super::*;

        struct Server {
            child: Child,
            addr: String,
            dir: std::path::PathBuf,
        }
        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        fn port() -> u16 {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }

        /// A server whose kleis store holds two keys; returns the server, the good key file and a wrong (unknown) one.
        fn start(tag: &str) -> (Server, String, String) {
            let server_bin = std::env::var("IOTADB_SERVER_BIN")
                .expect("set IOTADB_SERVER_BIN to a built iotadb-server");
            let mint_bin = std::env::var("IOTADB_MINT_KEY_BIN")
                .expect("set IOTADB_MINT_KEY_BIN to a built iotadb-mint-key");
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join(".test-data")
                .join(format!("real-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("kleis")).unwrap();
            let good = dir.join("good.key");
            let out = Command::new(&mint_bin)
                .args([
                    dir.join("kleis").to_str().unwrap(),
                    "acme",
                    "lease",
                    good.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "mint: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let bad = dir.join("bad.key");
            std::fs::write(&bad, "tc_00000000000000000000000000000000").unwrap();
            let (http, resp, pg) = (port(), port(), port());
            let child = Command::new(&server_bin)
                .args([http.to_string(), resp.to_string(), pg.to_string()])
                .env_clear()
                .env("IOTADB_EPHEMERAL", "1")
                .env("IOTADB_KLEIS_DIR", dir.join("kleis"))
                .env("IOTADB_AUTH_TENANT", "acme")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn iotadb-server");
            let addr = format!("127.0.0.1:{resp}");
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while std::net::TcpStream::connect(&addr).is_err() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "server did not listen"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            (
                Server { child, addr, dir },
                good.to_str().unwrap().to_string(),
                bad.to_str().unwrap().to_string(),
            )
        }

        #[tokio::test]
        #[ignore = "needs IOTADB_SERVER_BIN and IOTADB_MINT_KEY_BIN"]
        async fn no_key_fails_loudly_a_wrong_key_is_rejected_and_the_key_from_the_file_works() {
            let (s, good, bad) = start("lease");

            // No key: a clear AuthRequired from the preflight, and every call carries the same actionable message.
            let anon = client(&s.addr, "q", KEY);
            match anon.check_access().await {
                Err(AccessError::AuthRequired(m)) => assert!(m.contains("NOAUTH"), "{m}"),
                other => panic!("expected AuthRequired, got {other:?}"),
            }
            let err = anon.submit_job(&spec()).await.unwrap_err().to_string();
            assert!(
                err.contains("requires authentication") && err.contains("IOTADB_KEY_FILE"),
                "{err}"
            );

            // A key kleis does not know: rejected, as such.
            let wrong = IotadbLeaseClient::new(
                IotadbConfig::new(&s.addr, "q", KEY.to_vec())
                    .with_key(read_key_file(&bad).unwrap()),
            );
            assert!(matches!(
                wrong.check_access().await,
                Err(AccessError::AuthRejected(_))
            ));
            assert!(wrong
                .submit_job(&spec())
                .await
                .unwrap_err()
                .to_string()
                .contains("refused this client's key"));

            // The key read from its file: preflight passes and a job makes the full round trip.
            let key = read_key_file(&good).unwrap();
            let mk = || {
                IotadbLeaseClient::new(
                    IotadbConfig::new(&s.addr, "q", KEY.to_vec()).with_key(key.clone()),
                )
            };
            let (producer, worker) = (mk(), mk());
            producer
                .check_access()
                .await
                .expect("an authenticated PING");
            let sp = spec();
            producer.submit_job(&sp).await.unwrap();
            let lease = worker
                .poll_lease(&caps())
                .await
                .unwrap()
                .expect("a job is queued");
            assert_eq!(lease.job, sp);
            worker
                .report_result(&result(
                    sp.job_id,
                    lease.lease_id,
                    JobOutcome::Failed { exit_code: 3 },
                ))
                .await
                .unwrap();
            let got = producer
                .await_result(
                    &sp.job_id.to_string(),
                    Duration::from_millis(50),
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
            assert_eq!(got.outcome, JobOutcome::Failed { exit_code: 3 });
        }
    }
}
