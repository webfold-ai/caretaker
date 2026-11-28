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
use resp_client::{RespConnection, RespReply, RespScalar};
use runner_core::{LeaseClient, LeaseClientError};
use runner_protocol::{envelope, JobId, JobLease, JobResult, JobSpec, LeaseId, RunnerCapabilities};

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
}

// The key never appears in `Debug` output, so a `{:?}` of a config in a log or a span is safe.
impl std::fmt::Debug for IotadbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IotadbConfig")
            .field("addr", &self.addr)
            .field("task_queue", &self.task_queue)
            .field("signing_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl IotadbConfig {
    #[must_use]
    pub fn new(addr: impl Into<String>, task_queue: impl Into<String>, signing_key: Vec<u8>) -> Self {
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
        }
    }

    fn queue_key(&self) -> String {
        format!("{}{}", self.queue_key_prefix, self.task_queue)
    }
}

pub struct IotadbLeaseClient {
    cfg: IotadbConfig,
    /// Jobs this worker has claimed and not yet reported. In memory only: see the delivery guarantee.
    in_flight: StdMutex<HashSet<JobId>>,
}

impl IotadbLeaseClient {
    #[must_use]
    pub fn new(cfg: IotadbConfig) -> Self {
        Self { cfg, in_flight: StdMutex::new(HashSet::new()) }
    }

    async fn call(&self, args: &[&[u8]], timeout: Duration, what: &str) -> Result<RespReply, LeaseClientError> {
        let mut conn = RespConnection::connect(&self.cfg.addr)
            .await
            .map_err(|e| LeaseClientError::Request(format!("iotadb connect: {e}")))?;
        conn.command(args, timeout).await.map_err(|e| LeaseClientError::Request(format!("iotadb {what}: {e}")))
    }

    fn ttl_ms(&self) -> String {
        self.cfg.job_ttl.as_millis().max(1).to_string()
    }

    fn sign<T: serde::Serialize>(&self, payload: T, what: &str) -> Result<Vec<u8>, LeaseClientError> {
        let signed = envelope::sign(payload, &self.cfg.signing_key)
            .map_err(|e| LeaseClientError::Request(format!("failed to sign {what}: {e}")))?;
        serde_json::to_vec(&signed).map_err(|e| LeaseClientError::Request(format!("failed to serialize {what}: {e}")))
    }

    /// Queue one job. The run id is the job id; pass it to [`Self::await_result`].
    pub async fn submit_job(&self, spec: &JobSpec) -> Result<(), LeaseClientError> {
        spec.validate().map_err(|e| LeaseClientError::Request(format!("invalid job: {e}")))?;
        let id = spec.job_id.to_string();
        let bytes = self.sign(spec.clone(), "job spec")?;
        let job_key = format!("{}{}", self.cfg.job_key_prefix, id);
        self.call(&[b"SET", job_key.as_bytes(), &bytes, b"PX", self.ttl_ms().as_bytes()], self.cfg.request_timeout, "set job").await?;
        self.call(&[b"RPUSH", self.cfg.queue_key().as_bytes(), id.as_bytes()], self.cfg.request_timeout, "rpush queue").await?;
        Ok(())
    }

    /// Poll for one run's result (the job id string), verified, until it appears or `timeout` passes.
    pub async fn await_result(&self, run_id: &str, poll_interval: Duration, timeout: Duration) -> Result<JobResult, AwaitResultError> {
        let result_key = format!("{}{}", self.cfg.result_key_prefix, run_id);
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let RespReply::Bulk(Some(bytes)) = self.call(&[b"GET", result_key.as_bytes()], self.cfg.request_timeout, "get result").await? {
                let signed: envelope::SignedEnvelope<JobResult> = serde_json::from_slice(&bytes)
                    .map_err(|e| LeaseClientError::MalformedResponse(format!("result parse: {e}")))?;
                envelope::verify(&signed, &self.cfg.signing_key)
                    .map_err(|_| LeaseClientError::MalformedResponse(format!("result signature invalid for run {run_id}")))?;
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
    async fn poll_lease(&self, capabilities: &RunnerCapabilities) -> Result<Option<JobLease>, LeaseClientError> {
        let block = self.cfg.poll_block_secs.max(1).to_string();
        let reply = self
            .call(&[b"BLPOP", self.cfg.queue_key().as_bytes(), block.as_bytes()], self.cfg.request_timeout + Duration::from_secs(self.cfg.poll_block_secs.max(1)), "blpop queue")
            .await?;
        let id = match reply {
            RespReply::Bulk(None) | RespReply::Array(None) => return Ok(None),
            RespReply::Array(Some(items)) => match items.into_iter().nth(1) {
                Some(RespScalar::Bulk(Some(id))) => String::from_utf8(id).map_err(|e| LeaseClientError::MalformedResponse(format!("job id not utf8: {e}")))?,
                other => return Err(LeaseClientError::MalformedResponse(format!("BLPOP reply has no job id: {other:?}"))),
            },
            other => return Err(LeaseClientError::MalformedResponse(format!("unexpected BLPOP reply: {other:?}"))),
        };
        let job_key = format!("{}{}", self.cfg.job_key_prefix, id);
        let RespReply::Bulk(Some(bytes)) = self.call(&[b"GET", job_key.as_bytes()], self.cfg.request_timeout, "get job").await? else {
            return Err(LeaseClientError::MalformedResponse(format!("job spec missing or expired for {id}")));
        };
        let signed: envelope::SignedEnvelope<JobSpec> =
            serde_json::from_slice(&bytes).map_err(|e| LeaseClientError::MalformedResponse(format!("job spec parse: {e}")))?;
        envelope::verify(&signed, &self.cfg.signing_key).map_err(|_| LeaseClientError::MalformedResponse(format!("job spec signature invalid for {id}")))?;
        let job = signed.payload;
        if job.job_id.to_string() != id {
            return Err(LeaseClientError::MalformedResponse(format!("job spec id mismatch for {id}")));
        }
        self.in_flight.lock().unwrap_or_else(|e| e.into_inner()).insert(job.job_id);
        let now = chrono::Utc::now();
        Ok(Some(JobLease {
            lease_id: LeaseId::new(),
            job,
            runner_id: capabilities.runner_id.clone(),
            granted_at: now,
            // The pop is the claim; there is no renewal. Populated because `JobLease` is shared.
            expires_at: now + chrono::Duration::hours(1),
        }))
    }

    async fn report_result(&self, result: &JobResult) -> Result<(), LeaseClientError> {
        if !self.in_flight.lock().unwrap_or_else(|e| e.into_inner()).remove(&result.job_id) {
            return Err(LeaseClientError::Request(format!("report_result for job {} which this worker never claimed", result.job_id)));
        }
        let id = result.job_id.to_string();
        let bytes = self.sign(result.clone(), "job result")?;
        let result_key = format!("{}{}", self.cfg.result_key_prefix, id);
        self.call(&[b"SET", result_key.as_bytes(), &bytes, b"PX", self.ttl_ms().as_bytes()], self.cfg.request_timeout, "set result").await?;
        let job_key = format!("{}{}", self.cfg.job_key_prefix, id);
        self.call(&[b"DEL", job_key.as_bytes()], self.cfg.request_timeout, "del job").await?;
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

#[cfg(test)]
mod tests {
    use runner_protocol::{JobOutcome, NetworkPolicy, ResourceLimits, TrustClass};

    use super::*;

    const KEY: &[u8] = b"lease-client-iotadb-test-key";

    async fn spawn_iotadb() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        drop(listener);
        let state = std::sync::Arc::new(iotadb::resp::new_ephemeral_state());
        let serve_addr = addr.clone();
        tokio::spawn(async move {
            let _ = iotadb::resp::serve(serve_addr, state).await;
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
        JobResult { job_id, lease_id, outcome, started_at: chrono::Utc::now(), finished_at: chrono::Utc::now(), output: None }
    }

    #[tokio::test]
    async fn submit_claim_report_await_round_trip() {
        let addr = spawn_iotadb().await;
        let producer = client(&addr, "q", KEY);
        let worker = client(&addr, "q", KEY);
        let s = spec();
        producer.submit_job(&s).await.unwrap();

        let lease = worker.poll_lease(&caps()).await.unwrap().expect("a job is queued");
        assert_eq!(lease.job, s);
        // The pop is the claim: a second poll finds nothing.
        assert!(worker.poll_lease(&caps()).await.unwrap().is_none());

        let r = result(s.job_id, lease.lease_id, JobOutcome::Failed { exit_code: 7 });
        worker.report_result(&r).await.unwrap();
        let got = producer.await_result(&s.job_id.to_string(), Duration::from_millis(50), Duration::from_secs(5)).await.unwrap();
        assert_eq!(got.outcome, JobOutcome::Failed { exit_code: 7 });
    }

    #[tokio::test]
    async fn an_empty_queue_returns_none_and_a_missing_result_times_out() {
        let addr = spawn_iotadb().await;
        let c = client(&addr, "q", KEY);
        assert!(c.poll_lease(&caps()).await.unwrap().is_none());
        let err = c.await_result("nope", Duration::from_millis(20), Duration::from_millis(100)).await.unwrap_err();
        assert!(matches!(err, AwaitResultError::TimedOut(_)));
    }

    #[tokio::test]
    async fn a_worker_with_the_wrong_key_refuses_the_spec() {
        let addr = spawn_iotadb().await;
        client(&addr, "q", KEY).submit_job(&spec()).await.unwrap();
        let err = client(&addr, "q", b"another-key").poll_lease(&caps()).await.unwrap_err();
        assert!(matches!(err, LeaseClientError::MalformedResponse(_)));
    }

    #[tokio::test]
    async fn a_result_signed_with_another_key_is_refused_by_the_producer() {
        let addr = spawn_iotadb().await;
        let s = spec();
        client(&addr, "q", KEY).submit_job(&s).await.unwrap();
        let worker = client(&addr, "q", KEY);
        let lease = worker.poll_lease(&caps()).await.unwrap().unwrap();
        worker.report_result(&result(s.job_id, lease.lease_id, JobOutcome::Succeeded)).await.unwrap();
        let err = client(&addr, "q", b"another-key")
            .await_result(&s.job_id.to_string(), Duration::from_millis(20), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(err, AwaitResultError::Lease(LeaseClientError::MalformedResponse(_))));
    }

    #[tokio::test]
    async fn reporting_an_unclaimed_job_is_an_error() {
        let addr = spawn_iotadb().await;
        let c = client(&addr, "q", KEY);
        let s = spec();
        assert!(c.report_result(&result(s.job_id, LeaseId::new(), JobOutcome::Succeeded)).await.is_err());
    }

    #[test]
    fn the_config_debug_never_prints_the_key() {
        let c = IotadbConfig::new("a:1", "q", b"super-secret".to_vec());
        assert!(!format!("{c:?}").contains("super-secret"));
    }
}
