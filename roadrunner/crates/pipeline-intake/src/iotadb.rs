//! The production [`JobPort`]: submit to and await results from iotadb, through lore-runner's
//! lease client (which signs the job and verifies the result).
//!
//! Jobs are routed to a task queue by executor ([`QueueMap`]), so a build is only ever offered to
//! runners that poll the build queue: a runner without `buildx` that polls the default queue
//! never claims a `buildkit` job it cannot run. The *result* is keyed by run id, not by queue, so
//! waiting for it uses any one client.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use lease_client_iotadb::{IotadbConfig, IotadbLeaseClient};
use runner_protocol::{JobResult, JobSpec};

use crate::ports::{JobPort, QueueMap};

pub struct IotadbJobs {
    queues: QueueMap,
    /// One client per distinct queue.
    clients: BTreeMap<String, IotadbLeaseClient>,
}

impl IotadbJobs {
    #[must_use]
    pub fn new(addr: &str, queues: QueueMap, signing_key: &[u8]) -> Self {
        Self::with_iotadb_key(addr, queues, signing_key, None)
    }

    /// Like [`Self::new`], authenticating every iotadb connection with `iotadb_key` (`AUTH <key>`), when given.
    #[must_use]
    pub fn with_iotadb_key(
        addr: &str,
        queues: QueueMap,
        signing_key: &[u8],
        iotadb_key: Option<String>,
    ) -> Self {
        let clients = queues
            .all_queues()
            .into_iter()
            .map(|q| {
                let mut cfg = IotadbConfig::new(addr.to_string(), q.clone(), signing_key.to_vec());
                cfg.iotadb_key.clone_from(&iotadb_key);
                (q, IotadbLeaseClient::new(cfg))
            })
            .collect();
        Self { queues, clients }
    }

    fn client_for_queue(&self, queue: &str) -> Result<&IotadbLeaseClient, String> {
        self.clients
            .get(queue)
            .ok_or_else(|| format!("no client for queue {queue:?}"))
    }
}

#[async_trait]
impl JobPort for IotadbJobs {
    async fn submit(&self, spec: &JobSpec) -> Result<(), String> {
        let queue = self.queues.queue_for(&spec.executor);
        self.client_for_queue(queue)?
            .submit_job(spec)
            .await
            .map_err(|e| e.to_string())
    }

    async fn await_result(&self, job_id: &str, timeout: Duration) -> Result<JobResult, String> {
        // `submit_job` uses the job id as the run id, and results are keyed by it.
        self.client_for_queue(self.queues.default_queue())?
            .await_result(job_id, Duration::from_secs(2), timeout)
            .await
            .map_err(|e| e.to_string())
    }
}
