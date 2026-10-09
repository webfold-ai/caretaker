//! The production [`JobPort`]: submit to and await results from sangdb, through lore-runner's
//! lease client (which signs the job and verifies the result).

use std::time::Duration;

use async_trait::async_trait;
use lease_client_sangdb::{SangdbConfig, SangdbLeaseClient};
use runner_protocol::{JobResult, JobSpec};

use crate::ports::JobPort;

pub struct SangdbJobs {
    client: SangdbLeaseClient,
}

impl SangdbJobs {
    #[must_use]
    pub fn new(addr: String, task_queue: String, signing_key: Vec<u8>) -> Self {
        Self {
            client: SangdbLeaseClient::new(SangdbConfig::new(addr, task_queue, signing_key)),
        }
    }
}

#[async_trait]
impl JobPort for SangdbJobs {
    async fn submit(&self, spec: &JobSpec) -> Result<(), String> {
        self.client
            .submit_job(spec)
            .await
            .map_err(|e| e.to_string())
    }

    async fn await_result(&self, job_id: &str, timeout: Duration) -> Result<JobResult, String> {
        // `submit_job` uses the job id as the run id, so the keyed result is under it.
        self.client
            .await_result(job_id, Duration::from_secs(2), timeout)
            .await
            .map_err(|e| e.to_string())
    }
}
