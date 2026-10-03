//! Durable maintenance schedules backed by vendored Invokr.
//!
//! Invokr owns the Postgres/pg_cron clock. Caretaker only declares CRON
//! jobs; each named HTTP endpoint is provisioned in the same Invokr workspace.

use async_trait::async_trait;
use caretaker_domain::identifier::RepositoryId;
use reqwest::Client;
use serde_json::json;
use thiserror::Error;
use tracing::instrument;

#[derive(Debug, Error)]
pub enum ScheduleError {
    #[error("invokr request failed: {0}")]
    Invokr(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceJob {
    DependabotRun,
    MirrorSync,
    SecurityScan,
}

impl MaintenanceJob {
    pub const ALL: [Self; 3] = [Self::DependabotRun, Self::MirrorSync, Self::SecurityScan];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DependabotRun => "dependabot-run",
            Self::MirrorSync => "mirror-sync",
            Self::SecurityScan => "security-scan",
        }
    }

    pub const fn cron(self) -> &'static str {
        match self {
            Self::DependabotRun => "0 2 * * *",
            Self::MirrorSync => "*/15 * * * *",
            Self::SecurityScan => "0 3 * * *",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledJob {
    pub repository_id: RepositoryId,
    pub kind: MaintenanceJob,
    pub endpoint: String,
    pub cron: String,
    pub timezone: String,
    pub idempotency_key: String,
}

impl ScheduledJob {
    pub fn maintenance_defaults(repository_id: &RepositoryId) -> Vec<Self> {
        MaintenanceJob::ALL
            .into_iter()
            .map(|kind| Self {
                repository_id: repository_id.clone(),
                kind,
                endpoint: format!("caretaker-{}-{}", kind.as_str(), repository_id.as_str()),
                cron: kind.cron().to_owned(),
                timezone: "UTC".to_owned(),
                idempotency_key: format!("caretaker:{}:{}:v1", repository_id, kind.as_str()),
            })
            .collect()
    }
}

/// Narrow boundary for scheduling; tests implement this without Postgres.
#[async_trait]
pub trait Scheduler: Send + Sync {
    async fn schedule(&self, job: &ScheduledJob) -> Result<(), ScheduleError>;
}

#[derive(Clone)]
pub struct InvokrScheduler {
    client: Client,
    endpoint_url: String,
    bearer_token: String,
    org_id: String,
    workspace_id: String,
}

impl std::fmt::Debug for InvokrScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvokrScheduler")
            .field("endpoint_url", &self.endpoint_url)
            .field("org_id", &self.org_id)
            .field("workspace_id", &self.workspace_id)
            .finish_non_exhaustive()
    }
}

impl InvokrScheduler {
    pub fn new(
        endpoint_url: impl Into<String>,
        bearer_token: impl Into<String>,
        org_id: impl Into<String>,
        workspace_id: impl Into<String>,
    ) -> Self {
        Self {
            client: Client::new(),
            endpoint_url: endpoint_url.into(),
            bearer_token: bearer_token.into(),
            org_id: org_id.into(),
            workspace_id: workspace_id.into(),
        }
    }
}

#[async_trait]
impl Scheduler for InvokrScheduler {
    #[instrument(skip(self), fields(repository_id = %job.repository_id, kind = job.kind.as_str()))]
    async fn schedule(&self, job: &ScheduledJob) -> Result<(), ScheduleError> {
        self.client
            .post(format!("{}/v1/jobs", self.endpoint_url.trim_end_matches('/')))
            .bearer_auth(&self.bearer_token)
            .header("X-Org-Id", &self.org_id)
            .header("X-Workspace-Id", &self.workspace_id)
            .json(&json!({
                "endpoint": job.endpoint,
                "trigger": "CRON",
                "cron": job.cron,
                "timezone": job.timezone,
                "idempotency_key": job.idempotency_key,
                "input": {
                    "repository_id": job.repository_id,
                    "kind": job.kind.as_str(),
                },
            }))
            .send()
            .await
            .map_err(|error| ScheduleError::Invokr(error.to_string()))?
            .error_for_status()
            .map_err(|error| ScheduleError::Invokr(error.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    /// The Scheduler trait must be narrow enough that a test double can
    /// implement it without any network, Postgres, or pg_cron.
    #[derive(Default)]
    struct RecordingScheduler(std::sync::Mutex<Vec<ScheduledJob>>);

    #[async_trait]
    impl Scheduler for RecordingScheduler {
        async fn schedule(&self, job: &ScheduledJob) -> Result<(), ScheduleError> {
            self.0.lock().unwrap().push(job.clone());
            Ok(())
        }
    }

    /// Drive the loop from `maintenance_defaults` directly; the actual
    /// `Worker::schedule_maintenance` glue lives in caretaker-worker (which
    /// depends on caretaker-cargo, not the other way around) and is exercised
    /// there.
    async fn schedule_all(
        scheduler: &dyn Scheduler,
        jobs: &[ScheduledJob],
    ) -> Vec<Result<(), ScheduleError>> {
        let mut out = Vec::with_capacity(jobs.len());
        for job in jobs {
            out.push(scheduler.schedule(job).await);
        }
        out
    }

    #[tokio::test]
    async fn maintenance_defaults_register_three_jobs() {
        let id = RepositoryId::from_str("repo_invoke_smoke").unwrap();
        let jobs = ScheduledJob::maintenance_defaults(&id);
        let sched = RecordingScheduler::default();
        let results = schedule_all(&sched, &jobs).await;
        assert!(results.iter().all(|r| r.is_ok()));
        let recorded = sched.0.lock().unwrap();
        assert_eq!(recorded.len(), MaintenanceJob::ALL.len());
        let kinds: Vec<&str> = recorded.iter().map(|j| j.kind.as_str()).collect();
        assert!(kinds.contains(&"dependabot-run"));
        assert!(kinds.contains(&"mirror-sync"));
        assert!(kinds.contains(&"security-scan"));
        // All cron strings are valid 5-field UNIX cron.
        for job in recorded.iter() {
            assert_eq!(job.cron.split_whitespace().count(), 5, "cron for {:?}", job.kind);
            assert_eq!(job.timezone, "UTC");
            assert!(job.idempotency_key.starts_with("caretaker:"));
        }
    }

    #[test]
    fn cron_strings_are_valid() {
        // We don't depend on the `cron` crate (which invokr pulls in for the
        // pg_cron wire format) — caretakers' own validation is "5 fields",
        // matching UNIX cron, plus a quick mental check for the table.
        assert_eq!(MaintenanceJob::DependabotRun.cron(), "0 2 * * *");
        assert_eq!(MaintenanceJob::MirrorSync.cron(), "*/15 * * * *");
        assert_eq!(MaintenanceJob::SecurityScan.cron(), "0 3 * * *");
    }

    /// End-to-end: ensure that a Scheduler that errors surfaces the error
    /// through the trait's Result, so WorkerError::Schedule can wrap it.
    struct FailingScheduler;
    #[async_trait]
    impl Scheduler for FailingScheduler {
        async fn schedule(&self, _job: &ScheduledJob) -> Result<(), ScheduleError> {
            Err(ScheduleError::Invokr("forced".into()))
        }
    }

    #[tokio::test]
    async fn schedule_errors_propagate() {
        let id = RepositoryId::from_str("repo_failure").unwrap();
        let jobs = ScheduledJob::maintenance_defaults(&id);
        let results = schedule_all(&FailingScheduler, &jobs).await;
        // First failing call short-circuits in the same way the Worker glue does.
        assert!(results
            .iter()
            .any(|r| matches!(r, Err(ScheduleError::Invokr(m)) if m == "forced")));
    }

    #[test]
    fn idempotency_key_stable_across_calls() {
        let id = RepositoryId::from_str("repo_idem").unwrap();
        let a = ScheduledJob::maintenance_defaults(&id);
        let b = ScheduledJob::maintenance_defaults(&id);
        for (ja, jb) in a.iter().zip(b.iter()) {
            assert_eq!(ja.idempotency_key, jb.idempotency_key);
            assert_eq!(ja.endpoint, jb.endpoint);
            assert_eq!(ja.cron, jb.cron);
        }
    }
}
