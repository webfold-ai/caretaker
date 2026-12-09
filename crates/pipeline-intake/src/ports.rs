//! The service's edges. Everything that touches the outside world is behind one of these
//! traits so the driver and the HTTP surface can be tested end to end against fakes, and so a
//! missing backend is a named gap (an `Err` saying so) rather than a silent no-op.

use std::time::Duration;

use async_trait::async_trait;
use runner_protocol::{JobResult, JobSpec};
use saga_pipeline::edge::EdgeRequest;
use saga_pipeline::runner::RunnerLease;

/// Submit jobs to lore-runner and wait for their results.
#[async_trait]
pub trait JobPort: Send + Sync {
    async fn submit(&self, spec: &JobSpec) -> Result<(), String>;
    /// Wait for the (signature-verified) result of the job with this id.
    async fn await_result(&self, job_id: &str, timeout: Duration) -> Result<JobResult, String>;
}

/// The edge's reply to a control request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeResponse {
    pub status: u16,
    pub body: String,
}

/// Send requests to `edge-lb`'s control API.
#[async_trait]
pub trait EdgePort: Send + Sync {
    async fn send(&self, req: &EdgeRequest) -> Result<EdgeResponse, String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Preview,
    Staging,
    Production,
}

/// A request to run `image` somewhere reachable and say where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployRequest {
    pub project: String,
    pub slug: String,
    pub environment: Environment,
    /// The hostname this deployment will be served on (the edge alias).
    pub hostname: String,
    /// `repo@sha256:...`: always a digest, never a tag.
    pub image: String,
}

/// Run an image and return the `http://host:port` the edge should route to.
///
/// This is the seam to the workload runtime (`deploy-api` / Proxmox / a container host). There
/// is deliberately no default implementation that pretends: [`NoDeployer`] fails, and
/// [`StaticDeployer`] only returns targets an operator wrote down.
#[async_trait]
pub trait Deployer: Send + Sync {
    async fn deploy(&self, req: &DeployRequest) -> Result<String, String>;

    /// Stop and remove everything deployed for `hostname` (a torn-down preview). Idempotent.
    /// Backends that start nothing (static targets) have nothing to do.
    async fn retire(&self, _hostname: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Provision and release ephemeral CI runners (the cirun half). No backend exists yet.
#[async_trait]
pub trait RunnerPort: Send + Sync {
    async fn provision(&self, lease: &RunnerLease) -> Result<(), String>;
    async fn release(&self, job_id: u64) -> Result<(), String>;
}

/// A deployer that always says no.
pub struct NoDeployer;

#[async_trait]
impl Deployer for NoDeployer {
    async fn deploy(&self, req: &DeployRequest) -> Result<String, String> {
        Err(format!(
            "no workload deployer is configured; cannot run {} for {}",
            req.image, req.hostname
        ))
    }
}

/// A runner backend that always says no.
pub struct NoRunners;

#[async_trait]
impl RunnerPort for NoRunners {
    async fn provision(&self, lease: &RunnerLease) -> Result<(), String> {
        Err(format!(
            "no runner backend is configured; job {} gets no runner",
            lease.job_id
        ))
    }
    async fn release(&self, _job_id: u64) -> Result<(), String> {
        Ok(())
    }
}

/// The state carried by one commit status. The wire spelling is GitHub's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusState {
    Pending,
    Success,
    Failure,
    Error,
}

impl StatusState {
    #[must_use]
    pub const fn as_github(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Error => "error",
        }
    }
}

/// One commit status to write back to the forge.
///
/// It deliberately carries no token and has a `Debug`: it is logged and compared in tests, and
/// nothing in it is a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// `owner/repo`, as the webhook names it.
    pub repo: String,
    /// The commit the status belongs to (a PR's head sha).
    pub sha: String,
    /// The check name branch protection requires, e.g. `webfold-ci/iotadb`.
    pub context: String,
    pub state: StatusState,
    /// One line for the PR page (GitHub caps it at 140 characters).
    pub description: String,
    /// Where a reader can see the run, e.g. the intake's own `/runs/{id}`.
    pub target_url: Option<String>,
}

/// Write commit statuses back to the forge. A failure here is logged and never fails the run.
#[async_trait]
pub trait StatusPort: Send + Sync {
    async fn set(&self, status: &Status) -> Result<(), String>;
}

/// A deployer for operators who run the workload themselves: it maps `(project, environment)`
/// to a fixed target they started out of band. It never starts anything.
pub struct StaticDeployer {
    targets: std::collections::BTreeMap<(String, String), String>,
}

fn env_key(e: Environment) -> &'static str {
    match e {
        Environment::Preview => "preview",
        Environment::Staging => "staging",
        Environment::Production => "production",
    }
}

impl StaticDeployer {
    /// `entries` are `("owner/repo", "preview"|"staging"|"production", "http://host:port")`.
    #[must_use]
    pub fn new(entries: impl IntoIterator<Item = (String, String, String)>) -> Self {
        Self {
            targets: entries.into_iter().map(|(p, e, t)| ((p, e), t)).collect(),
        }
    }
}

#[async_trait]
impl Deployer for StaticDeployer {
    async fn deploy(&self, req: &DeployRequest) -> Result<String, String> {
        self.targets
            .get(&(req.project.clone(), env_key(req.environment).to_string()))
            .cloned()
            .ok_or_else(|| {
                format!(
                    "no {} target configured for {}",
                    env_key(req.environment),
                    req.project
                )
            })
    }
}

/// Which task queue each executor's jobs go to.
///
/// A runner polls exactly one queue and fails a job it cannot execute only *after* claiming it,
/// so the router must not offer a build to a runner that cannot build. Giving each executor its
/// own queue (and pointing only capable runners at it) makes the capability a routing fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMap {
    default: String,
    by_executor: std::collections::BTreeMap<String, String>,
}

fn is_queue_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl QueueMap {
    /// Everything goes to `default` unless overridden.
    #[must_use]
    pub fn new(default: impl Into<String>) -> Self {
        Self {
            default: default.into(),
            by_executor: std::collections::BTreeMap::new(),
        }
    }

    /// Parse `executor=queue,executor=queue` on top of `default`.
    pub fn parse(spec: &str, default: &str) -> Result<Self, String> {
        let mut m = Self::new(default);
        if !is_queue_name(default) {
            return Err(format!("{default:?} is not a valid queue name"));
        }
        for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (exec, queue) = entry
                .split_once('=')
                .ok_or_else(|| format!("{entry:?} must be executor=queue"))?;
            if !is_queue_name(exec) || !is_queue_name(queue) {
                return Err(format!("{entry:?} has an invalid executor or queue name"));
            }
            m.by_executor.insert(exec.to_string(), queue.to_string());
        }
        Ok(m)
    }

    #[must_use]
    pub fn queue_for(&self, executor: &str) -> &str {
        self.by_executor
            .get(executor)
            .map_or(&self.default, String::as_str)
    }

    #[must_use]
    pub fn default_queue(&self) -> &str {
        &self.default
    }

    /// Every distinct queue, default first.
    #[must_use]
    pub fn all_queues(&self) -> Vec<String> {
        let mut v = vec![self.default.clone()];
        for q in self.by_executor.values() {
            if !v.contains(q) {
                v.push(q.clone());
            }
        }
        v
    }
}

#[cfg(test)]
mod queue_tests {
    use super::QueueMap;

    #[test]
    fn executors_route_to_their_queue_and_everything_else_to_the_default() {
        let m = QueueMap::parse("buildkit=tq-build, oci=tq-test", "tq").unwrap();
        assert_eq!(m.queue_for("buildkit"), "tq-build");
        assert_eq!(m.queue_for("oci"), "tq-test");
        assert_eq!(m.queue_for("youki"), "tq");
        assert_eq!(m.all_queues(), vec!["tq", "tq-build", "tq-test"]);
    }

    #[test]
    fn no_overrides_means_one_queue() {
        let m = QueueMap::parse("", "tq").unwrap();
        assert_eq!(m.queue_for("buildkit"), "tq");
        assert_eq!(m.all_queues(), vec!["tq"]);
    }

    #[test]
    fn malformed_specs_are_errors() {
        for bad in ["buildkit", "=q", "b=", "b=q q", "b=q/x", "a=b=c"] {
            assert!(QueueMap::parse(bad, "tq").is_err(), "{bad:?}");
        }
        assert!(QueueMap::parse("", "").is_err());
    }
}
