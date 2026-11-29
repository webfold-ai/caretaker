//! Remote verification backend: run a `cargo` profile command on a roadrunner runner.
//!
//! roadrunner (`webfold-ai/roadrunner`) owns the job queue and the executors. This crate owns only
//! two pure decisions, so nothing is reimplemented here: how a cargo command becomes a typed
//! [`JobSpec`], and how a [`JobResult`] becomes a pass or a failure. The transport that submits the
//! job and waits for its result is the [`JobPort`] trait, so the policy is testable without a queue.
//!
//! ## Defaults that fail closed
//! * Nothing here runs unless a caller builds a [`RemoteRunner`]; `caretaker-verification` runs
//!   locally by default.
//! * The job is [`TrustClass::Trusted`] with [`NetworkPolicy::None`]. A cargo command that must
//!   fetch crates needs [`RemoteRunner::with_network`] set explicitly, or an image that vendors them.
//! * Anything other than `Succeeded` is not a pass: a timeout, an OOM kill and an aborted job are
//!   failures with their reason, never a silent pass.
//! * The source is a commit pinned by [`GitSha`]; the runner never sees a branch name.
//!
//! The signing key is a deployment concern of the transport. Nothing in this crate holds one.

#![forbid(unsafe_code)]

pub use runner_protocol;

mod registry;
mod transport;
pub use registry::Registry;
pub use transport::{
    IotadbPort, ENV_ADDR, ENV_IMAGE, ENV_IOTADB_KEY_FILE, ENV_KEY_FILE, ENV_QUEUE, ENV_REGISTRY,
    ENV_REGISTRY_INDEX, ENV_REGISTRY_PROVIDER, ENV_REPO_URL, ENV_SWITCH,
};

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use caretaker_domain::identifier::GitSha;
use runner_protocol::{
    JobId, JobOutcome, JobResult, JobSpec, NetworkPolicy, ResourceLimits, SourceSpec, TrustClass,
};

/// Cargo subcommands this backend will send. `deny`/`audit` need tools an image may lack, and the
/// gates (`Pins`, `BaseFresh`, `NoRegression`) need the local git and worktrees: they stay local.
pub const REMOTE_SUBCOMMANDS: [&str; 4] = ["fmt", "check", "test", "clippy"];

#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("`cargo {0}` is not run remotely (remote subcommands: fmt, check, test, clippy)")]
    UnsupportedCommand(String),
    #[error("invalid job: {0}")]
    InvalidJob(#[from] runner_protocol::JobSpecError),
    #[error("transport: {0}")]
    Transport(String),
    #[error("remote runner configuration: {0}")]
    Config(String),
}

/// How a job reaches a runner and how its result comes back. roadrunner's queue client implements it.
#[async_trait]
pub trait JobPort: Send + Sync {
    async fn submit(&self, spec: &JobSpec) -> Result<(), RunnerError>;
    async fn await_result(&self, job: JobId, timeout: Duration) -> Result<JobResult, RunnerError>;
}

/// What a remote run came to, in the shape the verification evidence needs.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteOutcome {
    pub passed: bool,
    /// The command's exit code; `-1` when the job never produced one (timeout, OOM, aborted).
    pub exit_code: i32,
    pub detail: String,
    pub elapsed: Duration,
}

impl RemoteOutcome {
    #[must_use]
    pub fn from_result(r: &JobResult) -> Self {
        let elapsed = (r.finished_at - r.started_at).to_std().unwrap_or_default();
        let (passed, exit_code, detail) = match &r.outcome {
            JobOutcome::Succeeded => (true, 0, "succeeded".to_owned()),
            JobOutcome::Failed { exit_code } => (false, *exit_code, format!("exit {exit_code}")),
            JobOutcome::TimedOut => (false, -1, "timed out on the runner".to_owned()),
            JobOutcome::OomKilled => (false, -1, "killed by the runner for memory".to_owned()),
            JobOutcome::Aborted { reason } => (false, -1, format!("aborted: {reason}")),
        };
        Self {
            passed,
            exit_code,
            detail,
            elapsed,
        }
    }
}

/// The opt-in remote backend. Build one to turn it on; there is no environment switch here.
#[derive(Clone)]
pub struct RemoteRunner {
    port: Arc<dyn JobPort>,
    image: String,
    repo_url: String,
    network: NetworkPolicy,
    env: Vec<(String, String)>,
    wait: Duration,
}

impl std::fmt::Debug for RemoteRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteRunner")
            .field("image", &self.image)
            .field("repo_url", &self.repo_url)
            .field("network", &self.network)
            .field("wait", &self.wait)
            .finish_non_exhaustive()
    }
}

impl RemoteRunner {
    /// `image` is the OCI image that carries the toolchain; `repo_url` the `https://` remote the
    /// runner fetches the commit from.
    #[must_use]
    pub fn new(port: Arc<dyn JobPort>, image: impl Into<String>, repo_url: impl Into<String>) -> Self {
        Self {
            port,
            image: image.into(),
            repo_url: repo_url.into(),
            network: NetworkPolicy::None,
            env: vec![("CARGO_TERM_COLOR".to_owned(), "never".to_owned())],
            wait: Duration::from_secs(900),
        }
    }

    /// An explicit, reviewed opt-in to egress (for a cargo command that fetches crates).
    #[must_use]
    pub fn with_network(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }

    /// Resolve crates from a private registry: its index URL goes into the job env and egress is
    /// allowlisted to its host. A token is never put in the job (see [`Registry`]).
    #[must_use]
    pub fn with_registry(mut self, registry: &Registry) -> Self {
        self.env.extend(registry.env());
        self.network = registry.network();
        self
    }

    #[must_use]
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// The typed job for `cargo <args>` at `commit`. Pure: no I/O.
    pub fn job_for_cargo(&self, args: &str, commit: &GitSha) -> Result<JobSpec, RunnerError> {
        let argv: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
        let sub = argv.first().map(String::as_str).unwrap_or_default();
        if !REMOTE_SUBCOMMANDS.contains(&sub) {
            return Err(RunnerError::UnsupportedCommand(args.to_owned()));
        }
        let mut command = vec!["cargo".to_owned()];
        command.extend(argv);
        let spec = JobSpec {
            job_id: JobId::new(),
            executor: "oci".to_owned(),
            image: self.image.clone(),
            command,
            env: self.env.clone(),
            workdir: None,
            trust_class: TrustClass::Trusted,
            network: self.network.clone(),
            resources: ResourceLimits::default(),
            timeout_secs: Some(self.wait.as_secs()),
            source: Some(SourceSpec {
                repo_url: self.repo_url.clone(),
                commit: commit.as_str().to_owned(),
                subdir: String::new(),
            }),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Submit `cargo <args>` at `commit` and wait for the verdict.
    #[tracing::instrument(skip(self), err)]
    pub async fn run_cargo(&self, args: &str, commit: &GitSha) -> Result<RemoteOutcome, RunnerError> {
        let spec = self.job_for_cargo(args, commit)?;
        self.port.submit(&spec).await?;
        let result = self.port.await_result(spec.job_id, self.wait).await?;
        Ok(RemoteOutcome::from_result(&result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_protocol::LeaseId;
    use std::sync::Mutex;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    struct Fake {
        outcome: JobOutcome,
        submitted: Mutex<Vec<JobSpec>>,
    }

    #[async_trait]
    impl JobPort for Fake {
        async fn submit(&self, spec: &JobSpec) -> Result<(), RunnerError> {
            self.submitted.lock().unwrap().push(spec.clone());
            Ok(())
        }
        async fn await_result(&self, job: JobId, _t: Duration) -> Result<JobResult, RunnerError> {
            let now = chrono::Utc::now();
            Ok(JobResult {
                job_id: job,
                lease_id: LeaseId::new(),
                outcome: self.outcome.clone(),
                started_at: now,
                finished_at: now,
                output: None,
            })
        }
    }

    fn runner(outcome: JobOutcome) -> (RemoteRunner, Arc<Fake>) {
        let fake = Arc::new(Fake {
            outcome,
            submitted: Mutex::new(Vec::new()),
        });
        (
            RemoteRunner::new(
                fake.clone(),
                "rust:1.89",
                "https://github.com/webfold-ai/caretaker",
            ),
            fake,
        )
    }

    #[tokio::test]
    async fn job_is_trusted_no_network_and_pinned_to_the_commit() {
        let (r, fake) = runner(JobOutcome::Succeeded);
        let out = r
            .run_cargo("check --workspace", &GitSha::new(SHA.to_owned()))
            .await
            .unwrap();
        assert!(out.passed);
        let sent = fake.submitted.lock().unwrap();
        let job = &sent[0];
        assert_eq!(job.trust_class, TrustClass::Trusted);
        assert_eq!(job.network, NetworkPolicy::None);
        assert_eq!(job.command, ["cargo", "check", "--workspace"]);
        assert_eq!(job.source.as_ref().unwrap().commit, SHA);
    }

    #[tokio::test]
    async fn only_succeeded_passes() {
        for (o, code) in [
            (JobOutcome::Failed { exit_code: 101 }, 101),
            (JobOutcome::TimedOut, -1),
            (JobOutcome::OomKilled, -1),
            (JobOutcome::Aborted { reason: "x".into() }, -1),
        ] {
            let (r, _) = runner(o);
            let out = r
                .run_cargo("test --workspace", &GitSha::new(SHA.to_owned()))
                .await
                .unwrap();
            assert!(!out.passed);
            assert_eq!(out.exit_code, code);
        }
    }

    #[test]
    fn a_registry_adds_its_index_and_an_allowlist_but_no_token() {
        let (r, _) = runner(JobOutcome::Succeeded);
        let reg = Registry::new("freighter", "sparse+https://crates.example/index/").unwrap();
        let job = r
            .with_registry(&reg)
            .job_for_cargo("check", &GitSha::new(SHA.to_owned()))
            .unwrap();
        assert_eq!(
            job.network,
            NetworkPolicy::Allowlist {
                hosts: vec!["crates.example".to_owned()]
            }
        );
        assert!(job
            .env
            .iter()
            .any(|(k, _)| k == "CARGO_REGISTRIES_FREIGHTER_INDEX"));
        assert!(job.env.iter().all(|(k, _)| !k.ends_with("_TOKEN")));
        assert!(job.env.iter().any(|(k, _)| k == "CARGO_TERM_COLOR"));
    }

    #[test]
    fn gates_and_unknown_subcommands_are_not_sent() {
        let (r, _) = runner(JobOutcome::Succeeded);
        let sha = GitSha::new(SHA.to_owned());
        assert!(matches!(
            r.job_for_cargo("deny check", &sha),
            Err(RunnerError::UnsupportedCommand(_))
        ));
        assert!(matches!(
            r.job_for_cargo("", &sha),
            Err(RunnerError::UnsupportedCommand(_))
        ));
    }

    #[test]
    fn a_non_https_source_is_refused() {
        let fake = Arc::new(Fake {
            outcome: JobOutcome::Succeeded,
            submitted: Mutex::new(Vec::new()),
        });
        let r = RemoteRunner::new(fake, "rust:1.89", "git@github.com:webfold-ai/caretaker.git");
        assert!(matches!(
            r.job_for_cargo("check", &GitSha::new(SHA.to_owned())),
            Err(RunnerError::InvalidJob(_))
        ));
    }
}
