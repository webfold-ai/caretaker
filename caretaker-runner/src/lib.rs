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
//! * The executor is explicit: [`RemoteExecutor::Oci`] by default, [`RemoteExecutor::Microvm`] for
//!   the Firecracker runner. Each executor accepts only the cargo subcommands its image can run
//!   ([`OCI_SUBCOMMANDS`], [`MICROVM_SUBCOMMANDS`]); a microvm job also has a plain image name, no
//!   network, no source subdir and no default environment, and the client waits 60 s past the job's
//!   timeout.
//!
//! The signing key is a deployment concern of the transport. Nothing in this crate holds one.

#![forbid(unsafe_code)]

pub use runner_protocol;

mod registry;
mod transport;
pub use registry::Registry;
pub use transport::{
    IotadbPort, ENV_ADDR, ENV_EXECUTOR, ENV_IMAGE, ENV_IOTADB_KEY_FILE, ENV_KEY_FILE, ENV_QUEUE,
    ENV_REGISTRY, ENV_REGISTRY_INDEX, ENV_REGISTRY_PROVIDER, ENV_REPO_URL, ENV_SWITCH,
};

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use caretaker_domain::identifier::GitSha;
use runner_protocol::{
    JobId, JobOutcome, JobResult, JobSpec, NetworkPolicy, ResourceLimits, SourceSpec, TrustClass,
};

/// Cargo subcommands an OCI image can run. `deny`/`audit` need tools an image may lack, and the
/// gates (`Pins`, `BaseFresh`, `NoRegression`) need the local git and worktrees: they stay local.
pub const OCI_SUBCOMMANDS: [&str; 4] = ["fmt", "check", "test", "clippy"];

/// Cargo subcommands the microVM guest can run: its toolchain is rustc + cargo only, with no
/// rustfmt and no clippy (`images/microvm/flake.nix` installs a minimal profile).
pub const MICROVM_SUBCOMMANDS: [&str; 3] = ["check", "test", "build"];

/// Which roadrunner executor a job targets. The executor decides the accepted subcommands, the
/// default environment and the shape of a valid job; `CARETAKER_RUNNER_EXECUTOR` selects it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RemoteExecutor {
    /// The container executor (`oci`), the default.
    #[default]
    Oci,
    /// The Firecracker microVM executor (`microvm`).
    Microvm,
}

impl RemoteExecutor {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oci => "oci",
            Self::Microvm => "microvm",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "oci" => Some(Self::Oci),
            "microvm" => Some(Self::Microvm),
            _ => None,
        }
    }

    /// The cargo subcommands this executor can run.
    #[must_use]
    pub fn subcommands(self) -> &'static [&'static str] {
        match self {
            Self::Oci => &OCI_SUBCOMMANDS,
            Self::Microvm => &MICROVM_SUBCOMMANDS,
        }
    }

    /// Whether `args` (a cargo argument string) names a subcommand this executor runs.
    #[must_use]
    pub fn supports_cargo(self, args: &str) -> bool {
        args.split_whitespace()
            .next()
            .is_some_and(|s| self.subcommands().contains(&s))
    }
}

/// The margin the client waits past the job's own timeout, so a job that times out on the runner is
/// reported as `TimedOut` instead of becoming a client-side transport timeout.
const CLIENT_WAIT_MARGIN: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("`cargo {0}` is not run remotely by this executor")]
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
    executor: RemoteExecutor,
    image: String,
    repo_url: String,
    network: NetworkPolicy,
    env: Vec<(String, String)>,
    wait: Duration,
}

impl std::fmt::Debug for RemoteRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteRunner")
            .field("executor", &self.executor)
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
            executor: RemoteExecutor::Oci,
            image: image.into(),
            repo_url: repo_url.into(),
            network: NetworkPolicy::None,
            env: vec![("CARGO_TERM_COLOR".to_owned(), "never".to_owned())],
            wait: Duration::from_secs(900),
        }
    }

    /// Target the given executor (default [`RemoteExecutor::Oci`]).
    #[must_use]
    pub fn with_executor(mut self, executor: RemoteExecutor) -> Self {
        self.executor = executor;
        self
    }

    #[must_use]
    pub fn executor(&self) -> RemoteExecutor {
        self.executor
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
        if !self.executor.subcommands().contains(&sub) {
            return Err(RunnerError::UnsupportedCommand(args.to_owned()));
        }
        let mut command = vec!["cargo".to_owned()];
        command.extend(argv);
        let source = SourceSpec {
            repo_url: self.repo_url.clone(),
            commit: commit.as_str().to_owned(),
            subdir: String::new(),
        };
        if self.executor == RemoteExecutor::Microvm {
            validate_microvm(&self.image, &self.network, &source, &command)?;
        }
        let spec = JobSpec {
            job_id: JobId::new(),
            executor: self.executor.as_str().to_owned(),
            image: self.image.clone(),
            command,
            // A microVM job carries no default env: every `CARGO*`/`RUST*` variable is part of
            // cargo-reapi's action key, so a default would split the shared cache.
            env: match self.executor {
                RemoteExecutor::Oci => self.env.clone(),
                RemoteExecutor::Microvm => Vec::new(),
            },
            workdir: None,
            trust_class: TrustClass::Trusted,
            network: self.network.clone(),
            resources: ResourceLimits::default(),
            timeout_secs: Some(self.wait.as_secs()),
            source: Some(source),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Submit `cargo <args>` at `commit` and wait for the verdict. The client waits
    /// [`CLIENT_WAIT_MARGIN`] longer than the job's timeout.
    #[tracing::instrument(skip(self), err)]
    pub async fn run_cargo(&self, args: &str, commit: &GitSha) -> Result<RemoteOutcome, RunnerError> {
        let spec = self.job_for_cargo(args, commit)?;
        self.port.submit(&spec).await?;
        let result = self
            .port
            .await_result(spec.job_id, self.wait.saturating_add(CLIENT_WAIT_MARGIN))
            .await?;
        Ok(RemoteOutcome::from_result(&result))
    }
}

/// An image name is a single path component of `[A-Za-z0-9._-]`, mirroring roadrunner's
/// `executor-microvm` check, so it can never escape the images directory.
fn is_safe_image_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The microvm half of roadrunner's `validate_spec`, checked locally before submit so a
/// misconfigured opt-in fails here with a reason instead of on the runner. The `LORE_MICROVM_SOURCES`
/// mapping of `source.repo_url` is a runner-host setting and cannot be checked from here.
fn validate_microvm(
    image: &str,
    network: &NetworkPolicy,
    source: &SourceSpec,
    command: &[String],
) -> Result<(), RunnerError> {
    if !is_safe_image_name(image) {
        return Err(RunnerError::Config(format!(
            "microvm image must be a plain image name ([A-Za-z0-9._-], at most 64 bytes), got {image:?}"
        )));
    }
    if *network != NetworkPolicy::None {
        return Err(RunnerError::Config(
            "microvm jobs get no network device: a registry or with_network is refused".to_owned(),
        ));
    }
    if !source.subdir.is_empty() {
        return Err(RunnerError::Config(
            "microvm jobs do not support a source subdir".to_owned(),
        ));
    }
    if command.first().map(String::as_str) != Some("cargo") || command.len() < 2 {
        return Err(RunnerError::Config(
            "a microvm job runs `cargo <args>`".to_owned(),
        ));
    }
    for arg in &command[1..] {
        if arg.is_empty() || !arg.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(RunnerError::Config(format!(
                "cargo argument {arg:?} must be a non-empty printable word without spaces"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use runner_protocol::LeaseId;
    use std::sync::Mutex;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    struct Fake {
        outcome: JobOutcome,
        submitted: Mutex<Vec<JobSpec>>,
        waits: Mutex<Vec<Duration>>,
    }

    #[async_trait]
    impl JobPort for Fake {
        async fn submit(&self, spec: &JobSpec) -> Result<(), RunnerError> {
            self.submitted.lock().unwrap().push(spec.clone());
            Ok(())
        }
        async fn await_result(&self, job: JobId, timeout: Duration) -> Result<JobResult, RunnerError> {
            self.waits.lock().unwrap().push(timeout);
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

    fn runner_for(executor: RemoteExecutor, image: &str, outcome: JobOutcome) -> (RemoteRunner, Arc<Fake>) {
        let fake = Arc::new(Fake {
            outcome,
            submitted: Mutex::new(Vec::new()),
            waits: Mutex::new(Vec::new()),
        });
        (
            RemoteRunner::new(fake.clone(), image, "https://github.com/webfold-ai/caretaker")
                .with_executor(executor),
            fake,
        )
    }

    fn runner(outcome: JobOutcome) -> (RemoteRunner, Arc<Fake>) {
        runner_for(RemoteExecutor::Oci, "rust:1.89", outcome)
    }

    fn microvm(outcome: JobOutcome) -> (RemoteRunner, Arc<Fake>) {
        runner_for(RemoteExecutor::Microvm, "m1-8g", outcome)
    }

    fn sha() -> GitSha {
        GitSha::new(SHA.to_owned())
    }

    fn cmd(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    #[tokio::test]
    async fn job_is_trusted_no_network_and_pinned_to_the_commit() {
        let (r, fake) = runner(JobOutcome::Succeeded);
        let out = r.run_cargo("check --workspace", &sha()).await.unwrap();
        assert!(out.passed);
        let sent = fake.submitted.lock().unwrap();
        let job = &sent[0];
        assert_eq!(job.executor, "oci");
        assert_eq!(job.trust_class, TrustClass::Trusted);
        assert_eq!(job.network, NetworkPolicy::None);
        assert_eq!(job.command, ["cargo", "check", "--workspace"]);
        assert_eq!(job.source.as_ref().unwrap().commit, SHA);
    }

    /// Acceptance 1: the microvm job shape, with no default env and a client wait past the
    /// job timeout.
    #[tokio::test]
    async fn microvm_job_has_the_executor_shape_no_env_and_a_longer_client_wait() {
        let (r, fake) = microvm(JobOutcome::Succeeded);
        let out = r.run_cargo("check --locked", &sha()).await.unwrap();
        assert!(out.passed);
        let sent = fake.submitted.lock().unwrap();
        let job = &sent[0];
        assert_eq!(job.executor, "microvm");
        assert!(job.env.is_empty(), "microvm env must be empty: {:?}", job.env);
        assert_eq!(job.network, NetworkPolicy::None);
        assert_eq!(job.source.as_ref().unwrap().subdir, "");
        assert_eq!(job.timeout_secs, Some(900));
        let waits = fake.waits.lock().unwrap();
        assert_eq!(waits.len(), 1);
        assert!(
            waits[0] > Duration::from_secs(900),
            "client wait {:?} must exceed the job timeout",
            waits[0]
        );
    }

    /// Acceptance 2: the subcommand set is per executor.
    #[test]
    fn microvm_subcommands_are_check_test_build_and_oci_keeps_its_four() {
        let (m, _) = microvm(JobOutcome::Succeeded);
        for ok in ["check --locked", "test --workspace", "build --release"] {
            assert!(m.job_for_cargo(ok, &sha()).is_ok(), "microvm must accept {ok}");
        }
        for bad in ["fmt --all -- --check", "clippy --workspace"] {
            assert!(
                matches!(
                    m.job_for_cargo(bad, &sha()),
                    Err(RunnerError::UnsupportedCommand(_))
                ),
                "microvm must refuse {bad}"
            );
        }
        let (o, _) = runner(JobOutcome::Succeeded);
        for ok in ["fmt --all", "check", "test", "clippy"] {
            assert!(o.job_for_cargo(ok, &sha()).is_ok(), "oci must accept {ok}");
        }
        assert!(matches!(
            o.job_for_cargo("build", &sha()),
            Err(RunnerError::UnsupportedCommand(_))
        ));
    }

    /// Acceptance 3, mutation control for the image rule: each bad name is refused with a reason,
    /// and nothing reaches the port.
    #[test]
    fn microvm_refuses_images_that_are_not_a_plain_name() {
        for bad in [
            "rust:1.89",
            "rust/1.89",
            "",
            ".",
            "..",
            "has space",
            &"a".repeat(65),
        ] {
            let (r, fake) = runner_for(RemoteExecutor::Microvm, bad, JobOutcome::Succeeded);
            let e = r.job_for_cargo("check", &sha()).unwrap_err();
            assert!(matches!(e, RunnerError::Config(_)), "{bad:?}: {e}");
            assert!(e.to_string().contains("image"), "{bad:?}: {e}");
            assert!(fake.submitted.lock().unwrap().is_empty(), "{bad:?} was submitted");
        }
        // the same name is fine for oci: the rule is per executor
        let (o, _) = runner(JobOutcome::Succeeded);
        assert!(o.job_for_cargo("check", &sha()).is_ok());
    }

    /// Acceptance 3, mutation control for the no-NIC rule: a registry (or any network) is a
    /// configuration error for microvm, never a submitted job.
    #[test]
    fn microvm_refuses_a_network_policy() {
        let reg = Registry::new("freighter", "sparse+https://crates.example/index/").unwrap();
        let (r, fake) = microvm(JobOutcome::Succeeded);
        let e = r.with_registry(&reg).job_for_cargo("check", &sha()).unwrap_err();
        assert!(matches!(e, RunnerError::Config(_)), "{e}");
        assert!(e.to_string().contains("network"), "{e}");
        assert!(fake.submitted.lock().unwrap().is_empty());

        let (r, fake) = microvm(JobOutcome::Succeeded);
        let allow = NetworkPolicy::Allowlist {
            hosts: vec!["example.com".to_owned()],
        };
        let e = r.with_network(allow).job_for_cargo("check", &sha()).unwrap_err();
        assert!(matches!(e, RunnerError::Config(_)), "{e}");
        assert!(fake.submitted.lock().unwrap().is_empty());
    }

    /// Acceptance 3, mutation controls for the source and argument rules. `job_for_cargo` splits
    /// on whitespace, so a space-containing argument can never reach it; the helper is tested
    /// directly to keep that rule exercised.
    #[test]
    fn microvm_refuses_a_subdir_and_unprintable_arguments() {
        let source = SourceSpec {
            repo_url: "https://github.com/webfold-ai/caretaker".to_owned(),
            commit: SHA.to_owned(),
            subdir: "sub".to_owned(),
        };
        let e =
            validate_microvm("m1-8g", &NetworkPolicy::None, &source, &cmd(&["cargo", "check"])).unwrap_err();
        assert!(matches!(e, RunnerError::Config(_)), "{e}");
        assert!(e.to_string().contains("subdir"), "{e}");

        let source = SourceSpec {
            repo_url: "https://github.com/webfold-ai/caretaker".to_owned(),
            commit: SHA.to_owned(),
            subdir: String::new(),
        };
        for bad in [
            cmd(&["cargo"]),
            cmd(&["cargo", "check", ""]),
            cmd(&["cargo", "check", "a b"]),
            cmd(&["cargo", "check", "é"]),
            cmd(&["cargo", "check", "a\u{7f}"]),
        ] {
            let e = validate_microvm("m1-8g", &NetworkPolicy::None, &source, &bad).unwrap_err();
            assert!(matches!(e, RunnerError::Config(_)), "{bad:?}: {e}");
        }
        assert!(validate_microvm(
            "m1-8g",
            &NetworkPolicy::None,
            &source,
            &cmd(&["cargo", "check", "--locked"])
        )
        .is_ok());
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
            let out = r.run_cargo("test --workspace", &sha()).await.unwrap();
            assert!(!out.passed);
            assert_eq!(out.exit_code, code);
        }
    }

    #[test]
    fn a_registry_adds_its_index_and_an_allowlist_but_no_token() {
        let (r, _) = runner(JobOutcome::Succeeded);
        let reg = Registry::new("freighter", "sparse+https://crates.example/index/").unwrap();
        let job = r.with_registry(&reg).job_for_cargo("check", &sha()).unwrap();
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
        assert!(matches!(
            r.job_for_cargo("deny check", &sha()),
            Err(RunnerError::UnsupportedCommand(_))
        ));
        assert!(matches!(
            r.job_for_cargo("", &sha()),
            Err(RunnerError::UnsupportedCommand(_))
        ));
    }

    #[test]
    fn a_non_https_source_is_refused() {
        let fake = Arc::new(Fake {
            outcome: JobOutcome::Succeeded,
            submitted: Mutex::new(Vec::new()),
            waits: Mutex::new(Vec::new()),
        });
        let r = RemoteRunner::new(fake, "rust:1.89", "git@github.com:webfold-ai/caretaker.git");
        assert!(matches!(
            r.job_for_cargo("check", &sha()),
            Err(RunnerError::InvalidJob(_))
        ));
    }

    /// The local copy of roadrunner's `executor-microvm` `validate_spec` rules (the
    /// `LORE_MICROVM_SOURCES` mapping is a runner-host fact and is skipped).
    fn validate_like_roadrunner(job: &JobSpec) -> Result<(), String> {
        job.validate().map_err(|e| e.to_string())?;
        if job.executor != "microvm" {
            return Err(format!("executor must be microvm, got {:?}", job.executor));
        }
        if !is_safe_image_name(&job.image) {
            return Err(format!("bad image {:?}", job.image));
        }
        if job.network != NetworkPolicy::None {
            return Err("network must be None".to_owned());
        }
        let Some(src) = &job.source else {
            return Ok(());
        };
        if !src.subdir.is_empty() {
            return Err("subdir is not supported".to_owned());
        }
        if job.command.first().map(String::as_str) != Some("cargo") || job.command.len() < 2 {
            return Err("a source job runs `cargo <args>`".to_owned());
        }
        if job.command[1..]
            .iter()
            .any(|a| a.is_empty() || !a.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err("cargo arguments must be printable words".to_owned());
        }
        Ok(())
    }

    proptest! {
        /// Acceptance 5: every spec the microvm executor returns passes roadrunner's rules.
        #[test]
        fn every_microvm_spec_passes_roadrunner_validate_spec(rest in ".*") {
            let (r, _) = microvm(JobOutcome::Succeeded);
            let args = format!("check {rest}");
            if let Ok(spec) = r.job_for_cargo(&args, &sha()) {
                prop_assert_eq!(spec.executor.as_str(), "microvm");
                prop_assert_eq!(validate_like_roadrunner(&spec), Ok(()));
            }
        }

        /// The same for any subcommand: a job is only built when the executor accepts it.
        #[test]
        fn a_built_microvm_job_is_always_a_supported_subcommand(sub in "[a-zA-Z-]*", rest in ".*") {
            let (r, _) = microvm(JobOutcome::Succeeded);
            let args = format!("{sub} {rest}");
            if let Ok(spec) = r.job_for_cargo(&args, &sha()) {
                let sub = spec.command[1].as_str();
                prop_assert!(MICROVM_SUBCOMMANDS.contains(&sub), "{sub}");
                prop_assert_eq!(validate_like_roadrunner(&spec), Ok(()));
            }
        }
    }
}
