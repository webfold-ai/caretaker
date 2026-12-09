//! `executor-box-slot` — run a trusted gate on the build box through caretaker's `cargo-slot`.
//!
//! `executor-oci` cannot host a Rust build: the container root and the pinned source are
//! read-only and the only writable path is a 64 MiB `/tmp` tmpfs. So the gate does not build
//! inside the container. This executor is the box half: the control plane (intake) has already
//! authenticated the delivery, checked the PR out at its pinned sha and decided trust; the
//! runner on the box checks the source out again at that same sha and runs
//! `cargo-slot <args>` against a per-job target directory, streaming the log back.
//!
//! `cargo-slot` (`caretaker-gates/src/bin/cargo-slot.rs`) is the box's single cargo lane: it
//! gates on disk/memory/swap, takes `/var/tmp/ufp-cargo.lock`, and runs cargo under
//! `systemd-run --user --scope` with a memory ceiling, a CPU weight and a timeout. This
//! executor adds no second resource policy; it only chooses the target directory.
//!
//! ## Trust
//!
//! Only [`TrustClass::Trusted`] jobs run here. A fork PR is refused, because this executes on
//! the host as the runner user with the host's filesystem visible; a build script is arbitrary
//! code, so "trusted" is the whole boundary. A job's command must begin with `cargo-slot`; the
//! executor never runs an arbitrary binary.

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use runner_core::executor::{EventSink, Executor, ExecutorError, PreparedJob};
use runner_core::process::{run_streaming, Exit};
use runner_core::source::checkout_to_tempdir;
use runner_protocol::{JobLease, JobOutcome, JobResult, TrustClass};

/// Where the gate runs and how much room it may use.
#[derive(Debug, Clone)]
pub struct BoxSlotConfig {
    /// The `cargo-slot` binary (or its name on `PATH`).
    pub cargo_slot: PathBuf,
    /// Root of per-job target directories: `ci-<repo>-<sha>` under it.
    pub target_root: PathBuf,
    /// Wall-clock ceiling for the whole gate. `cargo-slot` itself also caps at 5400 s.
    pub timeout: Duration,
}

impl Default for BoxSlotConfig {
    fn default() -> Self {
        Self {
            cargo_slot: PathBuf::from("cargo-slot"),
            target_root: PathBuf::from("/factory/.target"),
            timeout: Duration::from_secs(5400),
        }
    }
}

impl BoxSlotConfig {
    #[must_use]
    pub fn from_env() -> Self {
        let d = Self::default();
        Self {
            cargo_slot: std::env::var_os("BOX_SLOT_CARGO_SLOT")
                .map(PathBuf::from)
                .unwrap_or(d.cargo_slot),
            target_root: std::env::var_os("BOX_SLOT_TARGET_ROOT")
                .map(PathBuf::from)
                .unwrap_or(d.target_root),
            timeout: std::env::var("BOX_SLOT_TIMEOUT_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .map_or(d.timeout, Duration::from_secs),
        }
    }

    /// `true` when the configured `cargo-slot` can be found: only then should the runner
    /// advertise the `box-slot` executor.
    #[must_use]
    pub fn available(&self) -> bool {
        resolve(&self.cargo_slot).is_some()
    }
}

/// Resolve a program name against `PATH`, or check an absolute path.
fn resolve(program: &Path) -> Option<PathBuf> {
    if program.is_absolute() {
        return program.is_file().then(|| program.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

/// A repo URL's last segment without `.git`, reduced to `[A-Za-z0-9._-]`, for a directory name.
fn repo_name(repo_url: &str) -> String {
    let last = repo_url
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("repo")
        .trim_end_matches(".git");
    let name: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if name.is_empty() {
        "repo".to_string()
    } else {
        name
    }
}

/// The per-job target directory: `<root>/ci-<repo>-<sha>`.
#[must_use]
pub fn target_dir(root: &Path, repo_url: &str, commit: &str) -> PathBuf {
    root.join(format!("ci-{}-{commit}", repo_name(repo_url)))
}

fn outcome(exit: Exit) -> JobOutcome {
    if exit.timed_out {
        return JobOutcome::TimedOut;
    }
    match exit.code {
        Some(code) => JobOutcome::from_exit_code(code),
        None => JobOutcome::Aborted {
            reason: "cargo-slot was killed by a signal".to_string(),
        },
    }
}

struct SlotState {
    checkout: tempfile::TempDir,
    target: PathBuf,
}

pub struct BoxSlotExecutor {
    cfg: BoxSlotConfig,
}

impl BoxSlotExecutor {
    #[must_use]
    pub fn new(cfg: BoxSlotConfig) -> Self {
        Self { cfg }
    }

    /// Everything checked before any checkout: trust, a pinned source, and the command shape.
    fn validate<'a>(
        &self,
        lease: &'a JobLease,
    ) -> Result<&'a runner_protocol::SourceSpec, ExecutorError> {
        if lease.job.trust_class != TrustClass::Trusted {
            return Err(ExecutorError::InvalidSpec(
                "box-slot runs only trusted jobs; a fork PR has no box lane".to_string(),
            ));
        }
        let source = lease.job.source.as_ref().ok_or_else(|| {
            ExecutorError::InvalidSpec("box-slot needs a source pinned to a commit".to_string())
        })?;
        self.cargo_args(lease)?;
        Ok(source)
    }

    /// The cargo arguments a job may run: the command must begin with `cargo-slot`, and a
    /// `--target-dir`/`--manifest-path` may not redirect it out of the job's own checkout.
    fn cargo_args(&self, lease: &JobLease) -> Result<Vec<String>, ExecutorError> {
        let command = &lease.job.command;
        let Some(first) = command.first() else {
            return Err(ExecutorError::InvalidSpec(
                "box-slot needs a command beginning with cargo-slot".to_string(),
            ));
        };
        let expected = self
            .cfg
            .cargo_slot
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cargo-slot");
        if first != expected && first != "cargo-slot" {
            return Err(ExecutorError::InvalidSpec(format!(
                "box-slot runs cargo-slot only, not {first:?}"
            )));
        }
        for arg in &command[1..] {
            if arg == "--target-dir" || arg == "--manifest-path" || arg.starts_with("--target-dir=")
            {
                return Err(ExecutorError::InvalidSpec(format!(
                    "box-slot owns the target and the manifest; {arg:?} is refused"
                )));
            }
        }
        Ok(command[1..].to_vec())
    }
}

#[async_trait]
impl Executor for BoxSlotExecutor {
    fn kind(&self) -> &'static str {
        "box-slot"
    }

    async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
        let source = self.validate(lease)?;
        let checkout = checkout_to_tempdir(source, false).await.map_err(|e| {
            ExecutorError::PrepareFailed(format!("checkout {}: {e}", source.commit))
        })?;
        let target = target_dir(&self.cfg.target_root, &source.repo_url, &source.commit);
        tokio::fs::create_dir_all(&target).await.map_err(|e| {
            ExecutorError::PrepareFailed(format!("create {}: {e}", target.display()))
        })?;
        Ok(PreparedJob::new(
            lease.clone(),
            SlotState { checkout, target },
        ))
    }

    async fn run(
        &self,
        prepared: &PreparedJob,
        events: &dyn EventSink,
    ) -> Result<JobResult, ExecutorError> {
        let lease = &prepared.lease;
        let state = prepared.state::<SlotState>();
        let args = self.cargo_args(lease)?;
        let mut cmd = tokio::process::Command::new(&self.cfg.cargo_slot);
        cmd.args(&args)
            .current_dir(state.checkout.path())
            .env("CARGO_TARGET_DIR", &state.target)
            .env("CARGO_TERM_COLOR", "always");
        let started_at = Utc::now();
        let exit = run_streaming(cmd, events, Some(self.cfg.timeout))
            .await
            .map_err(|e| ExecutorError::RunFailed(format!("cargo-slot: {e}")))?;
        Ok(JobResult {
            job_id: lease.job.job_id,
            lease_id: lease.lease_id,
            outcome: outcome(exit),
            started_at,
            finished_at: Utc::now(),
            output: None,
        })
    }

    async fn cleanup(&self, prepared: PreparedJob) -> Result<(), ExecutorError> {
        // Dropping `SlotState` deletes the checkout. The target directory is a cache and stays.
        let state = prepared.state::<SlotState>();
        if !state.target.exists() {
            return Err(ExecutorError::CleanupFailed(format!(
                "target {} disappeared",
                state.target.display()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use runner_core::testing::test_lease;
    use runner_protocol::SourceSpec;

    use super::*;

    fn executor() -> BoxSlotExecutor {
        BoxSlotExecutor::new(BoxSlotConfig::default())
    }

    fn lease(command: &[&str]) -> JobLease {
        let mut lease = test_lease("box-slot");
        lease.job.command = command.iter().map(|s| (*s).to_string()).collect();
        lease.job.source = Some(SourceSpec {
            repo_url: "https://github.com/webfold-ai/iotadb.git".to_string(),
            commit: "a".repeat(40),
            subdir: String::new(),
        });
        lease
    }

    #[test]
    fn a_target_is_per_repo_and_sha() {
        let t = target_dir(
            Path::new("/factory/.target"),
            "https://github.com/webfold-ai/iotadb.git",
            "abc123",
        );
        assert_eq!(t, PathBuf::from("/factory/.target/ci-iotadb-abc123"));
    }

    #[test]
    fn a_fork_is_refused_before_anything_runs() {
        let mut l = lease(&["cargo-slot", "test"]);
        l.job.trust_class = TrustClass::Untrusted;
        assert!(executor()
            .validate(&l)
            .unwrap_err()
            .to_string()
            .contains("trusted"));
    }

    #[test]
    fn only_cargo_slot_is_run() {
        let e = executor();
        assert_eq!(
            e.cargo_args(&lease(&["cargo-slot", "test", "--locked", "-p", "iotadb"]))
                .unwrap(),
            vec!["test", "--locked", "-p", "iotadb"]
        );
        assert!(e.cargo_args(&lease(&["bash", "-lc", "id"])).is_err());
        assert!(e
            .cargo_args(&lease(&["cargo-slot", "test", "--target-dir", "/etc"]))
            .is_err());
    }

    #[test]
    fn a_job_without_a_source_is_refused() {
        let mut l = lease(&["cargo-slot", "test"]);
        l.job.source = None;
        assert!(executor()
            .validate(&l)
            .unwrap_err()
            .to_string()
            .contains("pinned"));
    }

    #[test]
    fn exit_codes_map_to_outcomes() {
        assert_eq!(
            outcome(Exit {
                code: Some(0),
                timed_out: false
            }),
            JobOutcome::Succeeded
        );
        assert_eq!(
            outcome(Exit {
                code: Some(101),
                timed_out: false
            }),
            JobOutcome::Failed { exit_code: 101 }
        );
        assert_eq!(
            outcome(Exit {
                code: None,
                timed_out: true
            }),
            JobOutcome::TimedOut
        );
    }
}
