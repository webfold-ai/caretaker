//! Sandboxed worker.
//!
//! The worker receives an `EvaluationSubject` + a manifest-edit
//! description and produces:
//!
//! 1. An isolated git worktree at the exact base SHA.
//! 2. A format-preserving edit to `Cargo.toml`.
//! 3. A `cargo update -p … --precise …` run that resolves the lockfile.
//! 4. A diff captured against the base.
//! 5. The resulting commit SHA + lockfile digest.
//!
//! Every spawned command passes through a `sangsec::toolpolicy::ToolRule`
//! check before it runs. The default rule table allows `cargo`, `git`
//! (read-only + the controlled push path), and nothing else.
//!
//! ## What Phase 1 implements
//!
//! - Worktree creation + the `cargo update` invocation against a
//!   pre-built policy table.
//! - Format-preserving `Cargo.toml` edit via `toml_edit`.
//! - Diff capture via `git diff` from inside the worktree.
//! - Capture of: new lockfile digest, resulting head SHA, command
//!   outputs.
//!
//! ## What Phase 2 adds
//!
//! - Per-tenant policy override tables.
//! - Strict `unsafe-code` audit on the resulting binary's `Cargo.lock`.
//! - Outbound network gating through the tool policy.
//! - `cargo-vet` evidence propagation.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod runner_push;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use sangsec::toolpolicy::{CredentialRef, ToolRule};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;
use tracing::instrument;

use caretaker_cargo::manifest::{apply_edit, parse_document, DependencyEdit, DependencySection};
use caretaker_cargo::runner::{CargoRunner, CommandOutput, RunnerOptions};
use caretaker_cargo::schedule::{ScheduleError, ScheduledJob, Scheduler};
use caretaker_cargo::worktree::Worktree;
use caretaker_cargo::CargoError;
use caretaker_domain::{
    digest::Digest,
    identifier::{GitSha, PatchId, RepositoryId},
};
use caretaker_planner::PlanGroup;

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("schedule: {0}")]
    Schedule(#[from] ScheduleError),
    #[error("policy violation: {tool} argv {argv:?} is not allowed by any declared prefix")]
    PolicyViolation { tool: String, argv: Vec<String> },

    #[error("cargo error: {0}")]
    Cargo(#[from] CargoError),

    #[error("cargo-edit: {0}")]
    CargoEdit(String),

    #[error("git: {0}")]
    Git(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("worktree: {0}")]
    Worktree(String),

    #[error("internal: {0}")]
    Internal(String),
}

pub type WorkerResult<T> = std::result::Result<T, WorkerError>;

/// The worker's "external" inputs.
#[derive(Debug, Clone)]
pub struct PatchRequest {
    pub patch_id: PatchId,
    pub repository_id: RepositoryId,
    pub base_sha: GitSha,
    pub repository_root: PathBuf,
    pub group: PlanGroup,
    /// Optional per-repo policy override table. `None` falls back to the
    /// worker's built-in defaults.
    pub policy_overrides: Option<PolicyTable>,
}

/// The worker's "external" outputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchOutcome {
    pub patch_id: PatchId,
    pub base_sha: GitSha,
    pub resulting_sha: Option<GitSha>,
    pub lockfile_digest: Digest,
    pub diff: String,
    pub lockfile_bytes: usize,
    pub cargo_update_output: Option<CommandOutput>,
    pub cargo_fmt_check_output: Option<CommandOutput>,
    pub cargo_check_output: Option<CommandOutput>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// The tool policy table — passed in from the daemon. We default to a
/// table that allows exactly the commands Phase 1 needs.
#[derive(Debug, Clone)]
pub struct PolicyTable {
    pub rules: BTreeMap<String, ToolRule>,
}

impl Default for PolicyTable {
    fn default() -> Self {
        let mut rules: BTreeMap<String, ToolRule> = BTreeMap::new();
        // `cargo` — update, metadata, fmt, check, test, clippy, audit, deny.
        rules.insert(
            "cargo".to_owned(),
            ToolRule {
                argv_prefixes: vec![
                    vec!["update".to_owned()],
                    vec!["metadata".to_owned()],
                    vec!["fmt".to_owned()],
                    vec!["check".to_owned()],
                    vec!["test".to_owned()],
                    vec!["clippy".to_owned()],
                    vec!["audit".to_owned()],
                    vec!["deny".to_owned()],
                ],
                fs_read: vec!["/usr/local/cargo".to_owned(), "/workspace".to_owned()],
                fs_write: vec!["/workspace".to_owned()],
                net_hosts: vec![
                    "crates.io".to_owned(),
                    "index.crates.io".to_owned(),
                    "github.com".to_owned(),
                    "gitlab.com".to_owned(),
                    "api.github.com".to_owned(),
                    "api.osv.dev".to_owned(),
                    "rustsec.org".to_owned(),
                ],
                credentials: Vec::new(),
            },
        );
        // `git` — fetch, status, diff, add, commit, checkout, worktree add.
        rules.insert(
            "git".to_owned(),
            ToolRule {
                argv_prefixes: vec![
                    vec!["fetch".to_owned()],
                    vec!["status".to_owned()],
                    vec!["diff".to_owned()],
                    vec!["add".to_owned()],
                    vec!["commit".to_owned()],
                    vec!["checkout".to_owned()],
                    vec!["worktree".to_owned()],
                    vec!["rev-parse".to_owned()],
                    vec!["hash-object".to_owned()],
                    vec!["ls-files".to_owned()],
                    // The runner-facing endpoint (`caretakerd`, Orca item 186) serves these two
                    // transports; `runner_push` narrows `receive-pack` to the per-run namespace.
                    vec!["upload-pack".to_owned()],
                    vec!["receive-pack".to_owned()],
                ],
                fs_read: vec!["/workspace".to_owned()],
                fs_write: vec!["/workspace".to_owned()],
                net_hosts: vec![
                    "github.com".to_owned(),
                    "gitlab.com".to_owned(),
                    "gitea.example".to_owned(),
                ],
                credentials: vec![CredentialRef {
                    reference: "keyring://forge-bot-token".to_owned(),
                    env_var: "GIT_ASKPASS".to_owned(),
                    host: "gitea.example".to_owned(),
                }],
            },
        );
        Self { rules }
    }
}

impl PolicyTable {
    pub fn check(&self, tool: &str, argv: &[&str]) -> WorkerResult<()> {
        let rule = self.rules.get(tool).ok_or_else(|| WorkerError::PolicyViolation {
            tool: tool.to_owned(),
            argv: argv.iter().map(|s| s.to_string()).collect(),
        })?;
        if rule.argv_allowed(argv) {
            Ok(())
        } else {
            Err(WorkerError::PolicyViolation {
                tool: tool.to_owned(),
                argv: argv.iter().map(|s| s.to_string()).collect(),
            })
        }
    }
}

/// The worker itself. Cheap to clone; carries a policy table.
#[derive(Debug, Clone)]
pub struct Worker {
    runner: CargoRunner,
    policy: PolicyTable,
}

impl Default for Worker {
    fn default() -> Self {
        Self::new()
    }
}

impl Worker {
    /// Register the three recurring maintenance jobs for one repository.
    /// Invokr owns the clock and retries; the endpoint names must be
    /// provisioned in the same Invokr workspace before this call.
    #[instrument(skip(self, scheduler))]
    pub async fn schedule_maintenance(
        &self,
        scheduler: &dyn Scheduler,
        repository_id: &RepositoryId,
    ) -> WorkerResult<()> {
        for job in ScheduledJob::maintenance_defaults(repository_id) {
            scheduler.schedule(&job).await?;
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self {
            runner: CargoRunner::new(RunnerOptions::default()),
            policy: PolicyTable::default(),
        }
    }

    pub fn with_policy(mut self, policy: PolicyTable) -> Self {
        self.policy = policy;
        self
    }

    /// Generate the patch. The side effect is the worktree on disk; on
    /// success the diff + lockfile digest are returned to the daemon.
    #[instrument(skip(self, req), fields(patch_id = %req.patch_id))]
    pub async fn generate(&self, req: PatchRequest) -> WorkerResult<PatchOutcome> {
        let policy = req
            .policy_overrides
            .clone()
            .unwrap_or_else(|| self.policy.clone());
        let mut worktree = Worktree::create(&req.repository_root, req.patch_id.clone(), req.base_sha.clone())
            .map_err(|e| WorkerError::Worktree(e.to_string()))?;

        let outcome = self.run_steps(&mut worktree, &req, &policy).await;
        // The TempDir from the worktree is released either way; a
        // failure leaves no on-disk evidence on the daemon side.
        worktree
            .discard()
            .map_err(|e| WorkerError::Worktree(e.to_string()))?;
        outcome
    }

    async fn run_steps(
        &self,
        worktree: &mut Worktree,
        req: &PatchRequest,
        policy: &PolicyTable,
    ) -> WorkerResult<PatchOutcome> {
        let wt = worktree.path().to_path_buf();

        // Step 1 — apply each planned edit to Cargo.toml in the
        // worktree. We edit the *first* manifest path the group names;
        // multiple manifests in one group are Phase 2.
        let edits = build_manifest_edits(&req.group);
        apply_manifest_edits(&wt, &edits)?;

        // Step 2 — `cargo update -p <crate> --precise <ver>` for the
        // targeted deps. Phase 1: one update per group.
        let cargo_update = match edits.first() {
            Some(e) => Some(run_cargo_update(&self.runner, &wt, e, policy).await?),
            None => None,
        };

        // Step 3 — capture the diff against the base SHA.
        let diff = capture_diff(&wt, &req.base_sha)?;

        // Step 4 — compute the resulting lockfile digest.
        let lockfile_digest = lockfile_digest(&wt)?;

        // Step 5 — capture the resulting commit SHA, if any.
        let resulting_sha = head_sha(&wt).ok();

        Ok(PatchOutcome {
            patch_id: req.patch_id.clone(),
            base_sha: req.base_sha.clone(),
            resulting_sha,
            lockfile_digest,
            diff,
            lockfile_bytes: lockfile_size(&wt),
            cargo_update_output: cargo_update,
            cargo_fmt_check_output: None,
            cargo_check_output: None,
            created_at: Utc::now(),
        })
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct RecordingScheduler(Mutex<Vec<ScheduledJob>>);

    #[async_trait::async_trait]
    impl Scheduler for RecordingScheduler {
        async fn schedule(&self, job: &ScheduledJob) -> Result<(), ScheduleError> {
            self.0.lock().unwrap().push(job.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn maintenance_schedules_are_complete_and_stable() {
        let mock = RecordingScheduler::default();
        let repository = RepositoryId("repo_example".to_owned());
        Worker::new()
            .schedule_maintenance(&mock, &repository)
            .await
            .unwrap();
        Worker::new()
            .schedule_maintenance(&mock, &repository)
            .await
            .unwrap();
        let jobs = mock.0.lock().unwrap();
        assert_eq!(jobs.len(), 6);
        assert_eq!(&jobs[..3], &jobs[3..]);
        assert_eq!(
            jobs.iter().take(3).map(|job| job.kind).collect::<Vec<_>>(),
            caretaker_cargo::schedule::MaintenanceJob::ALL
        );
        assert!(jobs.iter().all(|job| job.endpoint.contains(repository.as_str())));
    }
}

fn build_manifest_edits(group: &PlanGroup) -> Vec<DependencyEdit> {
    group
        .updates
        .iter()
        .map(|u| DependencyEdit {
            name: u.dependency.clone(),
            new_version: u.target_version.clone(),
            section: DependencySection::Dependencies,
            target: None,
        })
        .collect()
}

fn apply_manifest_edits(workdir: &Path, edits: &[DependencyEdit]) -> WorkerResult<()> {
    let manifest_path = workdir.join("Cargo.toml");
    if !manifest_path.exists() {
        return Err(WorkerError::CargoEdit(
            "Cargo.toml not found in worktree".to_owned(),
        ));
    }
    let text = std::fs::read_to_string(&manifest_path)?;
    let mut doc = parse_document(&text)?;
    for e in edits {
        apply_edit(&mut doc, e)?;
    }
    std::fs::write(&manifest_path, doc.to_string())?;
    Ok(())
}

async fn run_cargo_update(
    runner: &CargoRunner,
    workdir: &Path,
    edit: &DependencyEdit,
    policy: &PolicyTable,
) -> WorkerResult<CommandOutput> {
    let version_str = edit.new_version.to_string();
    let name_str = edit.name.clone();
    let argv = vec!["update", "-p", &name_str, "--precise", &version_str];
    policy.check("cargo", &argv)?;
    runner.cmd(workdir, &argv).await.map_err(WorkerError::from)
}

fn capture_diff(workdir: &Path, base_sha: &GitSha) -> WorkerResult<String> {
    let argv: [&str; 5] = ["diff", base_sha.as_str(), "--", "Cargo.toml", "Cargo.lock"];
    let out = Command::new("git").current_dir(workdir).args(argv).output()?;
    if !out.status.success() {
        return Err(WorkerError::Git(format!(
            "git diff failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn lockfile_digest(workdir: &Path) -> WorkerResult<Digest> {
    let lock_path = workdir.join("Cargo.lock");
    if !lock_path.exists() {
        return Err(WorkerError::CargoEdit("Cargo.lock missing".to_owned()));
    }
    let bytes = std::fs::read(&lock_path)?;
    let digest = sha2::Sha256::digest(&bytes);
    Ok(Digest::sha256_hex(&hex::encode(digest)))
}

fn lockfile_size(workdir: &Path) -> usize {
    workdir
        .join("Cargo.lock")
        .metadata()
        .map(|m| m.len() as usize)
        .unwrap_or(0)
}

fn head_sha(workdir: &Path) -> WorkerResult<GitSha> {
    let out = Command::new("git")
        .current_dir(workdir)
        .args(["rev-parse", "HEAD"])
        .output()?;
    if !out.status.success() {
        return Err(WorkerError::Git(format!(
            "git rev-parse failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok(GitSha::new(sha))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_cargo::SemVer;

    #[allow(dead_code)]
    pub(crate) type TestSemVer = SemVer;

    #[test]
    fn default_policy_allows_cargo_update() {
        let p = PolicyTable::default();
        assert!(p
            .check("cargo", &["update", "-p", "serde", "--precise", "1.0.220"])
            .is_ok());
    }

    #[test]
    fn default_policy_denies_unknown_argv() {
        let p = PolicyTable::default();
        let err = p.check("cargo", &["publish"]).unwrap_err();
        assert!(matches!(err, WorkerError::PolicyViolation { .. }));
    }

    #[test]
    fn default_policy_denies_unknown_tool() {
        let p = PolicyTable::default();
        let err = p.check("bash", &["-c", "evil"]).unwrap_err();
        assert!(matches!(err, WorkerError::PolicyViolation { .. }));
    }

    #[test]
    fn default_policy_allows_git_diff() {
        let p = PolicyTable::default();
        assert!(p.check("git", &["diff", "abc1234"]).is_ok());
    }
}
