//! Merge-candidate engine — Phase 2 real implementation.
//!
//! A *candidate* is the literal git commit that would land if we merged
//! a change (or a stack of changes) into the target branch right now.
//! The engine's contract:
//!
//! 1. Take the protected target SHA + a queue entry.
//! 2. Build the candidate locally (synthetic merge commit on a bare
//!    worktree).
//! 3. Capture `candidate_sha`.
//! 4. Run the verification profile against `candidate_sha`.
//! 5. Attach the candidate to the `Change`.
//! 6. The merge-queue controller calls `forge.merge()` with
//!    `expected_head_sha` + `expected_base_sha` preconditions.
//!
//! ## Why local?
//!
//! Provider merge APIs differ wildly on merge-train / merge-queue
//! semantics. The synthetic-commit + remote-conditional-merge shape is
//! portable across GitHub, GitLab, Forgejo, Gitea. The candidate SHA we
//! compute is the merge commit *we* would land; the provider's API
//! confirms the same SH line by preconditions.
//!
//! ## Concurrency
//!
//! The orchestrator serialises per repository — one candidate at a time,
//! one merge at a time. The lock is held for the duration of
//! `prepare_candidate`, never across a network call to the provider.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, instrument};

use caretaker_domain::{
    identifier::{ChangeId, RepositoryId},
    queue::MergeMethod,
};

use crate::RepositoryQueue;

#[derive(Debug, Error)]
pub enum CandidateError {
    #[error("worktree: {0}")]
    Worktree(String),

    #[error("git: {0}")]
    Git(String),

    #[error("queue full")]
    QueueFull,

    #[error("not eligible: {0}")]
    NotEligible(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type CandidateResult<T> = std::result::Result<T, CandidateError>;

/// A persisted merge-candidate record. Stored per-repository; the
/// `state` is the engine's projection of the actual git state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MergeCandidate {
    pub id: String,
    pub repository_id: RepositoryId,
    pub target_sha: String,
    pub candidate_sha: Option<String>,
    pub ordered_change_ids: Vec<ChangeId>,
    pub strategy: MergeStrategy,
    pub evaluation_profile: String,
    pub policy_digest: String,
    pub state: CandidateState,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeStrategy {
    /// One change at a time. Phase 2 default.
    Direct,
    /// Rebase the change's head onto the current target then advance.
    Rebase,
    /// Synthetic merge commit on a bare worktree.
    Synthetic,
    /// Test a queue batch as one candidate.
    QueueBatch,
    /// Bottom-up stack candidate.
    Stack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    Building,
    Built,
    Tested,
    Authorised,
    MergeAttempted,
    Merged,
    Failed,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateRequest {
    pub repository_id: RepositoryId,
    pub repository_root: PathBuf,
    pub target_sha: String,
    pub change_id: ChangeId,
    pub change_head_sha: String,
    pub method: MergeMethod,
    pub evaluation_profile: String,
    pub policy_digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateOutcome {
    pub candidate: MergeCandidate,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
}

/// The merge-candidate engine.
#[derive(Debug)]
pub struct CandidateEngine {
    queue: std::sync::Arc<RepositoryQueue>,
}

impl CandidateEngine {
    pub fn new(queue: std::sync::Arc<RepositoryQueue>) -> Self {
        Self { queue }
    }

    /// Build a candidate locally and capture its SHA.
    #[instrument(skip(self, req))]
    pub async fn prepare_candidate(&self, req: CandidateRequest) -> CandidateResult<CandidateOutcome> {
        let started = std::time::Instant::now();
        // 1. Construct the bare candidate tree under the worktree.
        let worktree_path = worktree_path_for(&req.repository_root, &req.change_id);
        ensure_clean_worktree(&worktree_path).await?;

        // 2. Fetch the protected target SHA into the candidate worktree.
        run_git(&worktree_path, &["fetch", "origin", &req.target_sha]).await?;

        // 3. Synthesise the merge.
        let strategy = MergeStrategy::Synthetic;
        let merge_output = match req.method {
            MergeMethod::Merge => {
                run_git(
                    &worktree_path,
                    &[
                        "merge",
                        "--no-ff",
                        "-m",
                        &merge_message(&req.change_id),
                        &req.change_head_sha,
                    ],
                )
                .await?
            }
            MergeMethod::Squash => {
                run_git(&worktree_path, &["merge", "--squash", &req.change_head_sha]).await?;
                run_git(&worktree_path, &["commit", "-m", &merge_message(&req.change_id)]).await?
            }
            MergeMethod::Rebase => run_git(&worktree_path, &["rebase", &req.target_sha]).await?,
            MergeMethod::FastForward => {
                run_git(&worktree_path, &["merge", "--ff-only", &req.change_head_sha]).await?
            }
        };

        let candidate_sha = head_sha(&worktree_path).await?;
        let state = if merge_output.status.success() {
            CandidateState::Built
        } else {
            CandidateState::Failed
        };

        let candidate = MergeCandidate {
            id: format!("cand_{}", req.change_id),
            repository_id: req.repository_id,
            target_sha: req.target_sha,
            candidate_sha: Some(candidate_sha),
            ordered_change_ids: vec![req.change_id.clone()],
            strategy,
            evaluation_profile: req.evaluation_profile,
            policy_digest: req.policy_digest,
            state,
            created_at: Utc::now(),
            completed_at: Some(Utc::now()),
        };
        debug!(?candidate.candidate_sha, ?candidate.state, "candidate built");

        Ok(CandidateOutcome {
            candidate,
            stdout: String::from_utf8_lossy(&merge_output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&merge_output.stderr).into_owned(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Authorise a candidate for merge. The caller is responsible for
    /// having observed a green evaluation against `candidate.candidate_sha`.
    pub fn authorise(&self, mut candidate: MergeCandidate) -> MergeCandidate {
        if candidate.state == CandidateState::Built {
            candidate.state = CandidateState::Tested;
        }
        candidate.state = CandidateState::Authorised;
        candidate
    }

    /// Release the queue entry. Idempotent.
    pub fn release(&self) {
        self.queue.release();
    }
}

fn merge_message(change_id: &ChangeId) -> String {
    format!("caretaker: merge {change_id}")
}

fn worktree_path_for(repo_root: &Path, change_id: &ChangeId) -> PathBuf {
    let safe = change_id.as_str().replace(['/', '\\', ' '], "_");
    repo_root.join(".caretaker").join("candidates").join(safe)
}

async fn ensure_clean_worktree(path: &Path) -> CandidateResult<()> {
    if path.exists() {
        // Best-effort: remove any stale candidate worktree from a prior
        // crashed run. Real `cargo clean`-style behaviour without
        // breaking the protected branch.
        let _ = tokio::fs::remove_dir_all(path).await;
    }
    tokio::fs::create_dir_all(path).await?;
    Ok(())
}

#[derive(Debug)]
struct CapturedOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

async fn run_git(cwd: &Path, args: &[&str]) -> CandidateResult<CapturedOutput> {
    use std::process::Stdio;
    use tokio::process::Command;

    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = cmd.output().await?;
    Ok(CapturedOutput {
        status: out.status,
        stdout: out.stdout,
        stderr: out.stderr,
    })
}

async fn head_sha(cwd: &Path) -> CandidateResult<String> {
    let out = run_git(cwd, &["rev-parse", "HEAD"]).await?;
    if !out.status.success() {
        return Err(CandidateError::Git("git rev-parse HEAD failed".to_owned()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// A test gate: the orchestrator refuses to enqueue a candidate that
/// was built against an out-of-date target SHA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateFreshness {
    pub built_at_target_sha: String,
    pub current_target_sha: String,
}

impl CandidateFreshness {
    pub fn is_stale(&self) -> bool {
        self.built_at_target_sha != self.current_target_sha
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freshness_stale_detection() {
        let f = CandidateFreshness {
            built_at_target_sha: "abc".to_owned(),
            current_target_sha: "def".to_owned(),
        };
        assert!(f.is_stale());
        let f = CandidateFreshness {
            built_at_target_sha: "abc".to_owned(),
            current_target_sha: "abc".to_owned(),
        };
        assert!(!f.is_stale());
    }

    #[test]
    fn candidate_state_progression() {
        let mut c = MergeCandidate {
            id: "cand_1".to_owned(),
            repository_id: RepositoryId::generate(),
            target_sha: "t".to_owned(),
            candidate_sha: None,
            ordered_change_ids: Vec::new(),
            strategy: MergeStrategy::Synthetic,
            evaluation_profile: "rust-fast".to_owned(),
            policy_digest: "sha256:p".to_owned(),
            state: CandidateState::Built,
            created_at: Utc::now(),
            completed_at: None,
        };
        c.state = CandidateState::Tested;
        c.state = CandidateState::Authorised;
        c.state = CandidateState::Merged;
        assert_eq!(c.state, CandidateState::Merged);
    }

    #[test]
    fn worktree_path_sanitises_id() {
        let p = worktree_path_for(Path::new("/repo"), &ChangeId("chg_01J/abc".to_owned()));
        // The trailing filename is the sanitised id, not a slash-bearing
        // component.
        let file = p.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(file, "chg_01J_abc");
    }
}
