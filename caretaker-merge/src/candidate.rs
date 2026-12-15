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
    identifier::{ChangeId, RepositoryId, TenantId},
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

    /// `repository_root` is not a git checkout at all.
    #[error("isolation refused: {0} is not a git repository")]
    NotARepository(PathBuf),

    /// `repository_root` is a subdirectory of a checkout (or otherwise not its top level), so
    /// git would resolve to a repository the caller did not point at.
    #[error("isolation refused: {root} is inside the checkout {toplevel}; pass the checkout's top level")]
    RepoRootNotToplevel { root: PathBuf, toplevel: PathBuf },

    /// The directory the candidate would be built in is, or sits inside, a checkout.
    #[error("isolation refused: candidate directory {dir} is inside the checkout {toplevel}")]
    CandidateDirInsideCheckout { dir: PathBuf, toplevel: PathBuf },

    /// No place outside every checkout could be named for the candidate.
    #[error("isolation refused: no candidates directory (set one, or set XDG_STATE_HOME or HOME)")]
    NoCandidatesDirectory,

    /// After creating the worktree, git did not report what an isolated one must report.
    #[error("isolation not proven: {0}")]
    IsolationNotProven(String),
}

pub type CandidateResult<T> = std::result::Result<T, CandidateError>;

/// Errors that can surface from `CandidateEngine::authorise` /
/// `authorise_merge`. The `Denied` variant carries enough context to
/// tell the operator *which principal* was refused and *why* — the
/// tier-0 deny-list reason, the static-allowlist reason, or the
/// deny-all sentinel's blanket refusal.
#[derive(Debug, Error)]
pub enum MergeAuthoriseError {
    #[error("merge denied for {principal}: {reason}")]
    Denied { principal: String, reason: String },

    #[error("authorizer internal: {0}")]
    Authorizer(String),

    #[error("no change id on candidate: {0}")]
    NoChangeId(String),
}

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
    /// The isolated git worktree the candidate was built in. It is outside every checkout.
    pub worktree: PathBuf,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
}

/// The merge-candidate engine.
pub struct CandidateEngine {
    queue: std::sync::Arc<RepositoryQueue>,
    authorizer: std::sync::Arc<dyn caretaker_domain::authorize::Authorizer>,
    /// Where candidate worktrees are made. `None` means [`default_candidates_root`].
    candidates_root: Option<PathBuf>,
}

impl std::fmt::Debug for CandidateEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CandidateEngine")
            .field("queue", &self.queue)
            .field("authorizer_policy_digest", &self.authorizer.policy_digest())
            .finish_non_exhaustive()
    }
}

impl CandidateEngine {
    pub fn new(queue: std::sync::Arc<RepositoryQueue>) -> Self {
        // Deny-by-default until a real authorizer is injected. The
        // `with_authorizer` constructor is what production wiring uses;
        // this default keeps the unit tests honest (every test that calls
        // authorise() will fail unless it wires an authorizer).
        Self {
            queue,
            authorizer: std::sync::Arc::new(caretaker_domain::authorize::DenyAllAuthorizer::new()),
            candidates_root: None,
        }
    }

    /// Inject an `Authorizer`. Production wiring passes the loaded
    /// `CedarStubAuthorizer` (Phase 1) or compiled Cedar engine (Phase 3).
    pub fn with_authorizer(
        queue: std::sync::Arc<RepositoryQueue>,
        authorizer: std::sync::Arc<dyn caretaker_domain::authorize::Authorizer>,
    ) -> Self {
        Self {
            queue,
            authorizer,
            candidates_root: None,
        }
    }

    /// Build candidates under `root` instead of the default state directory. `root` must be
    /// outside every checkout: `prepare_candidate` refuses otherwise.
    #[must_use]
    pub fn with_candidates_root(mut self, root: PathBuf) -> Self {
        self.candidates_root = Some(root);
        self
    }

    /// The active authorizer (for tests + future telemetry).
    pub fn authorizer(&self) -> &dyn caretaker_domain::authorize::Authorizer {
        self.authorizer.as_ref()
    }

    /// Build a candidate in an isolated git worktree and capture its SHA.
    ///
    /// Isolation is structural, not a flag:
    ///
    /// 1. `repository_root` must be the top level of a git checkout ([`CandidateError::NotARepository`],
    ///    [`CandidateError::RepoRootNotToplevel`]).
    /// 2. The candidate is made by `git worktree add --detach` into a directory under the candidates
    ///    root, which must be outside every checkout ([`CandidateError::CandidateDirInsideCheckout`]).
    ///    It is never made inside `repository_root`: git run in a subdirectory of a checkout
    ///    resolves to that checkout, so a "candidate directory" in there would be the user's own
    ///    working tree.
    /// 3. Before any merge command runs, git is asked what the new directory is, and the answer must
    ///    be: its own top level, a different git dir from the source's, the same common dir
    ///    ([`CandidateError::IsolationNotProven`]).
    ///
    /// The source checkout's branch, index and working tree are never an argument to a merge command.
    /// (Its `.git` gains a `worktrees/` entry, which is how git records a linked worktree.)
    #[instrument(skip(self, req), err)]
    pub async fn prepare_candidate(&self, req: CandidateRequest) -> CandidateResult<CandidateOutcome> {
        let started = std::time::Instant::now();
        let source = prove_source_checkout(&req.repository_root).await?;
        let root = match &self.candidates_root {
            Some(r) => r.clone(),
            None => default_candidates_root()?,
        };
        let worktree = prove_candidate_dir(&source, &root, &req.change_id).await?;

        // 1. A fresh linked worktree, detached at the protected target. A stale one from a
        //    crashed run is removed through git first, so the source's worktree list stays true.
        if worktree.exists() {
            // Only ours to remove if git says it is a linked worktree of this very source. Anything
            // else at that path is somebody's directory: refuse, never delete.
            if prove_worktree_isolated(&source, &worktree).await.is_err() {
                return Err(CandidateError::IsolationNotProven(format!(
                    "{} already exists and is not a worktree of {}",
                    worktree.display(),
                    source.display()
                )));
            }
            discard_worktree(&source, &worktree).await;
        }
        tokio::fs::create_dir_all(worktree.parent().unwrap_or(&root)).await?;
        let have_target = run_git(
            &source,
            &["cat-file", "-e", &format!("{}^{{commit}}", req.target_sha)],
        )
        .await?
        .status
        .success();
        let wt = worktree.to_string_lossy().into_owned();
        let at = if have_target {
            req.target_sha.as_str()
        } else {
            "HEAD"
        };
        let added = run_git(&source, &["worktree", "add", "--detach", &wt, at]).await?;
        if !added.status.success() {
            return Err(CandidateError::Worktree(
                String::from_utf8_lossy(&added.stderr).trim().to_owned(),
            ));
        }

        // 2. Prove the new directory is what we think, before any command that changes a tree.
        if let Err(e) = prove_worktree_isolated(&source, &worktree).await {
            discard_worktree(&source, &worktree).await;
            return Err(e);
        }

        // 3. Fetch the protected target into the candidate if the source did not have it.
        if !have_target {
            let fetched = run_git(&worktree, &["fetch", "origin", &req.target_sha]).await?;
            if !fetched.status.success() {
                return Err(CandidateError::Git(format!(
                    "fetch of target {}: {}",
                    req.target_sha,
                    String::from_utf8_lossy(&fetched.stderr).trim()
                )));
            }
            run_git(&worktree, &["checkout", "--detach", "FETCH_HEAD"]).await?;
        }

        // 4. Synthesise the merge — in the worktree, which is the only tree these commands see.
        let strategy = MergeStrategy::Synthetic;
        let msg = merge_message(&req.change_id);
        let merge_output = match req.method {
            MergeMethod::Merge => {
                run_git_as_caretaker(&worktree, &["merge", "--no-ff", "-m", &msg, &req.change_head_sha])
                    .await?
            }
            MergeMethod::Squash => {
                let squashed =
                    run_git_as_caretaker(&worktree, &["merge", "--squash", &req.change_head_sha]).await?;
                if squashed.status.success() {
                    run_git_as_caretaker(&worktree, &["commit", "-m", &msg]).await?
                } else {
                    squashed
                }
            }
            MergeMethod::Rebase => {
                let on_head =
                    run_git_as_caretaker(&worktree, &["checkout", "--detach", &req.change_head_sha]).await?;
                if on_head.status.success() {
                    run_git_as_caretaker(&worktree, &["rebase", &req.target_sha]).await?
                } else {
                    on_head
                }
            }
            MergeMethod::FastForward => {
                run_git_as_caretaker(&worktree, &["merge", "--ff-only", &req.change_head_sha]).await?
            }
        };

        let candidate_sha = head_sha(&worktree).await?;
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
            worktree,
            stdout: String::from_utf8_lossy(&merge_output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&merge_output.stderr).into_owned(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Authorise a candidate for merge. The caller is responsible for
    /// having observed a green evaluation against `candidate.candidate_sha`.
    ///
    /// This step gates on the injected `Authorizer`: an unauthorised
    /// merge is a rank-0 floor violation (the architecture doc rule
    /// "Do not give AI agents merge authority" is enforced here, not
    /// in policy documents).
    ///
    /// Errors from the authorizer are propagated as `MergeAuthoriseError`
    /// — the caller must handle them. The default behaviour is
    /// `DenyAllAuthorizer`, which fails closed.
    pub fn authorise(
        &self,
        tenant_id: TenantId,
        candidate: MergeCandidate,
        principal: caretaker_domain::authorize::Principal,
    ) -> Result<MergeCandidate, MergeAuthoriseError> {
        let mut candidate = candidate;
        let resource = caretaker_domain::authorize::Resource {
            tenant_id,
            repository_id: candidate.repository_id.clone(),
            change_id: candidate.ordered_change_ids.first().cloned().ok_or_else(|| {
                MergeAuthoriseError::NoChangeId("candidate has no ordered_change_ids".to_owned())
            })?,
        };
        let verdict = self
            .authorizer
            .authorize(
                principal,
                caretaker_domain::authorize::Action::ApproveForMerge,
                &resource,
            )
            .map_err(|e| MergeAuthoriseError::Authorizer(e.to_string()))?;
        if !verdict.is_allowed() {
            return Err(MergeAuthoriseError::Denied {
                principal: principal.as_str().to_owned(),
                reason: verdict.reason,
            });
        }
        if candidate.state == CandidateState::Built {
            candidate.state = CandidateState::Tested;
        }
        candidate.state = CandidateState::Authorised;
        Ok(candidate)
    }

    /// Perform the actual merge API call. Same gating as `authorise`:
    /// every merge goes through `Action::Merge`. Tier-0 repositories
    /// refuse this even for `MergeQueueController` per the Cedar-stub
    /// tier-0 deny list.
    ///
    /// Emits a `MergeAttemptEvent` to the global evidence stream on
    /// every call — both allow and deny — satisfying PCI-DSS Req 10.5.1,
    /// ISO 27001 A.8.15, ISO 9001 9.1.1, ISO 42001 A.8.6, SOC 2 CC7.3.
    pub fn authorise_merge(
        &self,
        tenant_id: TenantId,
        candidate: &MergeCandidate,
        principal: caretaker_domain::authorize::Principal,
    ) -> Result<(), MergeAuthoriseError> {
        let change_id = candidate.ordered_change_ids.first().cloned().ok_or_else(|| {
            MergeAuthoriseError::NoChangeId("candidate has no ordered_change_ids".to_owned())
        })?;
        let resource = caretaker_domain::authorize::Resource {
            tenant_id: tenant_id.clone(),
            repository_id: candidate.repository_id.clone(),
            change_id: change_id.clone(),
        };
        let verdict =
            self.authorizer
                .authorize(principal, caretaker_domain::authorize::Action::Merge, &resource);
        let policy_digest = self.authorizer.policy_digest().to_string();
        match verdict {
            Ok(v) if v.is_allowed() => {
                let event = caretaker_evidence::MergeAttemptEvent::allow(
                    principal.as_str(),
                    tenant_id.to_string(),
                    candidate.repository_id.to_string(),
                    change_id.to_string(),
                    candidate
                        .candidate_sha
                        .clone()
                        .unwrap_or_else(|| candidate.target_sha.clone()),
                    candidate.target_sha.clone(),
                    candidate.target_sha.clone(),
                    policy_digest,
                    "unknown", // tier resolution happens in inventory/merge-caller; left "unknown" here
                );
                caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::MergeAttempt(event));
                Ok(())
            }
            Ok(v) => {
                let event = caretaker_evidence::MergeAttemptEvent::deny(
                    principal.as_str(),
                    tenant_id.to_string(),
                    candidate.repository_id.to_string(),
                    change_id.to_string(),
                    candidate
                        .candidate_sha
                        .clone()
                        .unwrap_or_else(|| candidate.target_sha.clone()),
                    candidate.target_sha.clone(),
                    candidate.target_sha.clone(),
                    policy_digest,
                    "unknown",
                );
                caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::MergeAttempt(event));
                Err(MergeAuthoriseError::Denied {
                    principal: principal.as_str().to_owned(),
                    reason: v.reason,
                })
            }
            Err(e) => {
                let event = caretaker_evidence::MergeAttemptEvent::deny(
                    principal.as_str(),
                    tenant_id.to_string(),
                    candidate.repository_id.to_string(),
                    change_id.to_string(),
                    candidate
                        .candidate_sha
                        .clone()
                        .unwrap_or_else(|| candidate.target_sha.clone()),
                    candidate.target_sha.clone(),
                    candidate.target_sha.clone(),
                    policy_digest,
                    "unknown",
                );
                caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::MergeAttempt(event));
                Err(MergeAuthoriseError::Authorizer(e.to_string()))
            }
        }
    }

    /// Release the queue entry. Idempotent.
    pub fn release(&self) {
        self.queue.release();
    }
}

fn merge_message(change_id: &ChangeId) -> String {
    format!("caretaker: merge {change_id}")
}

/// Where candidate worktrees live unless the engine is told otherwise:
/// `$XDG_STATE_HOME/caretaker/candidates`, else `$HOME/.local/state/caretaker/candidates`. Never
/// inside a repository; `prepare_candidate` still proves that for whatever it ends up with.
pub fn default_candidates_root() -> CandidateResult<PathBuf> {
    let base = match std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x),
        None => match std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            Some(h) => PathBuf::from(h).join(".local").join("state"),
            None => return Err(CandidateError::NoCandidatesDirectory),
        },
    };
    Ok(base.join("caretaker").join("candidates"))
}

/// Keep only characters that cannot climb out of a directory.
fn path_safe(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() {
        "_".to_owned()
    } else {
        t
    }
}

/// FNV-1a, so a source checkout gets a stable directory name without a hashing dependency.
fn fnv8(s: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:08x}", (h >> 32) as u32 ^ h as u32)
}

/// The canonical top level of the git checkout `dir` is in, or `None` if it is in none (or does not
/// exist).
async fn git_toplevel(dir: &Path) -> CandidateResult<Option<PathBuf>> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let out = run_git(dir, &["rev-parse", "--show-toplevel"]).await?;
    if !out.status.success() {
        return Ok(None);
    }
    let top = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if top.is_empty() {
        return Ok(None);
    }
    Ok(Some(tokio::fs::canonicalize(top).await?))
}

/// `repository_root` must exist and be the top level of a git checkout.
async fn prove_source_checkout(repo_root: &Path) -> CandidateResult<PathBuf> {
    let Some(top) = git_toplevel(repo_root).await? else {
        return Err(CandidateError::NotARepository(repo_root.to_path_buf()));
    };
    let given = tokio::fs::canonicalize(repo_root).await?;
    if given != top {
        return Err(CandidateError::RepoRootNotToplevel {
            root: repo_root.to_path_buf(),
            toplevel: top,
        });
    }
    Ok(top)
}

/// Name the candidate directory and prove it is outside every checkout, without creating anything:
/// the nearest existing ancestor must be in no git checkout, and the path must not be under `source`.
async fn prove_candidate_dir(source: &Path, root: &Path, change_id: &ChangeId) -> CandidateResult<PathBuf> {
    let root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    let key = format!(
        "{}-{}",
        path_safe(source.file_name().and_then(|n| n.to_str()).unwrap_or("repo")),
        fnv8(&source.to_string_lossy())
    );
    let dir = root.join(key).join(path_safe(change_id.as_str()));

    // Resolve symlinks in the part that exists; keep the rest lexical.
    let mut existing = dir.clone();
    let mut tail = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(n) => tail.push(n.to_owned()),
            None => break,
        }
        if !existing.pop() {
            break;
        }
    }
    let mut resolved = tokio::fs::canonicalize(&existing).await?;
    for part in tail.iter().rev() {
        resolved.push(part);
    }
    if resolved.starts_with(source) {
        return Err(CandidateError::CandidateDirInsideCheckout {
            dir: resolved,
            toplevel: source.to_path_buf(),
        });
    }
    // A leftover candidate from an earlier run is itself a linked worktree; judge where it sits by
    // its parent, and let the caller decide whether it is ours to reuse.
    let probe = if dir.exists() {
        dir.parent().unwrap_or(&existing).to_path_buf()
    } else {
        existing
    };
    if let Some(top) = git_toplevel(&probe).await? {
        return Err(CandidateError::CandidateDirInsideCheckout {
            dir: resolved,
            toplevel: top,
        });
    }
    Ok(resolved)
}

/// Ask git what the freshly added directory is, and refuse unless it is a linked worktree of
/// `source` that is its own top level and lies outside `source`.
async fn prove_worktree_isolated(source: &Path, worktree: &Path) -> CandidateResult<()> {
    let not = |what: String| Err(CandidateError::IsolationNotProven(what));
    let wt = tokio::fs::canonicalize(worktree).await?;
    if wt.starts_with(source) {
        return not(format!("{} is inside {}", wt.display(), source.display()));
    }
    match git_toplevel(&wt).await? {
        Some(top) if top == wt => {}
        other => return not(format!("top level of {} is {other:?}, not itself", wt.display())),
    }
    let git_dir = |dir: PathBuf, flag: &'static str| async move {
        let out = run_git(&dir, &["rev-parse", "--path-format=absolute", flag]).await?;
        if !out.status.success() {
            return Err(CandidateError::IsolationNotProven(format!(
                "git rev-parse {flag} failed in {}",
                dir.display()
            )));
        }
        let p = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        Ok::<PathBuf, CandidateError>(tokio::fs::canonicalize(p).await?)
    };
    let wt_git = git_dir(wt.clone(), "--absolute-git-dir").await?;
    let src_git = git_dir(source.to_path_buf(), "--absolute-git-dir").await?;
    if wt_git == src_git {
        return not(format!(
            "{} shares the source's git dir {}",
            wt.display(),
            src_git.display()
        ));
    }
    let wt_common = git_dir(wt.clone(), "--git-common-dir").await?;
    let src_common = git_dir(source.to_path_buf(), "--git-common-dir").await?;
    if wt_common != src_common {
        return not(format!(
            "common dir {} is not the source's {}",
            wt_common.display(),
            src_common.display()
        ));
    }
    Ok(())
}

/// Remove a candidate worktree through git, then whatever is left of the directory. Only ever
/// called with a directory `prove_candidate_dir` placed outside every checkout. Best-effort: a
/// worktree that is already gone is the goal, not an error.
async fn discard_worktree(source: &Path, worktree: &Path) {
    let wt = worktree.to_string_lossy().into_owned();
    let _ = run_git(source, &["worktree", "remove", "--force", &wt]).await;
    let _ = run_git(source, &["worktree", "prune"]).await;
    if worktree.exists() {
        let _ = tokio::fs::remove_dir_all(worktree).await;
    }
}

/// `git`, as the candidate builder: a fixed identity, no signing, and no hooks from the source repo.
async fn run_git_as_caretaker(cwd: &Path, args: &[&str]) -> CandidateResult<CapturedOutput> {
    let mut full = vec![
        "-c",
        "user.name=caretaker",
        "-c",
        "user.email=caretaker@localhost",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.hooksPath=/dev/null",
    ];
    full.extend_from_slice(args);
    run_git(cwd, &full).await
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
        // An inherited GIT_DIR / GIT_WORK_TREE would point git at some other repository than `cwd`,
        // which is exactly the confusion isolation exists to rule out.
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_PREFIX")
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
    use caretaker_domain::authorize::Principal;
    use caretaker_domain::identifier::{ChangeId, RepositoryId, TenantId};
    use caretaker_policy::CedarStubAuthorizer;

    fn candidate_for_auth_test() -> MergeCandidate {
        MergeCandidate {
            id: "cand_test".to_owned(),
            repository_id: "repo_01CARETAKERBENAUTHTESTREPO0AAAAAA".parse().unwrap(),
            target_sha: "0".repeat(40),
            candidate_sha: Some("1".repeat(40)),
            ordered_change_ids: vec![
                ChangeId::from_str_loose("chg_01CARETAKERBENAUTHTESTCHG0AAAAAAA").unwrap()
            ],
            strategy: MergeStrategy::Synthetic,
            evaluation_profile: "rust-fast".to_string(),
            policy_digest: "sha256:0".repeat(8),
            state: CandidateState::Built,
            created_at: chrono::Utc::now(),
            completed_at: Some(chrono::Utc::now()),
        }
    }

    fn tenant_for_auth_test() -> TenantId {
        "tenant_01CARETAKERBENAUTHTESTTENANT0AAAAA".parse().unwrap()
    }

    #[test]
    fn default_engine_denies_everything() {
        // Default `CandidateEngine::new()` uses DenyAllAuthorizer.
        // Every authorise / authorise_merge call must fail closed.
        let engine = CandidateEngine::new(std::sync::Arc::new(RepositoryQueue::default()));
        let candidate = candidate_for_auth_test();
        let result = engine.authorise(
            tenant_for_auth_test(),
            candidate.clone(),
            Principal::MergeQueueController,
        );
        assert!(matches!(result, Err(MergeAuthoriseError::Denied { .. })));
        let merge_result = engine.authorise_merge(
            tenant_for_auth_test(),
            &candidate,
            Principal::MergeQueueController,
        );
        assert!(matches!(merge_result, Err(MergeAuthoriseError::Denied { .. })));
    }

    #[test]
    fn cedar_stub_authorizer_allows_queue_controller_to_approve() {
        let engine = CandidateEngine::with_authorizer(
            std::sync::Arc::new(RepositoryQueue::default()),
            std::sync::Arc::new(CedarStubAuthorizer::new()),
        );
        let candidate = candidate_for_auth_test();
        let result = engine.authorise(tenant_for_auth_test(), candidate, Principal::MergeQueueController);
        assert!(result.is_ok(), "queue controller should be allowed to approve");
    }

    #[test]
    fn cedar_stub_authorizer_blocks_agent_proposer_from_approving() {
        let engine = CandidateEngine::with_authorizer(
            std::sync::Arc::new(RepositoryQueue::default()),
            std::sync::Arc::new(CedarStubAuthorizer::new()),
        );
        let candidate = candidate_for_auth_test();
        let result = engine.authorise(tenant_for_auth_test(), candidate, Principal::AgentProposer);
        assert!(
            matches!(result, Err(MergeAuthoriseError::Denied { .. })),
            "agent proposer must be blocked from approving; got {result:?}",
        );
    }

    #[test]
    fn cedar_stub_authorizer_blocks_tier0_merge() {
        // The Tier-0 deny list must block even the merge-queue-controller.
        // This is the architecture rule for two-eyes human approval.
        let authorizer = CedarStubAuthorizer::new();
        let repo: RepositoryId = "repo_01CARETAKERBENTIER0TEST00000000AAA".parse().unwrap();
        authorizer.deny_tier0_merge(repo.clone());
        let engine = CandidateEngine::with_authorizer(
            std::sync::Arc::new(RepositoryQueue::default()),
            std::sync::Arc::new(authorizer),
        );
        let mut candidate = candidate_for_auth_test();
        candidate.repository_id = repo;
        // Approve succeeds for the queue controller.
        let approved = engine.authorise(
            tenant_for_auth_test(),
            candidate.clone(),
            Principal::MergeQueueController,
        );
        assert!(approved.is_ok(), "approval should still work; got {approved:?}");
        // But the merge itself is refused because the repo is Tier-0.
        let merge = engine.authorise_merge(
            tenant_for_auth_test(),
            &candidate,
            Principal::MergeQueueController,
        );
        assert!(
            matches!(merge, Err(MergeAuthoriseError::Denied { .. })),
            "Tier-0 merge must be denied; got {merge:?}"
        );
    }

    #[test]
    fn cedar_stub_authorizer_blocks_security_response_from_merging() {
        // Security-response-controller fast-tracks its own PRs in
        // Tier-2/3 only — the allowlist does NOT grant Action::Merge.
        // A bot that opens an urgent PR for RUSTSEC-… must still hand
        // off the merge to merge-queue-controller (or to a human).
        let engine = CandidateEngine::with_authorizer(
            std::sync::Arc::new(RepositoryQueue::default()),
            std::sync::Arc::new(CedarStubAuthorizer::new()),
        );
        let candidate = candidate_for_auth_test();
        let merge = engine.authorise_merge(
            tenant_for_auth_test(),
            &candidate,
            Principal::SecurityResponseController,
        );
        assert!(
            matches!(merge, Err(MergeAuthoriseError::Denied { .. })),
            "security-response-controller must not be allowed to merge"
        );
    }

    #[test]
    fn cedar_stub_authorizer_deny_message_includes_reason() {
        let authorizer = CedarStubAuthorizer::new();
        let engine = CandidateEngine::with_authorizer(
            std::sync::Arc::new(RepositoryQueue::default()),
            std::sync::Arc::new(authorizer),
        );
        let candidate = candidate_for_auth_test();
        let result = engine.authorise(tenant_for_auth_test(), candidate, Principal::AgentProposer);
        match result {
            Err(MergeAuthoriseError::Denied { principal, reason }) => {
                assert_eq!(principal, "agent-proposer");
                assert!(
                    reason.contains("agent-proposer"),
                    "denial reason should mention the principal; got {reason:?}"
                );
            }
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    #[test]
    fn authorise_round_trip_resets_to_authorised_state() {
        let engine = CandidateEngine::with_authorizer(
            std::sync::Arc::new(RepositoryQueue::default()),
            std::sync::Arc::new(CedarStubAuthorizer::new()),
        );
        let mut candidate = candidate_for_auth_test();
        candidate.state = CandidateState::Built;
        let result = engine.authorise(tenant_for_auth_test(), candidate, Principal::MergeQueueController);
        let approved = result.expect("authorise succeeds");
        assert_eq!(approved.state, CandidateState::Authorised);
    }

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
        // The component made from a change id is the sanitised id: no slash, and no dot, so it
        // cannot climb out of the candidates directory.
        assert_eq!(path_safe("chg_01J/abc"), "chg_01J_abc");
        assert_eq!(path_safe("../../etc"), "______etc");
        assert_eq!(path_safe(""), "_");
    }
}
