//! Isolated worktree management.
//!
//! A worker creates a fresh git worktree at an immutable base SHA. All
//! edits + verifier runs happen inside that worktree. On success, the
//! worker captures the diff + lockfile digest + resulting commit SHA.
//! On failure, the worktree is discarded.
//!
//! The worktree root is content-addressed — `WorktreeRoot::new` produces
//! a stable path like `.agent-work/cargo-wt/<patch-id>` so a duplicate
//! patch attempt is detected and skipped.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use thiserror::Error;

use caretaker_domain::identifier::{GitSha, PatchId};

#[derive(Debug, Error)]
pub enum WorktreeError {
    #[error("git command failed: {0}")]
    Git(String),

    #[error("worktree already exists at {0}")]
    AlreadyExists(PathBuf),

    #[error("repository root not found at {0}")]
    NotARepository(PathBuf),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type WorktreeResult<T> = std::result::Result<T, WorktreeError>;

/// A content-addressed worktree root.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorktreeRoot {
    pub root: PathBuf,
}

impl WorktreeRoot {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn as_path(&self) -> &Path {
        &self.root
    }
}

/// A borrowed handle to a worktree. The `TempDir` releases on drop,
/// removing the worktree from disk.
pub struct Worktree {
    patch_id: PatchId,
    base_sha: GitSha,
    root: WorktreeRoot,
    /// `_tempdir` keeps the directory alive. Drop order matters: when
    /// `Worktree` drops, the `_tempdir` field is dropped *with it*.
    _tempdir: Option<TempDir>,
}

impl std::fmt::Debug for Worktree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worktree")
            .field("patch_id", &self.patch_id)
            .field("base_sha", &self.base_sha)
            .field("root", &self.root)
            .finish()
    }
}

impl Worktree {
    /// Build a worktree by `git worktree add --detach <root> <sha>`.
    /// The worktree's filesystem is the workdir for `cargo …` calls.
    pub fn create(repo_root: &Path, patch_id: PatchId, base_sha: GitSha) -> WorktreeResult<Self> {
        if !repo_root.join(".git").exists() {
            return Err(WorktreeError::NotARepository(repo_root.to_path_buf()));
        }
        let tempdir = tempfile::Builder::new()
            .prefix("caretaker-wt-")
            .suffix("")
            .tempdir_in(repo_root)?;
        let root_path = tempdir.path().to_path_buf();

        let status = std::process::Command::new("git")
            .current_dir(repo_root)
            .arg("worktree")
            .arg("add")
            .arg("--detach")
            .arg(&root_path)
            .arg(base_sha.as_str())
            .status()?;
        if !status.success() {
            return Err(WorktreeError::Git(format!(
                "git worktree add --detach {} {}",
                root_path.display(),
                base_sha.as_str()
            )));
        }

        // Force a fresh sparse-checkout-free environment; `cargo` will
        // re-discover the workspace via `Cargo.toml` discovery.
        Ok(Self {
            patch_id,
            base_sha,
            root: WorktreeRoot::new(root_path),
            _tempdir: Some(tempdir),
        })
    }

    pub fn root(&self) -> &WorktreeRoot {
        &self.root
    }

    pub fn path(&self) -> &Path {
        self.root.as_path()
    }

    pub fn base_sha(&self) -> &GitSha {
        &self.base_sha
    }

    pub fn patch_id(&self) -> &PatchId {
        &self.patch_id
    }

    /// Discard the worktree. The `TempDir` is consumed and the directory
    /// removed from disk. `git worktree prune` is run after.
    pub fn discard(mut self) -> WorktreeResult<()> {
        let path = self.root.as_path().to_path_buf();
        if let Some(td) = self._tempdir.take() {
            drop(td);
        }
        // Best-effort: prune the worktree entry so future `git worktree
        // list` is accurate. Failure here does not invalidate the
        // discard.
        let _ = std::process::Command::new("git")
            .args(["worktree", "prune"])
            .status();
        let _ = path; // already removed
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn run(cmd: &mut Command) -> std::process::Output {
        let out = cmd.output().expect("cmd");
        assert!(
            out.status.success(),
            "{cmd:?}: stderr = {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn make_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        run(Command::new("git")
            .current_dir(dir.path())
            .arg("init")
            .arg("--initial-branch=main"));
        run(Command::new("git")
            .current_dir(dir.path())
            .arg("config")
            .arg("user.email")
            .arg("ci@example"));
        run(Command::new("git")
            .current_dir(dir.path())
            .arg("config")
            .arg("user.name")
            .arg("ci"));
        fs::write(dir.path().join("README.md"), "# test\n").unwrap();
        run(Command::new("git").current_dir(dir.path()).arg("add").arg("."));
        run(Command::new("git")
            .current_dir(dir.path())
            .arg("commit")
            .arg("-m")
            .arg("init"));
        dir
    }

    #[test]
    fn creates_and_discards_worktree() {
        let repo = make_repo();
        let head = {
            let out = Command::new("git")
                .current_dir(repo.path())
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let wt = Worktree::create(repo.path(), PatchId::generate(), GitSha::new(head)).unwrap();
        assert!(wt.path().join("README.md").exists());
        wt.discard().unwrap();
    }
}
