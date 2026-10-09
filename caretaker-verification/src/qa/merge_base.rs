//! Merge-base resolution for baseline selection.
//!
//! A pull request is compared against the baselines that were in effect at
//! its **merge-base with the default branch**, not the default branch's
//! moving tip: other changes may have merged (and promoted baselines) since
//! the PR branched, and those must not make an untouched page look changed.
//!
//! These helpers shell out to `git` (fixed argument vectors, no shell, a
//! cleared environment) in a checkout. They are synchronous and short;
//! async callers wrap them in `spawn_blocking`.

use std::path::Path;
use std::process::{Command, Stdio};

use thiserror::Error;
use tracing::instrument;

use caretaker_domain::GitSha;

#[derive(Debug, Error)]
pub enum GitError {
    #[error("invalid ref `{0}`")]
    InvalidRef(String),

    #[error("invalid commit id `{0}`")]
    InvalidSha(String),

    #[error("could not run git: {0}")]
    Spawn(#[from] std::io::Error),

    #[error("git {args} failed (exit {code:?}): {stderr}")]
    Failed {
        args: String,
        code: Option<i32>,
        stderr: String,
    },
}

fn valid_ref(r: &str) -> bool {
    !r.is_empty()
        && !r.starts_with('-')
        && !r.contains("..")
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn valid_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn git(workdir: &Path, args: &[&str]) -> Result<std::process::Output, GitError> {
    Ok(Command::new("git")
        .args(args)
        .current_dir(workdir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .output()?)
}

/// `git merge-base <head> <default_ref>`. `default_ref` is the default
/// branch as known in the checkout (`origin/main`, `main`).
#[instrument(err)]
pub fn resolve_merge_base(workdir: &Path, head: &GitSha, default_ref: &str) -> Result<GitSha, GitError> {
    if !valid_ref(default_ref) {
        return Err(GitError::InvalidRef(default_ref.to_owned()));
    }
    if !valid_sha(head.as_str()) {
        return Err(GitError::InvalidSha(head.to_string()));
    }
    let out = git(workdir, &["merge-base", head.as_str(), default_ref])?;
    if !out.status.success() {
        return Err(GitError::Failed {
            args: format!("merge-base {head} {default_ref}"),
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(300)
                .collect(),
        });
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !valid_sha(&sha) {
        return Err(GitError::InvalidSha(sha));
    }
    Ok(GitSha::new(sha))
}

/// Is `ancestor` an ancestor of (or equal to) `descendant`?
#[instrument(err)]
pub fn is_ancestor(workdir: &Path, ancestor: &GitSha, descendant: &GitSha) -> Result<bool, GitError> {
    for s in [ancestor, descendant] {
        if !valid_sha(s.as_str()) {
            return Err(GitError::InvalidSha(s.to_string()));
        }
    }
    let out = git(
        workdir,
        &[
            "merge-base",
            "--is-ancestor",
            ancestor.as_str(),
            descendant.as_str(),
        ],
    )?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        code => Err(GitError::Failed {
            args: format!("merge-base --is-ancestor {ancestor} {descendant}"),
            code,
            stderr: String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(300)
                .collect(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.test",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn commit(dir: &Path, file: &str) -> GitSha {
        std::fs::write(dir.join(file), file).unwrap();
        run(dir, &["add", "."]);
        run(dir, &["commit", "-q", "-m", file]);
        GitSha::new(run(dir, &["rev-parse", "HEAD"]))
    }

    #[test]
    fn merge_base_ignores_commits_that_landed_on_main_after_branching() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        run(d, &["init", "-q", "-b", "main"]);
        let c1 = commit(d, "a");
        run(d, &["checkout", "-q", "-b", "feat"]);
        let f1 = commit(d, "f1");
        run(d, &["checkout", "-q", "main"]);
        let c2 = commit(d, "b"); // another PR merged after `feat` branched

        let base = resolve_merge_base(d, &f1, "main").unwrap();
        assert_eq!(base, c1);
        assert!(is_ancestor(d, &c1, &base).unwrap(), "equal counts as ancestor");
        assert!(
            !is_ancestor(d, &c2, &base).unwrap(),
            "a later main commit is not in effect at the merge-base"
        );
    }

    #[test]
    fn hostile_refs_and_ids_are_rejected_before_git_runs() {
        let dir = tempfile::tempdir().unwrap();
        let sha = GitSha::new("abcdef0");
        for bad in ["", "--output=/tmp/x", "-h", "a..b", "a b", "main;rm", "$(x)"] {
            assert!(
                matches!(
                    resolve_merge_base(dir.path(), &sha, bad),
                    Err(GitError::InvalidRef(_))
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            resolve_merge_base(dir.path(), &GitSha::new("--upload-pack=x"), "main"),
            Err(GitError::InvalidSha(_))
        ));
        assert!(is_ancestor(dir.path(), &GitSha::new("zz"), &sha).is_err());
    }

    #[test]
    fn not_a_repository_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(resolve_merge_base(dir.path(), &GitSha::new("abcdef0"), "main").is_err());
    }
}
