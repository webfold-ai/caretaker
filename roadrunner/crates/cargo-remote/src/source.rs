// SPDX-License-Identifier: MIT
// Copyright (c) 2018 Sebastian Geisler (upstream cargo-remote); rewritten for roadrunner, see UPSTREAM.md.

//! Which commit to build. Upstream `rsync`ed the working tree (excluding `target` and, unless
//! `-h`, dot files) to `<temp_dir>/<hash of the project dir>/`. Here the source is a commit: the
//! runner fetches it from `repo_url` (through caretaker, lease-scoped, on the build node). So the local
//! tree must be exactly that commit, and the commit must be on a remote:
//!
//! - a tracked file modified or staged is refused (`git status --porcelain --untracked-files=no`);
//! - a HEAD that no remote-tracking ref contains is refused (`git for-each-ref --contains HEAD
//!   refs/remotes`), because the runner could not fetch it;
//! - `--commit <sha>` names the commit explicitly and skips both checks (for receipts and CI);
//!   outside a git repository it builds the repository root.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The commit a job builds and where the manifest sits in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub commit: String,
    /// The manifest directory relative to the repository root; empty for the root.
    pub subdir: String,
    pub repo_root: PathBuf,
}

/// Why the working tree cannot be built by commit.
#[derive(Debug, wirefold::Error)]
pub enum SourceError {
    #[error("git {args}: {message}")]
    Git { args: String, message: String },
    #[error("the working tree has uncommitted changes to tracked files; commit and push them first (the runner builds a commit, not the tree):\n{0}")]
    Dirty(String),
    #[error("HEAD {0} is on no remote-tracking ref; push it first (the runner fetches the commit from repo_url)")]
    Unpushed(String),
    #[error("{0} is not inside the repository at {1}")]
    Outside(String, String),
}

fn git(dir: &Path, args: &[&str]) -> Result<String, SourceError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| SourceError::Git {
            args: args.join(" "),
            message: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(SourceError::Git {
            args: args.join(" "),
            message: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_owned())
}

/// The manifest directory relative to `root`, with `/` separators.
pub fn subdir_of(root: &Path, manifest_dir: &Path) -> Result<String, SourceError> {
    let rel = manifest_dir.strip_prefix(root).map_err(|_| {
        SourceError::Outside(
            manifest_dir.display().to_string(),
            root.display().to_string(),
        )
    })?;
    Ok(rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/"))
}

/// Resolve the commit to build for the manifest in `manifest_dir`.
pub fn discover(manifest_dir: &Path, explicit_commit: Option<&str>) -> Result<Source, SourceError> {
    let manifest_dir = manifest_dir.canonicalize().map_err(|e| SourceError::Git {
        args: "canonicalize".into(),
        message: format!("{}: {e}", manifest_dir.display()),
    })?;
    let root = match git(&manifest_dir, &["rev-parse", "--show-toplevel"]) {
        Ok(r) => PathBuf::from(r),
        // `--commit` names the source outright, so no local repository is needed: the job builds
        // the repository root, and the project config is read from the current directory.
        Err(_) if explicit_commit.is_some() => {
            return Ok(Source {
                commit: explicit_commit.unwrap_or_default().to_owned(),
                subdir: String::new(),
                repo_root: manifest_dir,
            })
        }
        Err(e) => return Err(e),
    };
    let root = root.canonicalize().unwrap_or(root);
    let subdir = subdir_of(&root, &manifest_dir)?;
    let commit = match explicit_commit {
        Some(c) => c.to_owned(),
        None => {
            let dirty = git(&root, &["status", "--porcelain", "--untracked-files=no"])?;
            if !dirty.is_empty() {
                return Err(SourceError::Dirty(dirty));
            }
            let head = git(&root, &["rev-parse", "HEAD"])?;
            let on_remote = git(
                &root,
                &[
                    "for-each-ref",
                    "--contains",
                    "HEAD",
                    "--format=%(refname)",
                    "refs/remotes",
                ],
            )?;
            if on_remote.is_empty() {
                return Err(SourceError::Unpushed(head));
            }
            head
        }
    };
    Ok(Source {
        commit,
        subdir,
        repo_root: root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdir_is_relative_with_slashes() {
        assert_eq!(subdir_of(Path::new("/r"), Path::new("/r")).unwrap(), "");
        assert_eq!(
            subdir_of(Path::new("/r"), Path::new("/r/a/b")).unwrap(),
            "a/b"
        );
        assert!(subdir_of(Path::new("/r"), Path::new("/s")).is_err());
    }

    /// A real repository: clean+pushed passes, dirty and unpushed are refused, `--commit` skips.
    #[test]
    fn dirty_and_unpushed_are_refused() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.test-data")
            .join(format!("cr-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (up, work) = (base.join("up.git"), base.join("work"));
        std::fs::create_dir_all(&work).unwrap();
        let run = |dir: &Path, args: &[&str]| {
            let s = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                s.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&s.stderr)
            );
        };
        run(&base, &["init", "-q", "--bare", "up.git"]);
        run(&work, &["init", "-q"]);
        run(
            &work,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "a",
            ],
        );
        assert!(matches!(
            discover(&work, None),
            Err(SourceError::Unpushed(_))
        ));
        run(&work, &["remote", "add", "origin", up.to_str().unwrap()]);
        run(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"]);
        run(&work, &["fetch", "-q", "origin"]);
        std::fs::create_dir_all(work.join("sub")).unwrap();
        std::fs::write(work.join("sub/f"), "1").unwrap();
        run(&work, &["add", "sub/f"]);
        assert!(matches!(discover(&work, None), Err(SourceError::Dirty(_))));
        run(
            &work,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-q",
                "-m",
                "b",
            ],
        );
        run(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"]);
        run(&work, &["fetch", "-q", "origin"]);
        let s = discover(&work.join("sub"), None).unwrap();
        assert_eq!(s.subdir, "sub");
        assert_eq!(s.commit.len(), 40);
        let e = discover(&work, Some("0123456789abcdef0123456789abcdef01234567")).unwrap();
        assert_eq!(e.commit, "0123456789abcdef0123456789abcdef01234567");
        let _ = std::fs::remove_dir_all(&base);
    }
}
