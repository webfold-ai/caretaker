//! Where the base and head trees come from: two directories, or two revisions of one checkout.
//!
//! The gate only needs three operations, so they are a trait: list the paths that differ,
//! read one path at one side, and read one path at the other. A directory pair serves a PR
//! whose trees were materialised (and is what the wiring test uses); a git pair serves the
//! normal case, `origin/main` against the PR head, without a checkout of either.
//!
//! Every read is bounded ([`super::faces::MAX_FILE_BYTES`]) and every path is normalised before
//! it is joined or handed to git: no absolute path, no `..`, no backslash, no NUL.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::faces::MAX_FILE_BYTES;

/// Which side of the change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The PR's base.
    Base,
    /// The PR's head.
    Head,
}

impl Side {
    /// The side's name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Side::Base => "base",
            Side::Head => "head",
        }
    }
}

/// Why the trees could not be read.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// A filesystem error.
    #[error("{side} tree: {path}: {why}")]
    Io {
        /// Which side.
        side: &'static str,
        /// The path.
        path: String,
        /// The error.
        why: String,
    },
    /// A git invocation failed.
    #[error("git {args}: {why}")]
    Git {
        /// The arguments, joined for the message.
        args: String,
        /// Status and stderr.
        why: String,
    },
    /// A path that is not a normalised repository-relative path.
    #[error("refused path {0:?}: not a normalised repository-relative path")]
    Path(String),
    /// A file over the profile limit.
    #[error("{0} is over the {MAX_FILE_BYTES}-byte profile limit")]
    TooLarge(String),
}

fn normalise(path: &str) -> Result<String, SourceError> {
    if path.is_empty() || path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return Err(SourceError::Path(path.to_string()));
    }
    if path.split('/').any(str::is_empty) {
        return Err(SourceError::Path(path.to_string()));
    }
    let parsed = Path::new(path);
    if parsed.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(SourceError::Path(path.to_string()));
    }
    Ok(path.to_string())
}

/// The three reads the gate needs.
pub trait TreeSource {
    /// Every repository-relative path whose content differs between base and head
    /// (present on one side only counts as differing).
    ///
    /// # Errors
    /// A filesystem or git error.
    fn changed_paths(&self) -> Result<Vec<String>, SourceError>;

    /// One path's bytes at one side, `None` when it is absent there.
    ///
    /// # Errors
    /// A filesystem or git error, a refused path, or a file over the limit.
    fn read(&self, side: Side, path: &str) -> Result<Option<Vec<u8>>, SourceError>;
}

/// Read a file, bounded, without following a symlink out of the tree.
fn read_bounded(root: &Path, side: Side, path: &str) -> Result<Option<Vec<u8>>, SourceError> {
    let path = normalise(path)?;
    let full = root.join(&path);
    let io_err = |why: std::io::Error| SourceError::Io {
        side: side.as_str(),
        path: path.clone(),
        why: why.to_string(),
    };
    let meta = match std::fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(e)),
    };
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_FILE_BYTES as u64 {
        return Err(SourceError::TooLarge(path));
    }
    std::fs::read(&full).map(Some).map_err(io_err)
}

fn walk(root: &Path, into: &mut BTreeSet<String>) -> Result<(), SourceError> {
    let mut stack = vec![(PathBuf::new(), root.to_path_buf())];
    while let Some((relative, dir)) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| SourceError::Io {
            side: "tree",
            path: dir.display().to_string(),
            why: e.to_string(),
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| SourceError::Io {
                side: "tree",
                path: dir.display().to_string(),
                why: e.to_string(),
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(
                name.as_str(),
                ".git" | "target" | "node_modules" | ".box" | ".work"
            ) {
                continue;
            }
            let rel = if relative.as_os_str().is_empty() {
                name
            } else {
                format!("{}/{}", relative.display(), name)
            };
            let file_type = entry.file_type().map_err(|e| SourceError::Io {
                side: "tree",
                path: rel.clone(),
                why: e.to_string(),
            })?;
            if file_type.is_dir() {
                stack.push((PathBuf::from(&rel), entry.path()));
            } else if file_type.is_file() {
                into.insert(rel);
            }
        }
    }
    Ok(())
}

/// Two materialised trees.
#[derive(Clone, Debug)]
pub struct DirPair {
    base: PathBuf,
    head: PathBuf,
}

impl DirPair {
    /// A pair of directories.
    #[must_use]
    pub fn new(base: impl Into<PathBuf>, head: impl Into<PathBuf>) -> Self {
        DirPair {
            base: base.into(),
            head: head.into(),
        }
    }
}

impl TreeSource for DirPair {
    fn changed_paths(&self) -> Result<Vec<String>, SourceError> {
        let mut paths = BTreeSet::new();
        walk(&self.base, &mut paths)?;
        walk(&self.head, &mut paths)?;
        let mut changed = Vec::new();
        for path in paths {
            let base = read_bounded(&self.base, Side::Base, &path)?;
            let head = read_bounded(&self.head, Side::Head, &path)?;
            if base != head {
                changed.push(path);
            }
        }
        Ok(changed)
    }

    fn read(&self, side: Side, path: &str) -> Result<Option<Vec<u8>>, SourceError> {
        match side {
            Side::Base => read_bounded(&self.base, side, path),
            Side::Head => read_bounded(&self.head, side, path),
        }
    }
}

/// Two revisions of one git checkout.
#[derive(Clone, Debug)]
pub struct GitPair {
    repo: PathBuf,
    base: String,
    head: String,
}

impl GitPair {
    /// A pair of revisions in `repo`.
    #[must_use]
    pub fn new(repo: impl Into<PathBuf>, base: impl Into<String>, head: impl Into<String>) -> Self {
        GitPair {
            repo: repo.into(),
            base: base.into(),
            head: head.into(),
        }
    }

    fn git(&self, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(args)
            .output()
            .map_err(|e| SourceError::Git {
                args: args.join(" "),
                why: e.to_string(),
            })?;
        if !output.status.success() {
            return Err(SourceError::Git {
                args: args.join(" "),
                why: format!(
                    "exit {:?}: {}",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            });
        }
        Ok(output.stdout)
    }
}

impl TreeSource for GitPair {
    fn changed_paths(&self) -> Result<Vec<String>, SourceError> {
        let out = self.git(&["diff", "--name-only", "-z", &self.base, &self.head])?;
        let text = String::from_utf8_lossy(&out);
        let mut paths: Vec<String> = text
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        paths.sort_unstable();
        paths.dedup();
        Ok(paths)
    }

    fn read(&self, side: Side, path: &str) -> Result<Option<Vec<u8>>, SourceError> {
        let path = normalise(path)?;
        let rev = match side {
            Side::Base => &self.base,
            Side::Head => &self.head,
        };
        let spec = format!("{rev}:{path}");
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(["show", &spec])
            .output()
            .map_err(|e| SourceError::Git {
                args: format!("show {spec}"),
                why: e.to_string(),
            })?;
        if !output.status.success() {
            // Absent at this revision is the ordinary case (an added or deleted path).
            return Ok(None);
        }
        if output.stdout.len() > MAX_FILE_BYTES {
            return Err(SourceError::TooLarge(path));
        }
        Ok(Some(output.stdout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_normalised_or_refused() {
        assert_eq!(normalise("corpus/x.jsonl").unwrap(), "corpus/x.jsonl");
        for bad in ["", "/abs", "../x", "a/../b", "a\\b", "a//b", "."] {
            assert!(normalise(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn a_dir_pair_reports_only_what_differs() {
        let dir = tempfile::tempdir().unwrap();
        let (base, head) = (dir.path().join("base"), dir.path().join("head"));
        std::fs::create_dir_all(base.join("corpus")).unwrap();
        std::fs::create_dir_all(head.join("corpus")).unwrap();
        std::fs::write(base.join("corpus/a.jsonl"), b"{\"a\":1}\n").unwrap();
        std::fs::write(head.join("corpus/a.jsonl"), b"{\"a\":1}\n").unwrap();
        std::fs::write(base.join("corpus/b.jsonl"), b"{\"b\":1}\n").unwrap();
        std::fs::write(head.join("corpus/b.jsonl"), b"{\"b\":2}\n").unwrap();
        std::fs::write(head.join("corpus/c.jsonl"), b"{\"c\":1}\n").unwrap();
        let pair = DirPair::new(&base, &head);
        assert_eq!(
            pair.changed_paths().unwrap(),
            vec!["corpus/b.jsonl".to_string(), "corpus/c.jsonl".to_string()]
        );
        assert!(pair.read(Side::Base, "corpus/c.jsonl").unwrap().is_none());
        assert_eq!(
            pair.read(Side::Head, "corpus/b.jsonl").unwrap().unwrap(),
            b"{\"b\":2}\n"
        );
    }
}
