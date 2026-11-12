//! Refuse to read or write through a symbolic link.
//!
//! The repositories this tool edits are other people's checkouts. A link at (or above) a
//! destination, such as `examples/gen_bindings.rs -> ~/.bashrc`, would make a write land outside
//! the repository, so any link on the path is an error rather than something to resolve. The scan
//! already refuses to follow links; this is the same rule for the write side.
//!
//! This is a check, not a lock: a link created between the check and the write is not caught.
//! Plans are applied to a worktree the daemon owns, which is the real protection.

use std::path::{Component, Path, PathBuf};

use crate::error::BindingsError;

/// `root` joined with `rel`, after checking that `rel` is relative, has no `..`, and that no
/// existing component of the result is a symbolic link.
pub fn destination(root: &Path, rel: &Path) -> Result<PathBuf, BindingsError> {
    let mut cur = root.to_path_buf();
    for c in rel.components() {
        match c {
            Component::Normal(part) => cur.push(part),
            Component::CurDir => continue,
            _ => {
                return Err(BindingsError::Plan(format!(
                    "{} must be a relative path without `..`",
                    rel.display()
                )))
            }
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(BindingsError::Plan(format!(
                    "{} is a symbolic link; refusing to read or write through it",
                    cur.display()
                )))
            }
            Ok(_) => {}
            // Nothing below a missing component exists either, so there is nothing to follow.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(BindingsError::io(&cur, e)),
        }
    }
    Ok(cur)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_symlink_anywhere_on_the_path_is_refused() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let outside = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(outside.path().join("victim"), "keep").expect("write");
        std::os::unix::fs::symlink(outside.path().join("victim"), dir.path().join("file")).expect("link");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("dir")).expect("link");
        assert!(destination(dir.path(), Path::new("file")).is_err());
        assert!(destination(dir.path(), Path::new("dir/victim")).is_err());
        assert!(destination(dir.path(), Path::new("fresh/new.rs")).is_ok());
    }

    #[test]
    fn parent_references_and_absolute_paths_are_refused() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        assert!(destination(dir.path(), Path::new("../x")).is_err());
        assert!(destination(dir.path(), Path::new("/etc/passwd")).is_err());
    }
}
