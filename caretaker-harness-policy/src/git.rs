//! `git` as the review record: the only thing read here, and only ever read.

use std::path::Path;
use std::process::Command;

use tracing::instrument;

use crate::EngineError;

/// Run `git <args>` in `repo` and return its stdout. A failure names the arguments and git's own message; a
/// directory that is not a repository is its own error, because the review proof cannot even be attempted.
#[instrument(err, skip(args), fields(args = args.join(" ")))]
pub(crate) fn run(repo: &Path, args: &[&str]) -> Result<String, EngineError> {
    let shown = repo.display().to_string();
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .map_err(|error| EngineError::Io {
            path: shown.clone(),
            error,
        })?;
    if !out.status.success() {
        let message = String::from_utf8_lossy(if String::from_utf8_lossy(&out.stderr).trim().is_empty() {
            &out.stdout
        } else {
            &out.stderr
        });
        let message = message.trim().to_owned();
        if message.contains("not a git repository") {
            return Err(EngineError::NotARepository(shown));
        }
        return Err(EngineError::Git {
            repo: shown,
            args: args.join(" "),
            message,
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run `git <args>` and report whether it exited 0, for the commands that answer by status (`diff --quiet`).
#[instrument(err, skip(args), fields(args = args.join(" ")))]
pub(crate) fn status(repo: &Path, args: &[&str]) -> Result<bool, EngineError> {
    let shown = repo.display().to_string();
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .map_err(|error| EngineError::Io {
            path: shown.clone(),
            error,
        })?;
    if out.status.success() {
        return Ok(true);
    }
    // `diff --quiet` exits 1 for "differs" and 0 for "same"; anything else is a git failure.
    if out.status.code() == Some(1) {
        return Ok(false);
    }
    let message = String::from_utf8_lossy(&out.stderr);
    let message = message.trim().to_owned();
    if message.contains("not a git repository") {
        return Err(EngineError::NotARepository(shown));
    }
    Err(EngineError::Git {
        repo: shown,
        args: args.join(" "),
        message,
    })
}
