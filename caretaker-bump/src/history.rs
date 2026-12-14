//! Reading release history out of a git checkout: the latest tag, the commit range a release
//! considers, and the conventional commits inside it.
//!
//! These lived in the `caretakers-bump` binary's `main.rs`. They are here so that the binary and
//! `caretakerctl bump` call one copy.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use tracing::instrument;

use crate::commit::{from_git_log, ConventionalCommit};
use crate::version::{SemVer, VersionError};

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    #[error("could not run git {what}: {error}")]
    Spawn { what: &'static str, error: String },
    #[error("git log {range} failed: {stderr}")]
    Log { range: String, stderr: String },
    #[error("git ls-remote --tags {remote} failed: {stderr}")]
    RemoteTags { remote: String, stderr: String },
    #[error("latest tag {tag:?} is not a version: {source}")]
    Tag {
        tag: String,
        #[source]
        source: VersionError,
    },
}

/// The commits a release considers: the caller's range if given, otherwise everything since the
/// latest tag, otherwise all of `HEAD`.
///
/// Defaulting to all of `HEAD` while also reading the latest tag was a bug: every run re-counted
/// the whole history, so one old `feat:` made every later run a minor bump and a bump was never
/// idempotent.
#[instrument(err, skip(explicit))]
pub fn release_range(repo_root: &Path, explicit: Option<String>) -> Result<String, HistoryError> {
    if let Some(r) = explicit {
        return Ok(r);
    }
    Ok(latest_tag_name(repo_root)?.map_or_else(|| "HEAD".to_owned(), |t| format!("{t}..HEAD")))
}

/// The nearest reachable tag, as written (`v0.1.0`).
#[instrument(err)]
pub fn latest_tag_name(repo_root: &Path) -> Result<Option<String>, HistoryError> {
    let out = Command::new("git")
        .args(["describe", "--tags", "--abbrev=0"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| HistoryError::Spawn {
            what: "describe",
            error: e.to_string(),
        })?;
    if !out.status.success() {
        return Ok(None);
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok(if s.is_empty() { None } else { Some(s) })
}

/// The nearest reachable tag parsed as a version.
#[instrument(err)]
pub fn latest_tag(repo_root: &Path) -> Result<Option<SemVer>, HistoryError> {
    match latest_tag_name(repo_root)? {
        None => Ok(None),
        Some(tag) => SemVer::parse(&tag)
            .map(Some)
            .map_err(|source| HistoryError::Tag { tag, source }),
    }
}

/// Parse `git ls-remote --tags` stdout into tag names (peeling `^{}` suffixes on annotated tags).
pub fn parse_ls_remote_tags(stdout: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in stdout.lines() {
        let Some((_, ref_name)) = line.split_once('\t') else {
            continue;
        };
        let Some(tag) = ref_name.trim().strip_prefix("refs/tags/") else {
            continue;
        };
        let peeled = tag.strip_suffix("^{}").unwrap_or(tag);
        if !peeled.is_empty() {
            out.insert(peeled.to_owned());
        }
    }
    out
}

/// List every tag currently on `remote` via `git ls-remote --tags <remote>`.
///
/// Fails closed if the remote cannot be reached or does not exist; never silently falls back to an
/// empty set or local tags.
#[instrument(err)]
pub fn remote_git_tags(repo_root: &Path, remote: &str) -> Result<BTreeSet<String>, HistoryError> {
    let out = Command::new("git")
        .args(["ls-remote", "--tags", remote])
        .env("GIT_TERMINAL_PROMPT", "0")
        .current_dir(repo_root)
        .output()
        .map_err(|e| HistoryError::Spawn {
            what: "ls-remote",
            error: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(HistoryError::RemoteTags {
            remote: remote.to_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        });
    }
    Ok(parse_ls_remote_tags(&String::from_utf8_lossy(&out.stdout)))
}

/// The conventional commits in `range`, newest first.
#[instrument(err)]
pub fn git_log(repo_root: &Path, range: &str) -> Result<Vec<ConventionalCommit>, HistoryError> {
    let out = Command::new("git")
        .args(["log", "-z", "--pretty=format:%H%x00%s%x00%b%x00%x00", range])
        .current_dir(repo_root)
        .output()
        .map_err(|e| HistoryError::Spawn {
            what: "log",
            error: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(HistoryError::Log {
            range: range.to_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(from_git_log(&String::from_utf8_lossy(&out.stdout)))
}

/// Everything `plan` needs to know about a checkout's history, in one call: the version of the
/// latest tag and the commits since it (or in `explicit_range`). Commits scoped `meta` are release
/// bookkeeping and do not count towards a bump.
#[instrument(err, skip(explicit_range))]
pub fn commits_for_plan(
    repo_root: &Path,
    explicit_range: Option<String>,
) -> Result<(Option<SemVer>, Vec<ConventionalCommit>), HistoryError> {
    let from = latest_tag(repo_root)?;
    let range = release_range(repo_root, explicit_range)?;
    let commits = git_log(repo_root, &range)?
        .into_iter()
        .filter(|c| c.scope.as_deref() != Some("meta"))
        .collect();
    Ok((from, commits))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let st = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?}");
    }

    #[test]
    fn the_default_range_starts_at_the_latest_tag() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        git(d, &["init", "-q", "-b", "main"]);
        // No tag yet: everything counts.
        git(d, &["commit", "-q", "--allow-empty", "-m", "feat: first"]);
        assert_eq!(release_range(d, None).unwrap(), "HEAD");

        git(d, &["tag", "v0.1.0"]);
        git(d, &["commit", "-q", "--allow-empty", "-m", "fix(deps): bump x"]);
        assert_eq!(release_range(d, None).unwrap(), "v0.1.0..HEAD");
        let log = git_log(d, &release_range(d, None).unwrap()).unwrap();
        assert_eq!(
            log.len(),
            1,
            "the feat before the tag must not be counted again: {log:?}"
        );

        // An explicit range always wins.
        assert_eq!(release_range(d, Some("HEAD".into())).unwrap(), "HEAD");
    }

    #[test]
    fn commits_for_plan_drops_meta_scope_and_reports_the_tag() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["commit", "-q", "--allow-empty", "-m", "feat: first"]);
        git(d, &["tag", "v0.2.0"]);
        git(d, &["commit", "-q", "--allow-empty", "-m", "fix: real"]);
        git(
            d,
            &["commit", "-q", "--allow-empty", "-m", "chore(meta): bookkeeping"],
        );
        let (from, commits) = commits_for_plan(d, None).unwrap();
        assert_eq!(from, Some(SemVer::parse("0.2.0").unwrap()));
        assert_eq!(commits.len(), 1, "{commits:?}");
    }

    #[test]
    fn a_range_git_rejects_is_an_error_not_an_empty_log() {
        let tmp = tempfile::tempdir().unwrap();
        git(tmp.path(), &["init", "-q", "-b", "main"]);
        assert!(git_log(tmp.path(), "no-such-ref..HEAD").is_err());
    }

    #[test]
    fn parse_ls_remote_tags_peels_annotated_tags() {
        let raw = "aaa\trefs/tags/v0.1.0\nbbb\trefs/tags/v0.1.0^{}\nccc\trefs/tags/v0.1.1\n";
        let tags = parse_ls_remote_tags(raw);
        assert_eq!(
            tags.into_iter().collect::<Vec<_>>(),
            vec!["v0.1.0".to_owned(), "v0.1.1".to_owned()]
        );
    }

    #[test]
    fn remote_git_tags_reads_local_bare_remote_and_fails_on_missing_remote() {
        let remote = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        git(remote.path(), &["init", "-q", "--bare"]);
        git(work.path(), &["init", "-q", "-b", "main"]);
        git(
            work.path(),
            &["remote", "add", "origin", remote.path().to_str().unwrap()],
        );
        git(
            work.path(),
            &["commit", "-q", "--allow-empty", "-m", "feat: init"],
        );
        git(work.path(), &["tag", "-a", "v0.1.0", "-m", "release 0.1.0"]);
        git(work.path(), &["push", "-q", "origin", "main", "--tags"]);

        let tags = remote_git_tags(work.path(), "origin").unwrap();
        assert!(tags.contains("v0.1.0"));
        assert!(!tags.contains("v0.2.0"));
        assert!(remote_git_tags(work.path(), "no-such-remote").is_err());
    }
}
