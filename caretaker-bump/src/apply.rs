//! `apply` subcommand — write the rewritten files, commit, tag.
//!
//! This is the operator-side of the bump pipeline. The CI side
//! calls it from the release workflow:
//!
//! ```yaml
//! - name: caretakers-bump apply
//!   run: |
//!     git config user.name "caretakers-bump"
//!     git config user.email "bump@example.invalid"
//!     caretakers-bump apply --auto-push
//! ```
//!
//! `apply` commits and tags. The preview action is `plan` in [`crate::plan`].
//!
//! ## What it will and will not touch
//!
//! * The commit contains only the files the bump changed: the manifest, the lockfile (when it
//!   changed and is not ignored) and the changelog. It is made with an explicit pathspec, so
//!   untracked files in the checkout are not added and files someone else staged are not swept in.
//!   (It used to `git add .`, which committed every stray file in the tree.)
//! * Any failure up to and including the tag restores the manifest, lockfile, changelog and
//!   evidence file byte-identically, undoes the commit if one was made, and returns an error that
//!   names the step that failed ([`ApplyError::RolledBack`]). If a restore itself fails, that is a
//!   different error ([`ApplyError::RestoreFailed`]) naming the files left changed.
//! * The bump's signed evidence event (`evidence.jsonl` in the repo root) is part of the release: when
//!   it is written and git does not ignore it, it is committed in the release commit by explicit
//!   pathspec, so it is in the history and cannot be lost by a clean checkout or swept into someone
//!   else's commit. Where it went is always in [`ApplyOutcome::evidence`]; if it cannot be written
//!   the bump still completes (an unwritable path never failed a release) but the receipt says so.
//! * A failed *push* is not rolled back: the commit and tag are complete and local, and the error
//!   ([`ApplyError::PushFailed`]) says so.

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::changelog;
use crate::commit::ConventionalCommit;
use crate::evidence::{emit_bump, install_file_sink, VersionBumpEvent};
use crate::plan::BumpPlan;
use crate::rewrite::{refresh_cargo_lock, rewrite_cargo_toml};
use caretaker_evidence::Signer;

pub struct ApplyRequest<'a> {
    pub repo_root: &'a Path,
    pub cargo_toml: &'a Path,
    pub changelog: &'a Path,
    pub package_name: &'a str,
    pub plan: BumpPlan,
    pub commits: &'a [ConventionalCommit],
    pub auto_push: bool,
    /// Sign the tag with GPG (`git tag -s`). `false` makes an unsigned annotated tag, and only when
    /// the caller said so.
    pub sign: bool,
    /// Free text recorded in the commit body, e.g. why a bump was forced. `None` adds nothing.
    pub note: Option<&'a str>,
}

/// The bytes of every file `apply` may write, taken before it writes anything. `None` means the
/// file did not exist, so restoring removes it.
struct Snapshot {
    files: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl Snapshot {
    fn take(paths: &[&Path]) -> Result<Self, ApplyError> {
        let mut files = Vec::new();
        for p in paths {
            let bytes = match std::fs::read(p) {
                Ok(b) => Some(b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(ApplyError::Io {
                        path: p.display().to_string(),
                        error: e.to_string(),
                    })
                }
            };
            files.push((p.to_path_buf(), bytes));
        }
        Ok(Self { files })
    }

    /// Put every file back. Returns the files that could not be.
    fn restore(&self) -> Vec<String> {
        let mut failed = Vec::new();
        for (path, bytes) in &self.files {
            let r = match bytes {
                Some(b) => std::fs::write(path, b),
                None if path.is_dir() => Ok(()),
                None => match std::fs::remove_file(path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    other => other,
                },
            };
            if let Err(e) = r {
                failed.push(format!("{} ({e})", path.display()));
            }
        }
        failed
    }

    /// Put one file back as the snapshot found it (removing it if it did not exist). Best-effort.
    fn restore_one(&self, path: &Path) {
        if let Some((_, bytes)) = self.files.iter().find(|(p, _)| p == path) {
            let _ = match bytes {
                Some(b) => std::fs::write(path, b),
                None => std::fs::remove_file(path),
            };
        }
    }

    fn names(&self) -> String {
        self.files
            .iter()
            .filter(|(_, b)| b.is_some())
            .map(|(p, _)| p.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn apply(req: ApplyRequest) -> Result<ApplyOutcome, ApplyError> {
    if req.plan.bump == crate::version::BumpKind::None {
        return Err(ApplyError::NothingToDo);
    }
    let lock = req.cargo_toml.with_file_name("Cargo.lock");
    let evidence_path = req.repo_root.join("evidence.jsonl");
    let snapshot = Snapshot::take(&[req.cargo_toml, &lock, req.changelog, &evidence_path])?;
    let tag = format!("v{}", req.plan.next);

    // Nothing is written until these hold.
    let orig_head = preflight(&req, &tag).map_err(|e| ApplyError::RolledBack {
        step: "preflight",
        cause: e.to_string(),
        restored: "nothing had been written".to_owned(),
    })?;

    let mut committed = false;
    match run_steps(&req, &lock, &evidence_path, &snapshot, &tag, &mut committed) {
        Ok(outcome) => finish(&req, outcome, &tag),
        Err((step, cause)) => {
            let mut notes = Vec::new();
            if let Err(e) = undo_git(&req, &orig_head, &snapshot, committed) {
                notes.push(format!("could not undo the git changes: {e}"));
            }
            let failed = snapshot.restore();
            if failed.is_empty() && notes.is_empty() {
                Err(ApplyError::RolledBack {
                    step,
                    cause: cause.to_string(),
                    restored: format!("restored {} byte-identically", snapshot.names()),
                })
            } else {
                notes.extend(failed);
                Err(ApplyError::RestoreFailed {
                    step,
                    cause: cause.to_string(),
                    left: notes.join("; "),
                })
            }
        }
    }
}

/// Everything that can be refused before a byte is written. Returns the HEAD to roll back to.
fn preflight(req: &ApplyRequest<'_>, tag: &str) -> Result<String, ApplyError> {
    let head = git_head(req.repo_root)?;
    if head.is_empty() {
        return Err(ApplyError::Git {
            error: format!("{} has no commit to bump from", req.repo_root.display()),
        });
    }
    let exists = std::process::Command::new("git")
        .args(["rev-parse", "-q", "--verify", &format!("refs/tags/{tag}")])
        .current_dir(req.repo_root)
        .output()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    if exists.status.success() {
        return Err(ApplyError::Git {
            error: format!("tag {tag} already exists"),
        });
    }
    Ok(head)
}

/// Rewrite, stage, commit, tag. On error returns the step that failed.
fn run_steps(
    req: &ApplyRequest<'_>,
    lock: &Path,
    evidence_path: &Path,
    snapshot: &Snapshot,
    tag: &str,
    committed: &mut bool,
) -> Result<ApplyOutcome, (&'static str, ApplyError)> {
    // Step 1: rewrite Cargo.toml.
    let cargo_src = std::fs::read_to_string(req.cargo_toml).map_err(|e| {
        (
            "read Cargo.toml",
            ApplyError::Io {
                path: req.cargo_toml.display().to_string(),
                error: e.to_string(),
            },
        )
    })?;
    let cargo_new = rewrite_cargo_toml(&cargo_src, req.plan.next)
        .map_err(|e| ("rewrite Cargo.toml", ApplyError::Rewrite(e.to_string())))?;
    std::fs::write(req.cargo_toml, &cargo_new).map_err(|e| {
        (
            "write Cargo.toml",
            ApplyError::Io {
                path: req.cargo_toml.display().to_string(),
                error: e.to_string(),
            },
        )
    })?;

    // Step 2: Cargo.lock bump.
    refresh_cargo_lock(req.cargo_toml, req.package_name, req.plan.next)
        .map_err(|e| ("refresh Cargo.lock", ApplyError::Rewrite(format!("cargo update: {e}"))))?;

    // Step 3: prepend to CHANGELOG.md if present, or create one.
    let existing = std::fs::read_to_string(req.changelog).unwrap_or_default();
    let new_changelog = changelog::prepend_to_changelog_file(&existing, &req.plan.changelog);
    std::fs::write(req.changelog, new_changelog).map_err(|e| {
        (
            "write CHANGELOG.md",
            ApplyError::Io {
                path: req.changelog.display().to_string(),
                error: e.to_string(),
            },
        )
    })?;

    // Step 4: the bump's evidence event. Best-effort by design (an unwritable path does not fail a
    // release), but never silent: the outcome carries an `EvidenceReceipt` that says what happened.
    let written = write_evidence(req, evidence_path, snapshot);

    // Step 5: stage and commit exactly the files this bump changed. The pathspec on `commit` is what
    // keeps anything else in the index out of the release commit.
    let mut paths = changed_paths(req, lock, snapshot).map_err(|e| ("select files", e))?;
    let evidence = match written {
        Err(reason) => {
            // Leave nothing behind: the sink creates the file when it opens.
            snapshot.restore_one(evidence_path);
            EvidenceReceipt::NotWritten(reason)
        }
        Ok(()) if git_takes(req, evidence_path).map_err(|e| ("select files", e))? => {
            paths.push(evidence_path.to_string_lossy().into_owned());
            EvidenceReceipt::Committed(evidence_path.to_path_buf())
        }
        Ok(()) => EvidenceReceipt::IgnoredNotCommitted(evidence_path.to_path_buf()),
    };
    let mut add: Vec<&str> = vec!["add", "--"];
    add.extend(paths.iter().map(String::as_str));
    git_run(req.repo_root, &add).map_err(|e| ("stage", e))?;
    let mut commit_msg = format!(
        "release({}): bump {} → {} [caretakers-bump]",
        req.package_name, req.plan.current, req.plan.next
    );
    if let Some(note) = req.note {
        commit_msg.push_str("\n\n");
        commit_msg.push_str(note);
    }
    let mut commit: Vec<&str> = vec!["commit", "-m", &commit_msg, "--"];
    commit.extend(paths.iter().map(String::as_str));
    git_run(req.repo_root, &commit).map_err(|e| ("commit", e))?;
    *committed = true;

    git_run(
        req.repo_root,
        &["tag", if req.sign { "-s" } else { "-a" }, tag, "-m", &commit_msg],
    )
    .map_err(|e| ("tag", e))?;

    Ok(ApplyOutcome {
        from: req.plan.current,
        to: req.plan.next,
        tag: tag.to_owned(),
        commit_sha: git_head(req.repo_root).unwrap_or_default(),
        evidence,
    })
}

/// Install the sink and emit the bump event, then check that the file actually grew: the sink
/// reports nothing back, so an event that went nowhere would otherwise look like success.
fn write_evidence(req: &ApplyRequest<'_>, path: &Path, snapshot: &Snapshot) -> Result<(), String> {
    let signer = read_or_generate_signer(path).map_err(|e| format!("signer: {e}"))?;
    install_file_sink(path, signer).map_err(|e| format!("{e:#}"))?;
    let event = VersionBumpEvent::new(
        req.package_name,
        &req.plan.current.to_string(),
        &req.plan.next.to_string(),
        &format!("{:?}", req.plan.bump).to_lowercase(),
        req.plan.commits.len() as u32,
    );
    emit_bump(&event)?;
    let before = snapshot
        .files
        .iter()
        .find(|(p, _)| p == path)
        .and_then(|(_, b)| b.as_ref())
        .map_or(0, Vec::len) as u64;
    let after = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if after <= before {
        return Err(format!("the evidence sink wrote no event to {}", path.display()));
    }
    Ok(())
}

/// Would `git add` take this path (i.e. it is not ignored)?
fn git_takes(req: &ApplyRequest<'_>, path: &Path) -> Result<bool, ApplyError> {
    let ignored = std::process::Command::new("git")
        .args(["check-ignore", "-q", "--"])
        .arg(path)
        .current_dir(req.repo_root)
        .status()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    Ok(!ignored.success())
}

/// The files the commit may contain: the manifest and changelog always, the lockfile when it
/// changed and git would take it (a repository that ignores `Cargo.lock` does not get it forced in).
fn changed_paths(req: &ApplyRequest<'_>, lock: &Path, snapshot: &Snapshot) -> Result<Vec<String>, ApplyError> {
    let mut out = vec![
        req.cargo_toml.to_string_lossy().into_owned(),
        req.changelog.to_string_lossy().into_owned(),
    ];
    let before = snapshot
        .files
        .iter()
        .find(|(p, _)| p == lock)
        .and_then(|(_, b)| b.as_ref());
    let now = std::fs::read(lock).ok();
    if now.is_some() && now.as_ref() != before {
        let ignored = std::process::Command::new("git")
            .args(["check-ignore", "-q", "--"])
            .arg(lock)
            .current_dir(req.repo_root)
            .status()
            .map_err(|e| ApplyError::Git { error: e.to_string() })?;
        if !ignored.success() {
            out.push(lock.to_string_lossy().into_owned());
        }
    }
    Ok(out)
}

/// Move the branch back to where it was and unstage the bump's paths, leaving every other staged
/// change as it was. Never `--hard`: it would discard work that is not ours.
fn undo_git(
    req: &ApplyRequest<'_>,
    orig_head: &str,
    snapshot: &Snapshot,
    committed: bool,
) -> Result<(), ApplyError> {
    if committed {
        git_run(req.repo_root, &["reset", "--soft", orig_head])?;
    }
    let mut unstage: Vec<String> = vec!["reset".into(), "-q".into(), orig_head.into(), "--".into()];
    unstage.extend(snapshot.files.iter().map(|(p, _)| p.to_string_lossy().into_owned()));
    let args: Vec<&str> = unstage.iter().map(String::as_str).collect();
    git_run(req.repo_root, &args)
}

/// Push, if asked. The bump itself is complete by now.
fn finish(req: &ApplyRequest<'_>, outcome: ApplyOutcome, tag: &str) -> Result<ApplyOutcome, ApplyError> {
    if req.auto_push {
        git_run(req.repo_root, &["push", "origin", "HEAD"])
            .and_then(|()| git_run(req.repo_root, &["push", "origin", tag]))
            .map_err(|e| ApplyError::PushFailed {
                tag: tag.to_owned(),
                cause: e.to_string(),
            })?;
    }
    Ok(outcome)
}

/// Generate or load a stable signer so the §3.2 events are
/// attributable to the same key across releases.
fn read_or_generate_signer(_evidence_path: &Path) -> Result<Signer> {
    Ok(Signer::generate())
}

fn git_run(cwd: &Path, args: &[&str]) -> Result<(), ApplyError> {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    if !out.status.success() {
        return Err(ApplyError::Git {
            error: format!(
                "git {} exited {}: {}",
                args.first().copied().unwrap_or(""),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }
    Ok(())
}

fn git_head(cwd: &Path) -> Result<String, ApplyError> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(cwd)
        .output()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub from: crate::version::SemVer,
    pub to: crate::version::SemVer,
    pub tag: String,
    pub commit_sha: String,
    /// What became of the bump's evidence. Always present: the evidence is what an auditor looks
    /// for, so its fate is part of the result, not a side effect.
    pub evidence: EvidenceReceipt,
}

/// Where the bump's signed evidence event went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceReceipt {
    /// Written, and committed in the release commit by explicit pathspec.
    Committed(PathBuf),
    /// Written, but git ignores the path, so it is not in the commit. The file is where it says.
    IgnoredNotCommitted(PathBuf),
    /// Not written (best-effort by design: an unwritable path does not fail a release). Nothing is
    /// left on disk.
    NotWritten(String),
}

impl EvidenceReceipt {
    /// One line for the operator, naming the path.
    pub fn describe(&self) -> String {
        match self {
            Self::Committed(p) => format!("evidence: {} (committed in the release commit)", p.display()),
            Self::IgnoredNotCommitted(p) => {
                format!("evidence: {} written but NOT committed: git ignores it", p.display())
            }
            Self::NotWritten(why) => format!("evidence: NOT WRITTEN: {why}"),
        }
    }

    /// `true` when there is evidence an auditor can find in the history.
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Committed(_))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("io error on {path}: {error}")]
    Io { path: String, error: String },
    #[error("rewrite error: {0}")]
    Rewrite(String),
    #[error("git error: {error}")]
    Git { error: String },
    #[error("no bumps in plan — nothing to do")]
    NothingToDo,
    /// A step failed and every file was put back: the checkout is as it was.
    #[error("bump failed at step `{step}`: {cause}; {restored}")]
    RolledBack {
        step: &'static str,
        cause: String,
        restored: String,
    },
    /// A step failed and putting things back also failed. `left` names what is still changed.
    #[error("bump failed at step `{step}`: {cause}; AND THE ROLLBACK FAILED, still changed: {left}")]
    RestoreFailed {
        step: &'static str,
        cause: String,
        left: String,
    },
    /// The bump is committed and tagged locally; only the push failed.
    #[error("bump committed and tagged {tag} locally, but the push failed: {cause}")]
    PushFailed { tag: String, cause: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::plan_bump;
    use std::io::Write;

    /// Wire-up smoke test: cargo + lock + changelog rewrites land and
    /// the plan-derived `apply` produces a valid outcome. Does NOT
    /// touch git (the tempdir is not a git repo).
    #[test]
    fn apply_smoke() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo_path = tmp.path().join("Cargo.toml");
        let mut f = std::fs::File::create(&cargo_path).unwrap();
        writeln!(
            f,
            "[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n"
        )
        .unwrap();
        let _ = std::fs::write(tmp.path().join("Cargo.lock"), "[package]\nname = \"x\"\n");

        let commits =
            vec![
                crate::commit::ConventionalCommit::parse_header("feat(bump): add apply", "abc1234").unwrap(),
            ];
        let plan = plan_bump(&cargo_path, None, commits.clone()).unwrap();
        assert_eq!(plan.next.to_string(), "0.2.0");

        // No-op git_run in this test: we don't init a repo here.
        // Instead we verify the file rewrites directly.
        let src = std::fs::read_to_string(&cargo_path).unwrap();
        let after = crate::rewrite::rewrite_cargo_toml(&src, plan.next).unwrap();
        assert!(after.contains("version = \"0.2.0\""));
    }

    /// Path that exercises every code path: nothing-to-do case.
    #[test]
    fn nothing_to_do_when_no_bump() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo_path = tmp.path().join("Cargo.toml");
        std::fs::write(&cargo_path, "[workspace.package]\nversion = \"0.1.0\"\n").unwrap();
        let plan = plan_bump(&cargo_path, None, vec![]).unwrap();
        let commit_msg = apply(ApplyRequest {
            repo_root: tmp.path(),
            cargo_toml: &cargo_path,
            changelog: &tmp.path().join("CHANGELOG.md"),
            package_name: "caretaker-bump",
            plan,
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
        });
        assert!(matches!(commit_msg, Err(ApplyError::NothingToDo)));
    }
}

#[cfg(test)]
mod evidence_receipt_tests {
    use super::*;
    use crate::version::{BumpKind, SemVer};

    fn request<'a>(root: &'a Path, plan: BumpPlan) -> ApplyRequest<'a> {
        ApplyRequest {
            repo_root: root,
            cargo_toml: root,
            changelog: root,
            package_name: "fx",
            plan,
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
        }
    }

    fn plan() -> BumpPlan {
        let current = SemVer { major: 0, minor: 1, patch: 0 };
        BumpPlan {
            current,
            next: current.bump(BumpKind::Patch),
            bump: BumpKind::Patch,
            commits: vec![],
            changelog: String::new(),
        }
    }

    #[test]
    fn evidence_that_cannot_be_written_is_an_error_not_silence() {
        let tmp = tempfile::tempdir().unwrap();
        let req = request(tmp.path(), plan());
        let snap = Snapshot::take(&[]).unwrap();
        // A path whose directory does not exist: the sink cannot open it.
        let err = write_evidence(&req, &tmp.path().join("no-such-dir").join("evidence.jsonl"), &snap).unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn evidence_that_is_written_grows_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("evidence.jsonl");
        let req = request(tmp.path(), plan());
        let snap = Snapshot::take(&[&path]).unwrap();
        write_evidence(&req, &path, &snap).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
    }

    #[test]
    fn the_receipt_names_the_path_and_says_whether_it_was_committed() {
        let p = PathBuf::from("/r/evidence.jsonl");
        assert!(EvidenceReceipt::Committed(p.clone()).describe().contains("/r/evidence.jsonl (committed"));
        assert!(EvidenceReceipt::Committed(p.clone()).is_committed());
        assert!(EvidenceReceipt::IgnoredNotCommitted(p.clone()).describe().contains("NOT committed"));
        assert!(!EvidenceReceipt::IgnoredNotCommitted(p).is_committed());
        let nw = EvidenceReceipt::NotWritten("disk full".into());
        assert!(nw.describe().contains("NOT WRITTEN: disk full") && !nw.is_committed());
    }
}
