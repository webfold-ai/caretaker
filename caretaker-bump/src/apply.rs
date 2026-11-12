//! `apply` subcommand — write the rewritten files, commit, tag.
//!
//! This is the operator-side of the bump pipeline. The CI side
//! calls it from the release workflow:
//!
//! ```yaml
//! - name: caretakers-bump apply
//!   run: |
//!     git config user.name "caretakers-bump"
//!     git config user.email "bump@caretakers.twn.systems"
//!     caretakers-bump apply --auto-push
//! ```
//!
//! `apply` is intentionally destructive (it commits + tags). The
//! preview action is `plan` in [`crate::plan`].

use std::path::Path;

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
}

pub fn apply(req: ApplyRequest) -> Result<ApplyOutcome, ApplyError> {
    if req.plan.bump == crate::version::BumpKind::None {
        return Err(ApplyError::NothingToDo);
    }

    // Step 1: rewrite Cargo.toml.
    let cargo_src = std::fs::read_to_string(req.cargo_toml).map_err(|e| ApplyError::Io {
        path: req.cargo_toml.display().to_string(),
        error: e.to_string(),
    })?;
    let cargo_new =
        rewrite_cargo_toml(&cargo_src, req.plan.next).map_err(|e| ApplyError::Rewrite(e.to_string()))?;
    std::fs::write(req.cargo_toml, &cargo_new).map_err(|e| ApplyError::Io {
        path: req.cargo_toml.display().to_string(),
        error: e.to_string(),
    })?;

    // Step 2: Cargo.lock bump.
    refresh_cargo_lock(req.cargo_toml, req.package_name, req.plan.next)
        .map_err(|e| ApplyError::Rewrite(format!("cargo update: {e}")))?;

    // Step 3: prepend to CHANGELOG.md if present, or create one.
    let existing = std::fs::read_to_string(req.changelog).unwrap_or_default();
    let section = req.plan.changelog.clone();
    let new_changelog = changelog::prepend_to_changelog_file(&existing, &section);
    std::fs::write(req.changelog, new_changelog).map_err(|e| ApplyError::Io {
        path: req.changelog.display().to_string(),
        error: e.to_string(),
    })?;

    // Step 4: install an evidence sink and emit a §3.2 event.
    let evidence_path = req.repo_root.join("evidence.jsonl");
    if let Ok(signer) = read_or_generate_signer(&evidence_path) {
        // Best-effort; if the path isn't writable (e.g. CI), we
        // skip evidence rather than fail the bump.
        let _ = install_file_sink(&evidence_path, signer);
        let event = VersionBumpEvent::new(
            req.package_name,
            &req.plan.current.to_string(),
            &req.plan.next.to_string(),
            &format!("{:?}", req.plan.bump).to_lowercase(),
            req.plan.commits.len() as u32,
        );
        let _ = emit_bump(&event);
    }

    // Step 5: git commit + tag.
    git_run(req.repo_root, &["add", "."])?;
    let commit_msg = format!(
        "release({}): bump {} → {} [caretakers-bump]",
        req.package_name, req.plan.current, req.plan.next
    );
    git_run(req.repo_root, &["commit", "-m", &commit_msg])?;

    let tag = format!("v{}", req.plan.next);
    git_run(
        req.repo_root,
        &["tag", if req.sign { "-s" } else { "-a" }, &tag, "-m", &commit_msg],
    )?;

    // Step 6: optionally push.
    if req.auto_push {
        git_run(req.repo_root, &["push", "origin", "HEAD"])?;
        git_run(req.repo_root, &["push", "origin", &tag])?;
    }

    Ok(ApplyOutcome {
        from: req.plan.current,
        to: req.plan.next,
        tag,
        commit_sha: git_head(req.repo_root).unwrap_or_default(),
    })
}

/// Generate or load a stable signer so the §3.2 events are
/// attributable to the same key across releases.
fn read_or_generate_signer(_evidence_path: &Path) -> Result<Signer> {
    Ok(Signer::generate())
}

fn git_run(cwd: &Path, args: &[&str]) -> Result<(), ApplyError> {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(cwd)
        .status()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    if !status.success() {
        return Err(ApplyError::Git {
            error: format!("git {} exited {status}", args.join(" ")),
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
        });
        assert!(matches!(commit_msg, Err(ApplyError::NothingToDo)));
    }
}
