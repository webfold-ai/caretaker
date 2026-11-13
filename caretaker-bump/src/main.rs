//! `caretakers-bump` CLI entrypoint.
//!
//! Subcommands:
//!   - `plan`  — dry-run; print the next version + the changelog
//!     section draft as JSON or text.
//!   - `apply` — rewrite Cargo.toml/Cargo.lock/CHANGELOG.md, commit,
//!     tag, optionally push. Used by the release workflow.
//!   - `tag`   — tag an existing commit without rewriting files.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;

use caretaker_bump::apply::{apply, ApplyRequest};
use caretaker_bump::commit::{from_git_log, ConventionalCommit};
use caretaker_bump::plan::{plan_bump, BumpPlan};
use caretaker_bump::version::SemVer;

#[derive(Debug, Parser)]
#[command(
    name = "caretakers-bump",
    about = "caretakers' internal replacement for release-plz. Conventional-commit → semver bump + Cargo.toml/lockfile/CHANGELOG.md rewrite + git tag.",
    version
)]
struct Cli {
    /// Repository root. Defaults to `.`.
    #[arg(long, env = "CARETAKERS_BUMP_REPO", default_value = ".")]
    repo: PathBuf,

    /// Path to the workspace `Cargo.toml` relative to `--repo`.
    #[arg(long, default_value = "Cargo.toml")]
    cargo_toml: PathBuf,

    /// Path to `CHANGELOG.md` relative to `--repo`.
    #[arg(long, default_value = "CHANGELOG.md")]
    changelog: PathBuf,

    /// Crate name to tag the version bump on (must match
    /// `[package] name`).
    #[arg(long, env = "CARETAKERS_BUMP_PACKAGE")]
    package: String,

    /// Create unsigned annotated tags instead of GPG-signed ones. Signing stays the default:
    /// an unsigned release must be asked for, never fallen back to.
    #[arg(long, env = "CARETAKERS_BUMP_NO_SIGN", value_parser = clap::builder::BoolishValueParser::new())]
    no_sign: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Print the would-be version + changelog. No mutation.
    Plan {
        /// Optional existing release tag, e.g. `v0.1.0`. If
        /// omitted, we read it off the latest reachable tag.
        #[arg(long)]
        from_version: Option<String>,

        /// Git revision range to consider, e.g. `v0.1.0..HEAD`. Defaults to everything since the
        /// latest tag (or all of `HEAD` when there is no tag yet).
        #[arg(long)]
        range: Option<String>,

        /// Render JSON instead of text.
        #[arg(long)]
        json: bool,
    },

    /// Apply the planned bump: rewrite files, commit, tag.
    Apply {
        /// Pass `--auto-push` to also push the commit + tag.
        #[arg(long)]
        auto_push: bool,

        /// Force a specific bump kind, ignoring commits.
        #[arg(long, value_parser = ["none", "patch", "minor", "major"])]
        force: Option<String>,

        /// Conventional-commit range to consider. Defaults to everything since the latest tag (or
        /// all of `HEAD` when there is no tag yet).
        #[arg(long)]
        range: Option<String>,

        /// Skip the evidence emission (debug only).
        #[arg(long)]
        no_evidence: bool,
    },

    /// Tag an existing commit without rewriting files.
    Tag {
        /// The version to tag (e.g. `0.1.1`).
        #[arg(long)]
        version: String,

        /// Push the tag.
        #[arg(long)]
        push: bool,
    },
}

#[derive(Debug, Serialize)]
struct PlanOutput<'a> {
    current: &'a SemVer,
    next: SemVer,
    bump: String,
    commits: usize,
    changelog: &'a str,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut cargo_path = cli.cargo_toml.clone();
    let mut changelog_path = cli.changelog.clone();
    if cargo_path.is_relative() {
        cargo_path = cli.repo.join(cargo_path);
    }
    if changelog_path.is_relative() {
        changelog_path = cli.repo.join(changelog_path);
    }

    match cli.cmd {
        Cmd::Plan {
            from_version,
            range,
            json,
        } => {
            let from_version = match from_version {
                Some(v) => Some(SemVer::parse(v.trim_start_matches('v'))?),
                None => latest_tag(&cli.repo)?,
            };
            let range = release_range(&cli.repo, range)?;
            let log = git_log(&cli.repo, &range)?;
            let commits: Vec<ConventionalCommit> = log
                .into_iter()
                .filter(|c| c.scope.as_deref() != Some("meta"))
                .collect();
            let plan = plan_bump(&cargo_path, from_version, commits)?;
            if json {
                let out = PlanOutput {
                    current: &plan.current,
                    next: plan.next,
                    bump: format!("{:?}", plan.bump).to_lowercase(),
                    commits: plan.commits.len(),
                    changelog: &plan.changelog,
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("current version: {}", plan.current);
                println!("next version:    {}", plan.next);
                println!("bump:            {}", format!("{:?}", plan.bump).to_lowercase());
                println!("commits:         {}", plan.commits.len());
                println!();
                println!("---");
                println!();
                print!("{}", plan.changelog);
            }
        }
        Cmd::Apply {
            auto_push,
            force,
            range,
            no_evidence,
        } => {
            let _ = no_evidence; // currently unused; reserved for test mode
            let from_version = latest_tag(&cli.repo)?;
            let range = release_range(&cli.repo, range)?;
            let log = git_log(&cli.repo, &range)?;
            let commits: Vec<ConventionalCommit> = log;
            let plan = plan_bump(&cargo_path, from_version, commits.clone())?;

            let final_plan = match force {
                Some(s) => {
                    use caretaker_bump::version::BumpKind;
                    let kind = match s.as_str() {
                        "none" => BumpKind::None,
                        "patch" => BumpKind::Patch,
                        "minor" => BumpKind::Minor,
                        "major" => BumpKind::Major,
                        _ => unreachable!(),
                    };
                    BumpPlan {
                        current: plan.current,
                        next: plan.current.bump(kind),
                        bump: kind,
                        commits: plan.commits,
                        changelog: plan.changelog,
                    }
                }
                None => plan,
            };
            let outcome = apply(ApplyRequest {
                repo_root: &cli.repo,
                cargo_toml: &cargo_path,
                changelog: &changelog_path,
                package_name: &cli.package,
                plan: final_plan.clone(),
                commits: &final_plan.commits,
                auto_push,
                sign: !cli.no_sign,
            })?;
            println!(
                "bumped {} {} → {} (tag {})",
                cli.package, outcome.from, outcome.to, outcome.tag
            );
        }
        Cmd::Tag { version, push } => {
            let v = SemVer::parse(&version)?;
            let tag = format!("v{v}");
            let status = std::process::Command::new("git")
                .arg("tag")
                .arg(if cli.no_sign { "-a" } else { "-s" })
                .arg(&tag)
                .arg("-m")
                .arg(format!("release({}): tag {v}", cli.package))
                .current_dir(&cli.repo)
                .status()
                .context("git tag")?;
            if !status.success() {
                anyhow::bail!("git tag failed");
            }
            if push {
                let status = std::process::Command::new("git")
                    .arg("push")
                    .arg("origin")
                    .arg(&tag)
                    .current_dir(&cli.repo)
                    .status()
                    .context("git push")?;
                if !status.success() {
                    anyhow::bail!("git push failed");
                }
            }
            println!("tagged {tag}");
        }
    }
    Ok(())
}

/// The commits a release considers: the caller's range if given, otherwise everything since the
/// latest tag, otherwise all of `HEAD`.
///
/// Defaulting to all of `HEAD` while also reading the latest tag was a bug: every run re-counted
/// the whole history, so one old `feat:` made every later run a minor bump and a bump was never
/// idempotent.
fn release_range(repo_root: &std::path::Path, explicit: Option<String>) -> Result<String> {
    if let Some(r) = explicit {
        return Ok(r);
    }
    Ok(latest_tag_name(repo_root)?.map_or_else(|| "HEAD".to_owned(), |t| format!("{t}..HEAD")))
}

/// The nearest reachable tag, as written (`v0.1.0`).
fn latest_tag_name(repo_root: &std::path::Path) -> Result<Option<String>> {
    let out = std::process::Command::new("git")
        .args(["describe", "--tags", "--abbrev=0"])
        .current_dir(repo_root)
        .output()
        .context("git describe")?;
    if !out.status.success() {
        return Ok(None);
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok(if s.is_empty() { None } else { Some(s) })
}

fn latest_tag(repo_root: &std::path::Path) -> Result<Option<SemVer>> {
    let out = std::process::Command::new("git")
        .args(["describe", "--tags", "--abbrev=0"])
        .current_dir(repo_root)
        .output()
        .context("git describe")?;
    if !out.status.success() {
        return Ok(None);
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    Ok(Some(SemVer::parse(s)?))
}

fn git_log(repo_root: &std::path::Path, range: &str) -> Result<Vec<ConventionalCommit>> {
    let out = std::process::Command::new("git")
        .args(["log", "-z", "--pretty=format:%H%x00%s%x00%b%x00%x00", range])
        .current_dir(repo_root)
        .output()
        .context("git log")?;
    if !out.status.success() {
        anyhow::bail!("git log failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok(from_git_log(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &std::path::Path, args: &[&str]) {
        let st = std::process::Command::new("git")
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
}
