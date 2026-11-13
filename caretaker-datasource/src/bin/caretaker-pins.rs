//! `caretaker-pins` — keep `git` dependency pins current.
//!
//! ```text
//! caretaker-pins check  [--root DIR|Cargo.toml]... [--prefer-tags] [--exclude NAME]... [--json]
//! caretaker-pins apply  [same options]  [--update-lock] [--commit]
//! caretaker-pins package [--root DIR|Cargo.toml]      print the root [package].name (exit 1 if none)
//! ```
//!
//! `check` exits 1 when any pin is stale (so CI and a scheduler can act on it), 2 when nothing is
//! stale but a remote could not be read, 0 otherwise. `apply` rewrites the manifests, optionally
//! refreshes `Cargo.lock` for the bumped crates (`--update-lock`, as `cargo update -p … --precise
//! <commit>`, the only resolver call `AGENTS.md` allows), and optionally commits as
//! `fix(deps): …` (`--commit`) — a conventional commit that `caretakers-bump` turns into a patch
//! release, so a dependency change is always a new version.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use caretaker_datasource::gitref::GitRefDatasource;
use caretaker_datasource::pins::{self, GitPin, Policy, Verdict};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(name = "caretaker-pins", version, about = "Keep git dependency pins current")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Report stale pins. Changes nothing.
    Check(Common),
    /// Print a manifest's `[package].name`, read with a TOML parser. Exits 1 when it has none.
    Package {
        /// A directory (its Cargo.toml) or a Cargo.toml.
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Rewrite stale pins in their manifests.
    Apply {
        #[command(flatten)]
        common: Common,
        /// Run `cargo update -p <crate>` next to each changed manifest.
        #[arg(long)]
        update_lock: bool,
        /// Commit the change as `fix(deps): …` in each repository touched.
        #[arg(long)]
        commit: bool,
    },
}

#[derive(Args)]
struct Common {
    /// A directory (every Cargo.toml under it) or a single Cargo.toml. Repeatable.
    #[arg(long, default_value = ".")]
    root: Vec<PathBuf>,
    /// Convert a `rev` to the newest semver tag when a release sits on the remote's tip.
    #[arg(long)]
    prefer_tags: bool,
    /// Dependency or crate names never to touch. Repeatable.
    #[arg(long)]
    exclude: Vec<String>,
    /// Print machine-readable JSON instead of text.
    #[arg(long)]
    json: bool,
    /// The git executable.
    #[arg(long, env = "CARETAKER_GIT", default_value = "git")]
    git: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let (common, apply, update_lock, commit) = match cli.cmd {
        Cmd::Package { root } => return package(&root),
        Cmd::Check(c) => (c, false, false, false),
        Cmd::Apply {
            common,
            update_lock,
            commit,
        } => (common, true, update_lock, commit),
    };
    match run(&common, apply, update_lock, commit).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("caretaker-pins: {e}");
            ExitCode::from(3)
        }
    }
}

fn package(root: &Path) -> ExitCode {
    let manifest = if root.is_dir() {
        root.join("Cargo.toml")
    } else {
        root.to_path_buf()
    };
    match pins::package_name(&manifest) {
        Ok(Some(name)) => {
            println!("{name}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::from(1),
        Err(e) => {
            eprintln!("caretaker-pins: {e}");
            ExitCode::from(3)
        }
    }
}

async fn run(c: &Common, apply: bool, update_lock: bool, commit: bool) -> Result<ExitCode, String> {
    let mut all: Vec<GitPin> = Vec::new();
    for root in &c.root {
        // Absolute from here on: the git and cargo calls below run in other directories, where a
        // path relative to this one would name the wrong file (or a nested one that exists).
        let root = root
            .canonicalize()
            .map_err(|e| format!("{}: {e}", root.display()))?;
        let found = if root.is_dir() {
            pins::scan_tree(&root)
        } else {
            pins::scan_manifest(&root)
        };
        all.extend(found.map_err(|e| e.to_string())?);
    }
    let policy = Policy {
        prefer_tags: c.prefer_tags,
        exclude: c.exclude.clone(),
        ..Policy::default()
    };
    let plan = pins::resolve(all, &GitRefDatasource::with_git(c.git.clone()), &policy).await;

    let stale = plan
        .iter()
        .filter(|(_, v)| matches!(v, Verdict::Stale { .. }))
        .count();
    let unreachable = plan
        .iter()
        .filter(|(_, v)| matches!(v, Verdict::Unreachable { .. }))
        .count();

    if c.json {
        let rows: Vec<_> = plan
            .iter()
            .map(|(p, v)| serde_json::json!({ "pin": p, "decision": v }))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
        );
    } else {
        for (pin, verdict) in &plan {
            print_row(pin, verdict);
        }
        println!("{} pins: {stale} stale, {unreachable} unreachable", plan.len());
    }

    if !apply {
        return Ok(if stale > 0 {
            ExitCode::from(1)
        } else if unreachable > 0 {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        });
    }

    if commit {
        refuse_staged_work(&plan)?;
    }
    let changed = pins::apply(&plan).map_err(|e| e.to_string())?;
    for m in &changed {
        eprintln!("rewrote {}", m.display());
    }
    if update_lock {
        let mut done = BTreeSet::new();
        for (pin, v) in &plan {
            let Verdict::Stale { to, .. } = v else { continue };
            if !changed.contains(&pin.manifest) || !done.insert((dir_of(&pin.manifest), pin.package.clone()))
            {
                continue;
            }
            // `cargo update -p <crate> --precise <commit>` is the sanctioned way to move a locked
            // source; without a commit to name there is nothing precise to ask for.
            let Some(commit_sha) = &to.commit else {
                eprintln!(
                    "warning: no commit known for {}; refresh Cargo.lock yourself",
                    pin.package
                );
                continue;
            };
            let ok = Command::new("cargo")
                .current_dir(dir_of(&pin.manifest))
                .args(["update", "-p", &pin.package, "--precise", commit_sha])
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                eprintln!(
                    "warning: `cargo update -p {} --precise {}` failed in {}; refresh Cargo.lock yourself",
                    pin.package,
                    commit_sha,
                    dir_of(&pin.manifest).display()
                );
            }
        }
    }
    if commit {
        commit_changes(&plan, &changed)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn dir_of(manifest: &Path) -> PathBuf {
    manifest
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn print_row(pin: &GitPin, verdict: &Verdict) {
    let from = pin
        .value
        .as_deref()
        .map_or_else(|| "(floating)".to_owned(), |v| v.chars().take(12).collect());
    let at = format!("{} [{}]", pin.package, pin.manifest.display());
    match verdict {
        Verdict::Current => println!("ok         {at}  {from}"),
        Verdict::Floating => println!("floating   {at}"),
        Verdict::Stale { to, why } => {
            let new: String = to.value.chars().take(12).collect();
            println!("STALE      {at}  {from} -> {new}  ({why})");
        }
        Verdict::Unreachable { detail } => println!("UNREACHABLE {at}  {detail}"),
        Verdict::Skipped { why } => println!("skipped    {at}  ({why})"),
    }
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// The repository root containing `manifest`.
fn toplevel(manifest: &Path) -> Result<PathBuf, String> {
    git(&dir_of(manifest), &["rev-parse", "--show-toplevel"]).map(PathBuf::from)
}

/// The lockfile Cargo uses for `manifest`: the nearest `Cargo.lock` at or above it, not above the
/// repository root. For a workspace member that is the workspace root's, not a sibling file.
fn lockfile_for(manifest: &Path, repo: &Path) -> Option<PathBuf> {
    let mut dir = dir_of(manifest);
    loop {
        let candidate = dir.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        if dir == repo || !dir.pop() {
            return None;
        }
    }
}

/// Refuse to commit on top of someone's staged work: a `fix(deps)` commit must contain the pin
/// update and nothing else, and this tool must not silently take what a person staged.
fn refuse_staged_work(plan: &[(GitPin, Verdict)]) -> Result<(), String> {
    let mut repos = BTreeSet::new();
    for (pin, v) in plan {
        if matches!(v, Verdict::Stale { .. }) {
            repos.insert(toplevel(&pin.manifest)?);
        }
    }
    for repo in repos {
        let staged = Command::new("git")
            .current_dir(&repo)
            .args(["diff", "--cached", "--quiet"])
            .status()
            .map_err(|e| e.to_string())?;
        if !staged.success() {
            return Err(format!(
                "{} has staged changes; commit or unstage them first (nothing was modified)",
                repo.display()
            ));
        }
    }
    Ok(())
}

/// One `fix(deps): …` commit per git repository that had a manifest rewritten, containing only the
/// manifests and the lockfile (`git commit --only`).
fn commit_changes(plan: &[(GitPin, Verdict)], changed: &[PathBuf]) -> Result<(), String> {
    let mut repos: std::collections::BTreeMap<PathBuf, Vec<&PathBuf>> = std::collections::BTreeMap::new();
    for m in changed {
        repos.entry(toplevel(m)?).or_default().push(m);
    }
    for (repo, manifests) in repos {
        let mut lines: Vec<String> = Vec::new();
        let mut names = BTreeSet::new();
        for (pin, v) in plan {
            if let Verdict::Stale { to, .. } = v {
                if manifests.contains(&&pin.manifest) {
                    names.insert(pin.package.clone());
                    let old = pin.value.as_deref().unwrap_or("-");
                    lines.push(format!(
                        "- {}: {} -> {}",
                        pin.package,
                        old.chars().take(12).collect::<String>(),
                        to.value.chars().take(12).collect::<String>()
                    ));
                }
            }
        }
        let names: Vec<String> = names.into_iter().collect();
        let subject = if names.len() > 4 {
            format!("fix(deps): bump {} git dependencies to their latest", names.len())
        } else {
            format!("fix(deps): bump {} to latest", names.join(", "))
        };
        lines.sort();
        lines.dedup();
        let message = format!("{subject}\n\n{}\n", lines.join("\n"));

        let mut paths: BTreeSet<String> = BTreeSet::new();
        for m in &manifests {
            paths.insert(m.display().to_string());
            if let Some(lock) = lockfile_for(m, &repo) {
                paths.insert(lock.display().to_string());
            }
        }
        let paths: Vec<String> = paths.into_iter().collect();
        let mut add = vec!["add", "--"];
        add.extend(paths.iter().map(String::as_str));
        git(&repo, &add)?;
        let mut commit = vec!["commit", "-q", "--only", "-m", &message, "--"];
        commit.extend(paths.iter().map(String::as_str));
        git(&repo, &commit)?;
        eprintln!("committed in {}: {subject}", repo.display());
    }
    Ok(())
}
