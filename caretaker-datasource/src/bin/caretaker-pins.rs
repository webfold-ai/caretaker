//! `caretaker-pins` — keep `git` dependency pins current.
//!
//! ```text
//! caretaker-pins check  [--root DIR|Cargo.toml]... [--prefer-tags] [--exclude NAME]... [--json]
//! caretaker-pins apply  [same options]  [--update-lock] [--commit]
//! ```
//!
//! `check` exits 1 when any pin is stale (so CI and a scheduler can act on it), 2 when nothing is
//! stale but a remote could not be read, 0 otherwise. `apply` rewrites the manifests, optionally
//! refreshes `Cargo.lock` for the bumped crates (`--update-lock`), and optionally commits as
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
        Cmd::Check(c) => (c, false, false, false),
        Cmd::Apply { common, update_lock, commit } => (common, true, update_lock, commit),
    };
    match run(&common, apply, update_lock, commit).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("caretaker-pins: {e}");
            ExitCode::from(3)
        }
    }
}

async fn run(c: &Common, apply: bool, update_lock: bool, commit: bool) -> Result<ExitCode, String> {
    let mut all: Vec<GitPin> = Vec::new();
    for root in &c.root {
        let found = if root.is_dir() { pins::scan_tree(root) } else { pins::scan_manifest(root) };
        all.extend(found.map_err(|e| e.to_string())?);
    }
    let policy = Policy { prefer_tags: c.prefer_tags, exclude: c.exclude.clone(), ..Policy::default() };
    let plan = pins::resolve(all, &GitRefDatasource::with_git(c.git.clone()), &policy).await;

    let stale = plan.iter().filter(|(_, v)| matches!(v, Verdict::Stale { .. })).count();
    let unreachable = plan.iter().filter(|(_, v)| matches!(v, Verdict::Unreachable { .. })).count();

    if c.json {
        let rows: Vec<_> = plan.iter().map(|(p, v)| serde_json::json!({ "pin": p, "decision": v })).collect();
        println!("{}", serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?);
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

    let changed = pins::apply(&plan).map_err(|e| e.to_string())?;
    for m in &changed {
        eprintln!("rewrote {}", m.display());
    }
    if update_lock {
        let mut done = BTreeSet::new();
        for (pin, v) in &plan {
            if matches!(v, Verdict::Stale { .. })
                && changed.contains(&pin.manifest)
                && done.insert((dir_of(&pin.manifest), pin.package.clone()))
            {
                let ok = Command::new("cargo")
                    .current_dir(dir_of(&pin.manifest))
                    .args(["update", "-p", &pin.package])
                    .status()
                    .is_ok_and(|s| s.success());
                if !ok {
                    eprintln!("warning: `cargo update -p {}` failed in {}; refresh Cargo.lock yourself", pin.package, dir_of(&pin.manifest).display());
                }
            }
        }
    }
    if commit {
        commit_changes(&plan, &changed)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn dir_of(manifest: &Path) -> PathBuf {
    manifest.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn print_row(pin: &GitPin, verdict: &Verdict) {
    let from = pin.value.as_deref().map_or_else(|| "(floating)".to_owned(), |v| v.chars().take(12).collect());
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

/// One `fix(deps): …` commit per git repository that had a manifest rewritten.
fn commit_changes(plan: &[(GitPin, Verdict)], changed: &[PathBuf]) -> Result<(), String> {
    let git = |dir: &Path, args: &[&str]| -> Result<String, String> {
        let out = Command::new("git").current_dir(dir).args(args).output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        } else {
            Err(format!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
        }
    };
    let mut repos: std::collections::BTreeMap<PathBuf, Vec<&PathBuf>> = std::collections::BTreeMap::new();
    for m in changed {
        let top = git(&dir_of(m), &["rev-parse", "--show-toplevel"])?;
        repos.entry(PathBuf::from(top)).or_default().push(m);
    }
    for (repo, manifests) in repos {
        let mut lines: Vec<String> = Vec::new();
        let mut names = BTreeSet::new();
        for (pin, v) in plan {
            if let Verdict::Stale { to, .. } = v {
                if manifests.contains(&&pin.manifest) {
                    names.insert(pin.package.clone());
                    let old = pin.value.as_deref().unwrap_or("-");
                    lines.push(format!("- {}: {} -> {}", pin.package, old.chars().take(12).collect::<String>(), to.value.chars().take(12).collect::<String>()));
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
        for m in &manifests {
            git(&repo, &["add", &m.display().to_string()])?;
            let lock = dir_of(m).join("Cargo.lock");
            if lock.exists() {
                git(&repo, &["add", &lock.display().to_string()])?;
            }
        }
        git(&repo, &["commit", "-q", "-m", &message])?;
        eprintln!("committed in {}: {subject}", repo.display());
    }
    Ok(())
}
