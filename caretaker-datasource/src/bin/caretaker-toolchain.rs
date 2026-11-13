//! `caretaker-toolchain` — keep every Rust compiler pin in a repository consistent, and never
//! below what the repository's own dependency graph needs.
//!
//! ```text
//! caretaker-toolchain check [--root DIR]... [--channel X.Y.Z | --latest] [--json]
//! caretaker-toolchain apply [same options] [--commit]
//! ```
//!
//! With several `--root`s and no `--channel`, the fleet converges on the highest pin or need found
//! in any of them: one compiler everywhere. `check` exits 1 when anything would change, 0 when
//! consistent, 3 on an error. `apply --commit` makes one `chore(toolchain): …` commit per repository
//! containing only the files it rewrote (and refuses a repository with uncommitted edits in them).
//! See `caretaker_datasource::toolchain` for the rules.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use caretaker_datasource::toolchain::{self as tc, Action, Plan, Rustc};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "caretaker-toolchain",
    version,
    about = "Keep Rust compiler pins consistent"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Report what would change. Changes nothing.
    Check(Common),
    /// Rewrite the pins that disagree.
    Apply {
        #[command(flatten)]
        common: Common,
        /// Commit each repository's changes as `chore(toolchain): …`.
        #[arg(long)]
        commit: bool,
    },
}

#[derive(Args)]
struct Common {
    /// A repository root (repeatable). Default: the current directory.
    #[arg(long = "root")]
    roots: Vec<PathBuf>,
    /// Be at least this compiler (e.g. 1.97.0).
    #[arg(long, conflicts_with = "latest")]
    channel: Option<String>,
    /// Be at least the newest stable, read from static.rust-lang.org.
    #[arg(long)]
    latest: bool,
    /// Do not ask `cargo metadata` what the dependency graph needs (offline or no cargo).
    #[arg(long)]
    no_graph: bool,
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("caretaker-toolchain: {e}");
            ExitCode::from(3)
        }
    }
}

fn graph_need(root: &Path) -> Option<Rustc> {
    if !root.join("Cargo.toml").is_file() {
        return None;
    }
    // `--locked` keeps the lockfile exactly as it is; fall back to `--offline` for a registry cache.
    for extra in [&["--locked"][..], &["--locked", "--offline"][..]] {
        let out = Command::new("cargo")
            .current_dir(root)
            .args(["metadata", "--format-version", "1"])
            .args(extra)
            .output()
            .ok()?;
        if out.status.success() {
            return tc::needed_from_metadata(&String::from_utf8_lossy(&out.stdout));
        }
    }
    eprintln!(
        "warning: {}: could not read the dependency graph; MSRV is not checked",
        root.display()
    );
    None
}

fn fetch_latest() -> Result<Rustc, String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "30",
            "https://static.rust-lang.org/dist/channel-rust-stable.toml",
        ])
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err("could not read the stable channel manifest (use --channel)".into());
    }
    tc::latest_from_channel_manifest(&String::from_utf8_lossy(&out.stdout))
        .ok_or_else(|| "the stable channel manifest names no rust version".to_owned())
}

fn plans(c: &Common) -> Result<Vec<(PathBuf, Option<Plan>)>, String> {
    let roots = if c.roots.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        c.roots.clone()
    };
    let mut scanned = Vec::new();
    for r in &roots {
        let r = r.canonicalize().map_err(|e| format!("{}: {e}", r.display()))?;
        let sites = tc::scan_tree(&r);
        let need = if c.no_graph { None } else { graph_need(&r) };
        scanned.push((r, sites, need));
    }
    let mut policy = match (&c.channel, c.latest) {
        (Some(ch), _) => Some(Rustc::parse(ch).ok_or_else(|| format!("--channel {ch:?} is not X.Y[.Z]"))?),
        (None, true) => Some(fetch_latest()?),
        _ => None,
    };
    if c.channel.is_none() && !c.latest && scanned.len() > 1 {
        // The fleet converges on its own highest pin or need.
        policy = scanned
            .iter()
            .flat_map(|(_, s, n)| {
                s.iter()
                    .filter(|x| x.kind != tc::SiteKind::Msrv)
                    .filter_map(tc::Site::version)
                    .chain(*n)
            })
            .max();
    }
    Ok(scanned
        .into_iter()
        .map(|(r, sites, need)| {
            let plan = tc::decide(&sites, need, policy);
            (r, plan)
        })
        .collect())
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let (common, apply, commit) = match cli.cmd {
        Cmd::Check(c) => (c, false, false),
        Cmd::Apply { common, commit } => (common, true, commit),
    };
    let plans = plans(&common)?;
    let mut changes = 0;
    for (root, plan) in &plans {
        let Some(plan) = plan else {
            println!(
                "{}: no exact compiler pin; nothing to keep consistent",
                root.display()
            );
            continue;
        };
        println!(
            "{}: target {}{}",
            root.display(),
            plan.target,
            plan.needed
                .map_or(String::new(), |n| format!(" (graph needs {n})"))
        );
        for (s, a) in &plan.actions {
            let rel = s.file.strip_prefix(root).unwrap_or(&s.file).display().to_string();
            match a {
                Action::Current => {}
                Action::Floating => println!("  {rel}: {:?} is a floating channel; not rewritten", s.text),
                Action::Set(v) => println!("  {rel}: {} -> {v}", s.text),
            }
        }
        changes += plan.changes();
    }
    if !apply {
        if common.json {
            let v: Vec<_> = plans
                .iter()
                .map(|(r, p)| {
                    serde_json::json!({
                        "root": r,
                        "target": p.as_ref().map(|p| p.target.to_string()),
                        "changes": p.as_ref().map_or(0, Plan::changes),
                    })
                })
                .collect();
            println!("{}", serde_json::Value::Array(v));
        }
        return Ok(if changes > 0 {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }
    // Refuse before writing anything: a commit must hold the rewrite and nothing else.
    if commit {
        for (root, plan) in &plans {
            let Some(plan) = plan.as_ref().filter(|p| p.changes() > 0) else {
                continue;
            };
            let files: Vec<_> = touched(plan);
            let st = git(
                root,
                &["status", "--porcelain", "--"]
                    .iter()
                    .map(|s| (*s).to_owned())
                    .chain(files.iter().map(|f| f.display().to_string()))
                    .collect::<Vec<_>>(),
            )?;
            if !st.is_empty() {
                return Err(format!(
                    "{} has uncommitted edits in files this would rewrite:\n{st}(nothing was modified)",
                    root.display()
                ));
            }
            if !git(root, &["diff".into(), "--cached".into(), "--name-only".into()])?.is_empty() {
                return Err(format!(
                    "{} has staged changes; commit or unstage them first (nothing was modified)",
                    root.display()
                ));
            }
        }
    }
    for (root, plan) in &plans {
        let Some(plan) = plan.as_ref().filter(|p| p.changes() > 0) else {
            continue;
        };
        let written = tc::apply(plan)?;
        for f in &written {
            eprintln!("rewrote {}", f.display());
        }
        if commit {
            let mut args = vec![
                "commit".to_owned(),
                "-q".into(),
                "--only".into(),
                "-m".into(),
                format!("chore(toolchain): pin Rust {}", plan.target),
            ];
            args.push("--".into());
            args.extend(written.iter().map(|f| f.display().to_string()));
            git(root, &args)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn touched(plan: &Plan) -> Vec<PathBuf> {
    let mut v: Vec<_> = plan
        .actions
        .iter()
        .filter(|(_, a)| matches!(a, Action::Set(_)))
        .map(|(s, _)| s.file.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn git(dir: &Path, args: &[String]) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
