//! `caretaker-bindings`: check, plan and apply the fleet's language-bindings standard.
//!
//!   - `check`  — hold repositories to the template; exit 1 on an error finding.
//!   - `plan`   — show what would change; `--apply` writes it (no commit, no push).
//!   - `fleet`  — check every repository directory under a root and summarise.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use caretaker_bindings::check::Report;
use caretaker_bindings::plan::Action;
use caretaker_bindings::{apply, check, plan, scan, Severity, Template};

#[derive(Debug, Parser)]
#[command(
    name = "caretaker-bindings",
    about = "The fleet's language-bindings standard: classify, check, plan and apply.",
    version
)]
struct Cli {
    /// A template file to use instead of the one shipped with this build.
    #[arg(long, env = "CARETAKER_BINDINGS_TEMPLATE")]
    template: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Check repositories against the template.
    Check {
        /// Fail on warnings as well as errors.
        #[arg(long)]
        deny_warnings: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
        /// Repository directories.
        #[arg(required = true)]
        repos: Vec<PathBuf>,
    },
    /// Plan the files that bring a repository up to the template.
    Plan {
        /// Write the files. Without this, only print the plan.
        #[arg(long)]
        apply: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
        /// Repository directory.
        repo: PathBuf,
    },
    /// Check every repository directory (one containing `.git`) under a root.
    Fleet {
        /// Print JSON.
        #[arg(long)]
        json: bool,
        /// Directory whose children are repositories.
        root: PathBuf,
    },
}

fn run_check(template: &Template, repo: &Path) -> Result<Report> {
    let exposure = scan(repo).with_context(|| format!("scanning {}", repo.display()))?;
    check(repo, template, &exposure).with_context(|| format!("checking {}", repo.display()))
}

fn print_report(r: &Report) {
    println!("{}  [{}]", r.repo, r.class.as_str());
    for p in &r.packages {
        println!(
            "    {}: serde={} facet={} json-schema={}",
            p.package, p.serde, p.facet, p.json_schema
        );
    }
    for f in &r.findings {
        let sev = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        let pkg = f
            .package
            .as_deref()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        println!("  {} {sev}{pkg}: {}", f.rule.id(), f.message);
        println!("      fix: {}", f.remedy);
    }
}

fn main() -> Result<ExitCode> {
    tracing_subscriber_init();
    let cli = Cli::parse();
    let template = match &cli.template {
        Some(p) => Template::load(p)?,
        None => Template::builtin()?,
    };
    match cli.cmd {
        Cmd::Check {
            deny_warnings,
            json,
            repos,
        } => {
            let mut reports = Vec::new();
            for repo in &repos {
                reports.push(run_check(&template, repo)?);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            } else {
                reports.iter().for_each(print_report);
            }
            Ok(if reports.iter().all(|r| r.compliant(deny_warnings)) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Cmd::Plan {
            apply: write,
            json,
            repo,
        } => {
            let exposure = scan(&repo)?;
            let p = plan(&repo, &template, &exposure)?;
            let written = if write { apply(&repo, &p)? } else { 0 };
            if json {
                println!("{}", serde_json::to_string_pretty(&p)?);
            } else {
                println!("{} [{}]", repo.display(), p.class.as_str());
                for f in &p.files {
                    let a = match f.action {
                        Action::Create => "create",
                        Action::Update => "update",
                        Action::Unchanged => "unchanged",
                    };
                    println!("  {a:<9} {}", f.path.display());
                }
                for n in &p.notes {
                    println!("  note: {n}");
                }
                if write {
                    println!("wrote {written} file(s); nothing was committed");
                } else if p.changes().next().is_some() {
                    println!("dry run; pass --apply to write");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Fleet { json, root } => {
            let mut dirs: Vec<PathBuf> = std::fs::read_dir(&root)
                .with_context(|| format!("reading {}", root.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.join(".git").exists())
                .collect();
            dirs.sort();
            let mut reports = Vec::new();
            for d in &dirs {
                match run_check(&template, d) {
                    Ok(r) => reports.push(r),
                    Err(e) => eprintln!("{}: {e:#}", d.display()),
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            } else {
                println!(
                    "{:<24} {:<11} {:>6} {:>6}",
                    "repository", "class", "errors", "warns"
                );
                for r in &reports {
                    println!(
                        "{:<24} {:<11} {:>6} {:>6}",
                        r.repo,
                        r.class.as_str(),
                        r.count(Severity::Error),
                        r.count(Severity::Warning)
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The library logs through `tracing`; the binary has no subscriber crate in this workspace's
/// dependency set for it, so spans are simply not emitted here. The daemon installs its own.
fn tracing_subscriber_init() {}
