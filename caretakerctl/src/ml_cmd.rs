//! `caretakerctl webfold-ml`: the model/dataset gate from `webfold-ml.yaml`.
//!
//! Two ways to name the PR's trees, exactly one per invocation:
//!
//! * `--base-dir A --head-dir B` - two materialised trees (what a CI job that already
//!   checked both sides out has);
//! * `--base REV --head REV [--repo DIR]` - two revisions of one checkout, read with `git
//!   show` (the normal case: `origin/main` and the PR head, no second checkout).
//!
//! `--gate` and `--history` are repository-relative paths read from the head tree, so the gate
//! sees the declaration the PR proposes, not the one on disk. `--base-metrics`/`--head-metrics`
//! are the two runs' metric documents, when the evals were run.
//!
//! The exit code is the gate's: 1 when a blocking finding exists. The findings are caretaker
//! review findings (see [`caretaker_ml::Finding`]), printed as text, as the PR comment
//! (`--comment`) or as JSON (`--json`).

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;

use caretaker_ml::{DirPair, GitPair, MetricSet, TreeSource, DECLARATION, HISTORY_PATH};

#[derive(Debug, Args)]
pub struct WebfoldMlArgs {
    /// The PR's base tree (a directory). With this, --head-dir is required and git flags are refused.
    #[arg(long, requires = "head_dir", conflicts_with_all = ["repo", "base", "head"])]
    base_dir: Option<PathBuf>,
    /// The PR's head tree (a directory).
    #[arg(long, requires = "base_dir")]
    head_dir: Option<PathBuf>,
    /// The checkout the revisions are read from (git mode).
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// The base revision (git mode), e.g. origin/main.
    #[arg(long, required_unless_present = "base_dir")]
    base: Option<String>,
    /// The head revision (git mode), e.g. the PR head sha.
    #[arg(long, required_unless_present = "base_dir")]
    head: Option<String>,
    /// The declaration, repository-relative, read from the head tree.
    #[arg(long, default_value = DECLARATION)]
    gate: String,
    /// The tolerance history, repository-relative, read from the head tree.
    #[arg(long, default_value = HISTORY_PATH)]
    history: String,
    /// The base run's metric document, when the evals were run.
    #[arg(long, requires = "head_metrics")]
    base_metrics: Option<PathBuf>,
    /// The head run's metric document.
    #[arg(long, requires = "base_metrics")]
    head_metrics: Option<PathBuf>,
    /// Print the whole report as JSON.
    #[arg(long, conflicts_with = "comment")]
    json: bool,
    /// Print the PR comment instead of the table.
    #[arg(long)]
    comment: bool,
}

fn metrics(path: Option<&PathBuf>) -> Result<Option<MetricSet>> {
    let Some(path) = path else { return Ok(None) };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading metrics {}", path.display()))?;
    MetricSet::parse(&text)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

/// Run the gate and return its exit code.
pub fn run(args: WebfoldMlArgs) -> Result<i32> {
    let source: Box<dyn TreeSource> = match (&args.base_dir, &args.head_dir) {
        (Some(base), Some(head)) => Box::new(DirPair::new(base, head)),
        _ => {
            let base = args.base.as_deref().context("--base is required in git mode")?;
            let head = args.head.as_deref().context("--head is required in git mode")?;
            Box::new(GitPair::new(&args.repo, base, head))
        }
    };
    let base_metrics = metrics(args.base_metrics.as_ref())?;
    let head_metrics = metrics(args.head_metrics.as_ref())?;
    let report = caretaker_ml::run(
        source.as_ref(),
        &args.gate,
        &args.history,
        base_metrics.as_ref(),
        head_metrics.as_ref(),
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if args.comment {
        print!("{}", report.render_comment());
    } else {
        print!("{}", report.render());
    }
    Ok(report.exit_code)
}
