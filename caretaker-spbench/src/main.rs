//! `spbench`: run and compare benchmarks of external commands, record test verdicts.
//!
//! ```text
//! spbench run <command> [--binary NAME] [--warmup N] [--runs N] [--base RUN_ID] [--fail-on-regression]
//! spbench run <command> --parameter-scan VAR MIN MAX STEP
//! spbench test <command> [--type loom|turmoil|unit] [--binary NAME] [--seed N]
//! spbench list | test-list | compare <base> <head> | report
//! ```
//!
//! Runs are stored as JSON under `$SPBENCH_DB/runs` (default `~/.spbench/db`); see `caretaker_spbench::store`.

use std::process::{Command, ExitCode};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use caretaker_spbench::runner::{self, ci_info, decision_str, measure_external_command, regression_alerts};
use caretaker_spbench::stats::{self, BenchmarkConfig, ChangeDecision, Estimates};
use caretaker_spbench::store::Store;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

#[derive(Parser, Debug)]
#[command(name = "spbench", version, about = "Benchmark runner and comparison")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Time a command, compare with a base run, store the result.
    Run {
        /// The command line to time (run through `sh -c`).
        #[arg(required = true)]
        command: Vec<String>,
        #[arg(long, default_value = "bench")]
        binary: String,
        #[arg(long, default_value_t = 3)]
        warmup: u32,
        #[arg(long, default_value_t = 10)]
        runs: u32,
        /// Run id to compare against.
        #[arg(long)]
        base: Option<String>,
        #[arg(long, default_value_t = 10_000)]
        nresamples: usize,
        #[arg(long, default_value_t = 0.95)]
        confidence_level: f64,
        /// Seed the resampling so the comparison reproduces exactly.
        #[arg(long)]
        seed: Option<u64>,
        /// Exit 1 when the comparison with `--base` finds a significant regression.
        #[arg(long)]
        fail_on_regression: bool,
        /// Substitute VAR in the command with each value MIN..=MAX by STEP, one benchmark per value.
        #[arg(long, num_args = 4, value_names = ["VAR", "MIN", "MAX", "STEP"])]
        parameter_scan: Option<Vec<String>>,
    },
    /// Run a test command and record the verdict.
    Test {
        #[arg(required = true)]
        command: Vec<String>,
        #[arg(long = "type", default_value = "unit")]
        test_type: String,
        #[arg(long, default_value = "test")]
        binary: String,
        #[arg(long)]
        seed: Option<String>,
    },
    /// Stored benchmark runs.
    List,
    /// Stored test verdicts.
    TestList,
    /// Compare two stored runs.
    Compare { base: String, head: String },
    /// Regression alerts: binaries whose latest run is over the threshold slower than the one before.
    Report {
        #[arg(long, default_value_t = 10.0)]
        threshold_pct: f64,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("spbench: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let store = Store::from_env();
    match cli.cmd {
        Cmd::Run {
            command,
            binary,
            warmup,
            runs,
            base,
            nresamples,
            confidence_level,
            seed,
            fail_on_regression,
            parameter_scan,
        } => {
            let config = BenchmarkConfig {
                nresamples,
                confidence_level,
                seed,
                ..Default::default()
            };
            let template = command.join(" ");
            match parameter_scan {
                Some(p) => cmd_scan(&store, &template, &binary, warmup, runs, &config, &p),
                None => cmd_run(
                    &store,
                    &template,
                    &binary,
                    warmup,
                    runs,
                    base.as_deref(),
                    &config,
                    fail_on_regression,
                ),
            }
        }
        Cmd::Test {
            command,
            test_type,
            binary,
            seed,
        } => cmd_test(&store, &command.join(" "), &test_type, &binary, seed.as_deref()),
        Cmd::List => {
            for r in store.runs() {
                let g = |k: &str| r[k].as_str().unwrap_or_default().to_owned();
                println!(
                    "  {}  {}  {}  {}",
                    g("run_id"),
                    g("binary"),
                    g("commit"),
                    g("timestamp")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::TestList => {
            let tests = store.tests();
            if tests.is_empty() {
                println!("  no test runs yet: spbench test <cmd> --type loom|turmoil|unit");
            }
            for t in &tests {
                let g = |k: &str| t[k].as_str().unwrap_or_default().to_owned();
                let mark = if t["passed"].as_bool() == Some(true) {
                    "PASS"
                } else {
                    "FAIL"
                };
                println!(
                    "  {mark} [{}] {}  {}ms  {}",
                    g("test_type"),
                    g("binary"),
                    t["duration_ms"],
                    g("timestamp")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Compare { base, head } => {
            let b = store
                .get_run(&base)
                .with_context(|| format!("base run not found: {base}"))?;
            let h = store
                .get_run(&head)
                .with_context(|| format!("head run not found: {head}"))?;
            println!("{}", compare_table(&b, &h));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Report { threshold_pct } => {
            let alerts = regression_alerts(&store.runs(), threshold_pct);
            if alerts.is_empty() {
                println!("no regression above {threshold_pct}%");
                return Ok(ExitCode::SUCCESS);
            }
            for a in &alerts {
                println!(
                    "REGRESSION {}: {:.0} ns -> {:.0} ns ({:+.1}%)",
                    a.binary, a.previous, a.latest, a.change_pct
                );
            }
            Ok(ExitCode::from(1))
        }
    }
}

fn compare_table(base: &Value, head: &Value) -> String {
    let mean = |r: &Value| r["results"]["results"].get(0).and_then(|x| x["mean"].as_f64());
    let (Some(b), Some(h)) = (mean(base), mean(head)) else {
        return "insufficient data for comparison".into();
    };
    let change = if b != 0.0 { (h - b) / b * 100.0 } else { 0.0 };
    let verdict = match runner::compare_runs(
        base,
        head,
        &BenchmarkConfig {
            nresamples: 10_000,
            ..Default::default()
        },
    ) {
        Some(ce) => format!("{} (p = {:.4})", decision_str(ce.decision), ce.p_value),
        None if change.abs() < 0.5 => "no change".into(),
        None if change > 0.0 => "slower (no raw times to test significance)".into(),
        None => "faster (no raw times to test significance)".into(),
    };
    format!("| benchmark | base | head | change | verdict |\n|---|---|---|---|---|\n| run | {b:.4} | {h:.4} | {change:+.2}% | {verdict} |")
}

#[allow(clippy::too_many_arguments)]
fn cmd_run(
    store: &Store,
    cmd: &str,
    binary: &str,
    warmup: u32,
    runs: u32,
    base: Option<&str>,
    config: &BenchmarkConfig,
    fail_on_regression: bool,
) -> Result<ExitCode> {
    let ci = ci_info();
    let run_id = format!("{}:{}", ci.commit, std::process::id());
    eprintln!("spbench: run {run_id} (binary={binary}, warmup={warmup}, runs={runs})");
    let (sample, codes) = measure_external_command(cmd, warmup, runs);
    let est = Estimates::new(sample.clone(), config, None);
    let outliers = stats::tukey_outliers(&sample.values);
    let change = match base {
        Some(id) => {
            let b = store
                .get_run(id)
                .with_context(|| format!("base run not found: {id}"))?;
            let Some(times) = runner::run_times(&b).filter(|t| t.len() >= 2) else {
                bail!("base run {id} has no stored times")
            };
            Some(stats::ChangeEstimates::new(
                &stats::Sample::new(times),
                &sample,
                config,
            ))
        }
        None => None,
    };
    eprintln!(
        "{}",
        stats::format_cli_report(&format!("{binary} ({cmd})"), &est, change.as_ref(), &outliers)
    );
    let results =
        json!({"results": [runner::result_json(cmd, &sample, &est, &outliers, &codes, change.as_ref())]});
    let record = runner::run_record(&run_id, &ci, binary, results, &runner::impurities_for(cmd));
    store.put_run(&run_id, &record).context("storing the run")?;
    eprintln!("  done: stored as {run_id}");
    let regressed = change
        .as_ref()
        .is_some_and(|c| c.decision == ChangeDecision::Regressed);
    Ok(if fail_on_regression && regressed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn cmd_scan(
    store: &Store,
    template: &str,
    binary: &str,
    warmup: u32,
    runs: u32,
    config: &BenchmarkConfig,
    p: &[String],
) -> Result<ExitCode> {
    let [var, min, max, step] = p else {
        bail!("--parameter-scan takes VAR MIN MAX STEP")
    };
    let (min, max, step): (f64, f64, f64) = (min.parse()?, max.parse()?, step.parse()?);
    if step <= 0.0 {
        bail!("STEP must be positive");
    }
    let ci = ci_info();
    let run_id = format!("{}:{}:scan", ci.commit, std::process::id());
    let mut results = vec![];
    let mut v = min;
    while v <= max {
        let cmd = template.replace(var.as_str(), &format!("{v}"));
        let (sample, codes) = measure_external_command(&cmd, warmup, runs);
        let est = Estimates::new(sample.clone(), config, None);
        let outliers = stats::tukey_outliers(&sample.values);
        results.push(json!({"parameter": v, "results": runner::result_json(&cmd, &sample, &est, &outliers, &codes, None)}));
        v += step;
    }
    eprintln!("spbench: parameter-scan {var}: [{min}..{max}] step {step}");
    let mut record = runner::run_record(
        &run_id,
        &ci,
        binary,
        json!({"results": results}),
        &runner::impurities_for(template),
    );
    if let Some(o) = record.as_object_mut() {
        o.insert("parameter_scan".into(), json!(var));
    }
    store.put_run(&run_id, &record)?;
    eprintln!("  done: stored as {run_id} ({} values)", results.len());
    Ok(ExitCode::SUCCESS)
}

fn cmd_test(store: &Store, cmd: &str, test_type: &str, binary: &str, seed: Option<&str>) -> Result<ExitCode> {
    let ci = ci_info();
    let run_id = format!("{}:{}", ci.commit, std::process::id());
    eprintln!("spbench: test {run_id} (type={test_type}, binary={binary})");
    let mut c = Command::new("sh");
    c.args(["-c", cmd]);
    match test_type {
        "loom" => {
            c.env("RUSTFLAGS", "--cfg loom");
        }
        "turmoil" => {
            if let Some(s) = seed {
                c.env("TURMOIL_SEED", s);
            }
        }
        _ => {}
    }
    let start = Instant::now();
    let out = c.output();
    let dur_ms = start.elapsed().as_secs_f64() * 1000.0;
    let (passed, stdout, stderr) = match out {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (false, String::new(), e.to_string()),
    };
    let explored = runner::parse_explored(&stdout).or_else(|| runner::parse_explored(&stderr));
    let counts = runner::parse_test_counts(&stdout).or_else(|| runner::parse_test_counts(&stderr));
    let mut rec = json!({
        "run_id": run_id, "kind": "test", "test_type": test_type, "commit": ci.commit, "branch": ci.branch, "owner": ci.owner,
        "repository": ci.repo, "binary": binary, "timestamp": runner::timestamp(), "command": cmd, "passed": passed,
        "duration_ms": (dur_ms * 100.0).round() / 100.0,
    });
    if let Some(o) = rec.as_object_mut() {
        if let Some(s) = seed {
            o.insert("seed".into(), json!(s));
        }
        if let Some(n) = explored {
            o.insert("explored".into(), json!(n));
        }
        if let Some((p, f)) = counts {
            o.insert("tests_passed".into(), json!(p));
            o.insert("tests_failed".into(), json!(f));
        }
    }
    store.put_test(&run_id, &rec)?;
    let exp = explored
        .map(|n| format!(", {n} schedules explored"))
        .unwrap_or_default();
    let cnt = counts
        .map(|(p, f)| format!(", {p} passed/{f} failed"))
        .unwrap_or_default();
    println!(
        "{} [{test_type}] {binary} ({dur_ms:.1} ms{cnt}{exp})",
        if passed { "PASS" } else { "FAIL" }
    );
    if !passed {
        let tail: Vec<&str> = stderr.lines().rev().take(20).collect();
        if !tail.is_empty() {
            eprintln!("{}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
        }
    }
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}
