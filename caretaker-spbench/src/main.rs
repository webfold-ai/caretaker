// spbench — full CodSpeed SaaS subsumption, zero serde, hashtrinity codec only.
//
// Primitives resolved (Bridge policy):
//   measurement → native (K=4 kernel) + sang sec observe (eBPF)
//   storage     → sang db (HashTrinity at the persistence cut)
//   archival    → syncfold (S3/R2/rustfs, the set-difference fold)
//   processing  → hexis (HashTrinity GET, Temporal replacement)
//   dashboard   → sang-dashboard (embedded Grafana/Perses kiosk, no server)

use hashtrinity::codec::syntax::{AsTerm, Atom, Surface, SyntaxTerm, parse_surface, render_surface};
mod criterion;
mod agent_trial;
mod experiment;
use std::process::Command;

// Resolve the `sang` binary: $SANG override, else the prebuilt ELF, else PATH.
// (The `./sang` lake wrapper rebuilds/races; the prebuilt ELF is the reliable one.)
fn sang_bin() -> String {
    if let Ok(p) = std::env::var("SANG") {
        return p;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let elf = format!("{}/projects/sanguine-refound-s/proof/.lake/build/bin/sang", home);
    if std::path::Path::new(&elf).exists() {
        return elf;
    }
    "sang".into()
}

// The sangdb store directory (a `.kvlog` AOF per collection). Both the embedded
// `sang db kv` one-shot and the `sang db redis` RESP masquerade read/write here.
fn db_dir() -> String {
    std::env::var("SANG_CODSPEED_DB").unwrap_or_else(|_| {
        format!("{}/.spbench/db", std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
    })
}

// ── CI detection ──────────────────────────────────────────────────

fn ci_provider() -> (String, String, String, String, String, String) {
    if std::env::var("GITHUB_ACTIONS").is_ok() {
        let owner = std::env::var("GITHUB_REPOSITORY_OWNER").unwrap_or_default();
        let repo = std::env::var("GITHUB_REPOSITORY").unwrap_or_default();
        let event = std::env::var("GITHUB_EVENT_NAME").unwrap_or("push".into());
        let commit = std::env::var("GITHUB_SHA").unwrap_or_else(|_| git_commit());
        let branch = std::env::var("GITHUB_HEAD_REF")
            .or_else(|_| std::env::var("GITHUB_REF_NAME"))
            .unwrap_or_else(|_| git_branch());
        ("github".into(), owner, repo, event, commit, branch)
    } else if std::env::var("GITLAB_CI").is_ok() {
        let proj = std::env::var("CI_PROJECT_PATH").unwrap_or_default();
        let (owner, repo) = proj.split_once('/').unwrap_or(("", &proj));
        ("gitlab".into(), owner.into(), repo.into(),
         std::env::var("CI_PIPELINE_SOURCE").unwrap_or("push".into()),
         std::env::var("CI_COMMIT_SHA").unwrap_or_else(|_| git_commit()),
         std::env::var("CI_COMMIT_BRANCH").unwrap_or_else(|_| git_branch()))
    } else {
        ("local".into(), "local".into(), "benchmarks".into(), "local".into(),
         git_commit(), git_branch())
    }
}

fn system_info() -> String {
    let cpu = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let brand = cpu.lines().find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1)).unwrap_or("unknown").trim().to_string();
    brand
}

fn git_commit() -> String {
    Command::new("git").args(["rev-parse", "--short", "HEAD"]).output().ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "none".into())
}

fn git_branch() -> String {
    Command::new("git").args(["rev-parse", "--abbrev-ref", "HEAD"]).output().ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "main".into())
}

/// Real RFC 3339 (`%:z` gives a colon-separated offset, `+10:00` not `+1000` -- `%z` alone
/// isn't RFC 3339 compliant) so `bedrock::parse_rfc3339` can parse every stored run's timestamp
/// back into a real epoch, not a synthetic index.
fn timestamp() -> String {
    Command::new("date").arg("+%Y-%m-%dT%H:%M:%S%:z").output().ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into())
}

// ── Storage via sang db ─────────────────────────────────────────

fn store_run(run_id: &str, results: &SyntaxTerm) {
    let json = render_surface(results, Surface::Json);
    let key = format!("run:{}", run_id);
    let db = db_dir();
    let stored = Command::new(sang_bin())
        .args(["db", "kv", "set", &db, "runs", &key, &json])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !stored {
        let dir = std::path::Path::new(&db).join("runs");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join(format!("{}.json", key.replace(':', "_"))), json);
    }
}

fn fetch_run(key: &str) -> Option<SyntaxTerm> {
    let db = db_dir();
    let body = Command::new(sang_bin())
        .args(["db", "kv", "get", &db, "runs", key]).output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    let body = body.trim();
    if !body.is_empty() && body != "(nil)" {
        if let Ok(term) = parse_surface(Surface::Json, body) { return Some(term); }
    }
    let path = std::path::Path::new(&db).join("runs").join(format!("{}.json", key.replace(':', "_")));
    parse_surface(Surface::Json, &std::fs::read_to_string(path).ok()?).ok()
}

fn enqueue_processing(run_id: &str) {
    let db = db_dir();
    let _ = Command::new(sang_bin())
        .args(["db", "kv", "set", &db, "queue",
               &format!("process:{}", run_id), "pending"])
        .output();
    eprintln!("  enqueued {} for hexis processing", run_id);
}

/// Store a test verdict in the `tests` collection (keys `test:<run_id>`).
fn store_test(run_id: &str, verdict: &SyntaxTerm) {
    let json = render_surface(verdict, Surface::Json);
    let key = format!("test:{}", run_id);
    let db = db_dir();
    let _ = Command::new(sang_bin())
        .args(["db", "kv", "set", &db, "tests", &key, &json])
        .output();
}

fn fetch_test(key: &str) -> Option<SyntaxTerm> {
    let db = db_dir();
    let out = Command::new(sang_bin())
        .args(["db", "kv", "get", &db, "tests", key]).output().ok()?;
    let body = String::from_utf8(out.stdout).ok()?;
    let body = body.trim();
    if body.is_empty() || body == "(nil)" {
        return None;
    }
    parse_surface(Surface::Json, body).ok()
}

// ── SyntaxTerm accessors (serde-free navigation of a stored run) ──

fn field<'a>(t: &'a SyntaxTerm, k: &str) -> Option<&'a SyntaxTerm> {
    match t {
        SyntaxTerm::Bu(f) => f.iter().find(|(kk, _)| kk == k).map(|(_, v)| v),
        _ => None,
    }
}

fn as_str(t: &SyntaxTerm) -> Option<String> {
    match t {
        SyntaxTerm::B(Atom::Str(s)) | SyntaxTerm::B(Atom::Num(s)) => Some(s.clone()),
        _ => None,
    }
}

fn as_f64(t: &SyntaxTerm) -> Option<f64> {
    match t {
        SyntaxTerm::B(Atom::Num(s)) | SyntaxTerm::B(Atom::Str(s)) => s.parse().ok(),
        _ => None,
    }
}

/// The metrics object for a run: run.results.results[0] (hyperfine's per-command block).
fn metrics(run: &SyntaxTerm) -> Option<&SyntaxTerm> {
    match field(field(run, "results")?, "results")? {
        SyntaxTerm::Fourth(arr) => arr.first(),
        _ => None,
    }
}

fn run_ts(r: &SyntaxTerm) -> String {
    field(r, "timestamp").and_then(as_str).unwrap_or_default()
}

/// p50/p95/p99 (ms) from a run's raw per-sample hyperfine `times`, plus the
/// sample count they're drawn from — hyperfine already records every sample,
/// `store_run` already persists it whole; this just reads what's there.
/// Linear interpolation between closest ranks (numpy-default convention).
fn percentiles_ms(m: Option<&SyntaxTerm>) -> Option<(f64, f64, f64, usize)> {
    let times: Vec<f64> = match m.and_then(|m| field(m, "times")) {
        Some(SyntaxTerm::Fourth(a)) => a.iter().filter_map(as_f64).collect(),
        _ => return None,
    };
    if times.is_empty() { return None; }
    let mut sorted = times.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = sorted.len();
    let at = |p: f64| -> f64 {
        if n == 1 { return sorted[0] * 1000.0; }
        let rank = (p / 100.0) * (n as f64 - 1.0);
        let lo = rank.floor() as usize;
        let hi = rank.ceil() as usize;
        let frac = rank - lo as f64;
        (sorted[lo] + (sorted[hi] - sorted[lo]) * frac) * 1000.0
    };
    Some((at(50.0), at(95.0), at(99.0), n))
}

/// Load every stored run, newest first — the real data behind the dashboard.
fn load_all_runs() -> Vec<SyntaxTerm> {
    let db = db_dir();
    let out = Command::new(sang_bin())
        .args(["db", "kv", "keys", &db, "runs", "run:"])
        .output();
    let keys: Vec<String> = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| l.starts_with("run:"))
            .map(|s| s.to_string())
            .collect(),
        _ => vec![],
    };
    let mut runs: Vec<SyntaxTerm> = keys.iter().filter_map(|k| fetch_run(k)).collect();
    runs.sort_by(|a, b| run_ts(b).cmp(&run_ts(a)));
    runs
}

/// Load every stored test verdict, newest first.
fn load_all_tests() -> Vec<SyntaxTerm> {
    let db = db_dir();
    let out = Command::new(sang_bin())
        .args(["db", "kv", "keys", &db, "tests", "test:"])
        .output();
    let keys: Vec<String> = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| l.starts_with("test:"))
            .map(|s| s.to_string())
            .collect(),
        _ => vec![],
    };
    let mut tests: Vec<SyntaxTerm> = keys.iter().filter_map(|k| fetch_test(k)).collect();
    tests.sort_by(|a, b| run_ts(b).cmp(&run_ts(a)));
    tests
}

// ── Server-side dashboard render (real data only, no fabrication) ──

/// Regression alerts — per binary, the latest run's mean time vs. the median of every PRIOR
/// run for that binary; fires (real `Threshold::GreaterThan`, `bedrock::ui::dashboard::alert`) at >10%
/// slower. Uses the SAME PromQL + alert-evaluation engine `render_alertlist` is built on
/// (`sang-dashboard`, 2026-07-07) — not a bespoke comparison bolted on here.
fn render_regression_alerts(runs: &[SyntaxTerm]) -> (bedrock::ui::dashboard::model::Panel, bedrock::ui::dashboard::QueryResult) {
    use bedrock::ui::dashboard::alert::{to_query_result, AlertEvaluator, AlertRule, Threshold};
    use bedrock::ui::dashboard::MetricRows;
    use std::collections::HashMap;

    // Chronological (oldest first) -- same ordering convention Panel 1 already uses. Ordering
    // itself now comes from the REAL parsed timestamp (`bedrock::parse_rfc3339`), not position.
    let mut ordered = runs.to_vec();
    ordered.reverse();

    let mut qr_rows: Vec<Vec<String>> = Vec::new();
    let mut by_binary: HashMap<String, Vec<f64>> = HashMap::new();
    let mut max_ts_ms = 0i64;
    for r in &ordered {
        let binary = field(r, "binary").and_then(as_str).unwrap_or_default();
        if binary.is_empty() {
            continue;
        }
        let Some(mean_ms) = metrics(r).and_then(|m| field(m, "mean")).and_then(as_f64).map(|v| v * 1000.0) else {
            continue;
        };
        // Real epoch ms from the run's actual RFC 3339 timestamp -- a run whose timestamp
        // doesn't parse (e.g. pre-`%:z`-fix data stored without a colon in the offset) is
        // skipped rather than guessed at with a synthetic position.
        let Some(ts_ms) = bedrock::parse_rfc3339(&run_ts(r)) else {
            continue;
        };
        max_ts_ms = max_ts_ms.max(ts_ms);
        qr_rows.push(vec!["mean_time_ms".to_string(), binary.clone(), ts_ms.to_string(), format!("{mean_ms}")]);
        by_binary.entry(binary).or_default().push(mean_ms);
    }
    let qr = bedrock::ui::dashboard::QueryResult { columns: vec!["metric".into(), "binary".into(), "timestamp".into(), "value".into()], rows: qr_rows };
    let source = MetricRows::new(&qr);
    let eval_time_ms = max_ts_ms;

    let mut instances = Vec::new();
    for (binary, means) in &by_binary {
        if means.len() < 2 {
            continue; // need a baseline (>=1 prior run) plus the latest
        }
        let mut baseline: Vec<f64> = means[..means.len() - 1].to_vec();
        baseline.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median = baseline[baseline.len() / 2];
        let query = format!(r#"mean_time_ms{{binary="{binary}"}}"#);
        let Ok(rule) = AlertRule::new(format!("{binary} regression"), &query, Threshold::GreaterThan(median * 1.1), 0) else {
            continue;
        };
        if let Ok(mut result) = AlertEvaluator::new(rule).evaluate(&source, eval_time_ms) {
            instances.append(&mut result);
        }
    }

    let mut panel = bedrock::ui::dashboard::model::new_panel("Regression Alerts", "alertlist");
    panel.description = "latest run vs. median of prior runs per binary, fires >10% slower".into();
    panel.grid_w = 24;
    // "now" for the age column is the latest run's own timestamp, not the real wall clock --
    // this is a historical evaluation over stored runs, so "age" means "relative to the most
    // recent measurement", matching `eval_time_ms` itself.
    (panel, to_query_result("regression", &instances, eval_time_ms))
}

#[cfg(test)]
mod regression_alert_tests {
    use super::*;

    /// `seconds_offset` gives each run a REAL, distinct RFC 3339 timestamp (colon-separated
    /// offset -- `bedrock::parse_rfc3339` requires it) -- ordering now comes from actual parsed
    /// time, not array position, so identical/absent timestamps would break "latest sample".
    fn make_run(binary: &str, mean_secs: f64, seconds_offset: i64) -> SyntaxTerm {
        let ts = format!("2026-07-07T00:{:02}:{:02}+00:00", seconds_offset / 60, seconds_offset % 60);
        SyntaxTerm::Bu(vec![
            ("binary".to_string(), SyntaxTerm::B(Atom::Str(binary.to_string()))),
            ("timestamp".to_string(), SyntaxTerm::B(Atom::Str(ts))),
            (
                "results".to_string(),
                SyntaxTerm::Bu(vec![(
                    "results".to_string(),
                    SyntaxTerm::Fourth(vec![SyntaxTerm::Bu(vec![("mean".to_string(), SyntaxTerm::B(Atom::Num(mean_secs.to_string())))])]),
                )]),
            ),
        ])
    }

    /// `runs` arrives newest-first (matching `load_all_runs`'s own descending sort) -- a real
    /// regression (latest run >10% slower than the median of every prior run) must fire through
    /// the ACTUAL `bedrock::ui::dashboard::alert` engine, not a bespoke comparison.
    #[test]
    fn regression_alert_fires_when_latest_run_is_slower_than_baseline() {
        let runs = vec![make_run("mybench", 0.20, 30), make_run("mybench", 0.10, 20), make_run("mybench", 0.11, 10), make_run("mybench", 0.09, 0)];
        let (panel, data) = render_regression_alerts(&runs);
        assert_eq!(panel.panel_type, "alertlist");
        assert_eq!(data.rows.len(), 1, "exactly one binary regressed: {:?}", data.rows);
        let state_i = data.columns.iter().position(|c| c == "state").unwrap();
        assert_eq!(data.rows[0][state_i], "firing");
        let labels_i = data.columns.iter().position(|c| c == "labels").unwrap();
        assert!(data.rows[0][labels_i].contains("binary=mybench"), "row: {:?}", data.rows[0]);
    }

    #[test]
    fn no_alert_when_latest_run_is_within_threshold_of_baseline() {
        let runs = vec![make_run("mybench", 0.10, 20), make_run("mybench", 0.10, 10), make_run("mybench", 0.10, 0)];
        let (_panel, data) = render_regression_alerts(&runs);
        assert!(data.rows.is_empty(), "no regression should fire: {:?}", data.rows);
    }

    #[test]
    fn a_single_run_with_no_baseline_history_never_fires() {
        let runs = vec![make_run("brandnew", 5.0, 0)];
        let (_panel, data) = render_regression_alerts(&runs);
        assert!(data.rows.is_empty(), "one run has no baseline to compare against: {:?}", data.rows);
    }

    #[test]
    fn multiple_binaries_are_evaluated_independently() {
        let runs = vec![
            make_run("fast", 0.20, 30), // regressed (was ~0.10)
            make_run("stable", 0.10, 20), // NOT regressed (was ~0.10)
            make_run("fast", 0.10, 10),
            make_run("stable", 0.10, 0),
        ];
        let (_panel, data) = render_regression_alerts(&runs);
        assert_eq!(data.rows.len(), 1, "only `fast` regressed: {:?}", data.rows);
        let labels_i = data.columns.iter().position(|c| c == "labels").unwrap();
        assert!(data.rows[0][labels_i].contains("binary=fast"));
    }
}

/// Build the dashboard HTML from the actual stored runs. Only panels whose
/// numbers hyperfine actually measures — wall-clock, memory. No invented
/// instruction counts / cache-miss rates / valgrind profiles.
fn render_dashboard_html() -> String {
    use bedrock::ui::dashboard::{model, render, QueryResult};

    let runs = load_all_runs();
    let mm = |m: Option<&SyntaxTerm>, k: &str| m.and_then(|m| field(m, k)).and_then(as_f64);

    // Panel 1 — wall-clock mean per run over time (oldest → newest).
    let mut ordered = runs.clone();
    ordered.reverse();
    let ts_rows: Vec<Vec<String>> = ordered
        .iter()
        .enumerate()
        .filter_map(|(i, r)| {
            let mean_ms = mm(metrics(r), "mean")? * 1000.0;
            Some(vec![i.to_string(), format!("{:.4}", mean_ms)])
        })
        .collect();
    let mut p_ts = model::new_panel("Wall-Clock Time — mean per run", "timeseries");
    p_ts.description = "hyperfine mean (ms), chronological".into();
    p_ts.grid_w = 24;
    let d_ts = QueryResult { columns: vec!["time".into(), "value".into()], rows: ts_rows };

    // Panel 2 — mean time by binary (latest run per binary).
    let mut seen = std::collections::HashSet::new();
    let mut bg_rows: Vec<Vec<String>> = vec![];
    for r in &runs {
        let bin = field(r, "binary").and_then(as_str).unwrap_or_default();
        if bin.is_empty() || !seen.insert(bin.clone()) {
            continue;
        }
        if let Some(mean) = mm(metrics(r), "mean") {
            bg_rows.push(vec![bin, format!("{:.4}", mean * 1000.0)]);
        }
    }
    let mut p_bg = model::new_panel("Mean Time by Binary", "bargauge");
    p_bg.description = "latest run per binary".into();
    p_bg.grid_w = 12;
    let d_bg = QueryResult { columns: vec!["binary".into(), "value".into()], rows: bg_rows };

    // Panel 3 — peak memory of the latest run (max RSS across samples).
    let mem_bytes = runs.first().and_then(metrics).and_then(|m| match field(m, "memory_usage_byte") {
        Some(SyntaxTerm::Fourth(a)) => {
            let v = a.iter().filter_map(as_f64).fold(0.0f64, f64::max);
            if v > 0.0 { Some(v) } else { None }
        }
        _ => None,
    });
    let mut p_mem = model::new_panel("Peak Memory — latest run", "stat");
    p_mem.description = "max resident set size".into();
    p_mem.grid_w = 6;
    let d_mem = QueryResult {
        columns: vec!["value".into()],
        rows: mem_bytes.map(|v| vec![vec![format!("{:.0}", v)]]).unwrap_or_default(),
    };

    // Panel 4 — latest mean vs previous run (the change stat).
    let stat_rows: Vec<Vec<String>> = runs
        .iter()
        .take(2)
        .filter_map(|r| Some(vec![format!("{:.4}", mm(metrics(r), "mean")? * 1000.0)]))
        .collect();
    let mut p_stat = model::new_panel("Latest Mean", "stat");
    p_stat.description = "vs previous run".into();
    p_stat.grid_w = 6;
    let d_stat = QueryResult { columns: vec!["value".into()], rows: stat_rows };

    // Panel 5 — recent runs table.
    let tbl_rows: Vec<Vec<String>> = runs
        .iter()
        .take(20)
        .map(|r| {
            let g = |k: &str| field(r, k).and_then(as_str).unwrap_or_default();
            let m = metrics(r);
            let ms = |k: &str| mm(m, k).map(|v| format!("{:.2}", v * 1000.0)).unwrap_or_default();
            vec![g("commit"), g("binary"), g("branch"), ms("mean"), ms("stddev"), ms("min"), ms("max"), g("timestamp")]
        })
        .collect();
    let mut p_tbl = model::new_panel("Recent Benchmark Runs", "table");
    p_tbl.description = format!("{} run(s) in the store", runs.len());
    p_tbl.grid_w = 24;
    let d_tbl = QueryResult {
        columns: vec![
            "commit".into(), "binary".into(), "branch".into(), "mean_ms".into(),
            "stddev_ms".into(), "min_ms".into(), "max_ms".into(), "timestamp".into(),
        ],
        rows: tbl_rows,
    };

    // Panel 6 — test verdicts (loom / turmoil / unit), real pass/fail.
    let tests = load_all_tests();
    let test_rows: Vec<Vec<String>> = tests
        .iter()
        .take(20)
        .map(|t| {
            let g = |k: &str| field(t, k).and_then(as_str).unwrap_or_default();
            let passed = matches!(field(t, "passed"), Some(SyntaxTerm::B(Atom::Bool(true))));
            let np = field(t, "tests_passed").and_then(as_str).unwrap_or_default();
            let nf = field(t, "tests_failed").and_then(as_str).unwrap_or_default();
            let counts = if np.is_empty() { String::new() } else { format!("{}/{}", np, nf) };
            vec![
                if passed { "PASS".into() } else { "FAIL".into() },
                g("test_type"), g("binary"), counts, g("duration_ms"),
                field(t, "explored").and_then(as_str).unwrap_or_default(),
                g("timestamp"),
            ]
        })
        .collect();
    let mut p_tests = model::new_panel("Test Runs — loom / turmoil / unit", "table");
    p_tests.description = format!("{} test verdict(s)", tests.len());
    p_tests.grid_w = 24;
    let d_tests = QueryResult {
        columns: vec![
            "result".into(), "type".into(), "binary".into(), "pass/fail".into(),
            "duration_ms".into(), "schedules".into(), "timestamp".into(),
        ],
        rows: test_rows,
    };

    let title = if runs.is_empty() && tests.is_empty() {
        "spbench — no runs yet (run: spbench run <cmd> / test <cmd> --type loom)".to_string()
    } else {
        format!("spbench — {} bench, {} test run(s), real data", runs.len(), tests.len())
    };
    let (p_alert, d_alert) = render_regression_alerts(&runs);
    let html = render::render_dashboard(
        &title,
        vec![(p_alert, d_alert), (p_ts, d_ts), (p_bg, d_bg), (p_mem, d_mem), (p_stat, d_stat), (p_tbl, d_tbl), (p_tests, d_tests)],
        true,
    );
    // Live refresh — re-fetch the real numbers every 10s (no client-side data).
    html.replace(
        "<meta charset=\"utf-8\">",
        "<meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"10\">",
    )
}

// ── CLI commands ──────────────────────────────────────────────────

// ── Native benchmark loop — subsumes hyperfine + criterion ──────
//
// hyperfine resonance (sang adapt, 37 streams · 162,801 symbols · alphabet 114):
//   B/U irreducible: 1.18 bits/symbol  |  NB folds: 82.70%  |  lossless: 59%
//   main.rs code: 92.52% redundant — everything is "run cmd, time it, report stats"
//
// All 8 hyperfine invariants (s/hyperfine-invariants.s) collapsed into one function:
//   warmup → measure → estimate (criterion stats + bootstrap CIs) → compare → export.
// The criterion.rs engine provides the statistical analysis; this function provides
// the external-command execution that criterion's closure model doesn't cover.

/// Run an external command `runs` times, collect per-run wall-clock nanoseconds.
/// Returns a criterion::Sample with full statistics (mean, std_dev, median, MAD, min, max)
/// and the exit codes for diagnostics.
fn measure_external_command(cmd: &str, warmup: u32, runs: u32) -> (criterion::Sample, Vec<Option<i32>>) {
    for _ in 0..warmup {
        let _ = Command::new("sh").args(["-c", cmd]).output();
    }
    let n_runs = runs.max(1) as usize;
    let mut times = Vec::with_capacity(n_runs);
    let mut exit_codes = Vec::with_capacity(n_runs);
    for _ in 0..n_runs {
        let start = std::time::Instant::now();
        let out = Command::new("sh").args(["-c", cmd]).output();
        times.push(start.elapsed().as_secs_f64() * 1e9); // seconds → nanoseconds
        exit_codes.push(out.ok().and_then(|o| o.status.code()));
    }
    (criterion::Sample::new(times), exit_codes)
}

/// Serialize a benchmark run + criterion estimates to SyntaxTerm (hashtrinity codec),
/// matching the shape dashboard readers expect.
/// older readers ignore unknown keys, so this is a forward-only schema extension.
fn run_to_term(cmd: &str, sample: &criterion::Sample, estimates: &criterion::Estimates,
               outliers: &[(f64, criterion::OutlierLabel)], exit_codes: &[Option<i32>],
               change: Option<&criterion::ChangeEstimates>) -> SyntaxTerm {
    let num = |v: f64| SyntaxTerm::B(Atom::Num(format!("{v:.6}")));
    let outlier_label = |l: &criterion::OutlierLabel| SyntaxTerm::B(Atom::Str(
        match l { criterion::OutlierLabel::LowSevere => "low_severe".into(),
                  criterion::OutlierLabel::LowMild => "low_mild".into(),
                  criterion::OutlierLabel::NotAnOutlier => "none".into(),
                  criterion::OutlierLabel::HighMild => "high_mild".into(),
                  criterion::OutlierLabel::HighSevere => "high_severe".into() }));
    let mut fields = vec![
        ("command".into(), SyntaxTerm::B(Atom::Str(cmd.to_string()))),
        ("mean".into(), num(sample.mean)),
        ("stddev".into(), num(sample.std_dev)),
        ("median".into(), num(sample.median)),
        ("mad".into(), num(sample.mad)),
        ("min".into(), num(sample.min)),
        ("max".into(), num(sample.max)),
        ("n".into(), SyntaxTerm::B(Atom::Num(sample.n.to_string()))),
        ("mean_lower".into(), num(estimates.mean_ci.lower)),
        ("mean_upper".into(), num(estimates.mean_ci.upper)),
        ("times".into(), SyntaxTerm::Fourth(sample.values.iter().map(|&t| num(t)).collect())),
        ("outlier_labels".into(), SyntaxTerm::Fourth(outliers.iter().map(|(_, l)| outlier_label(l)).collect())),
        ("exit_codes".into(), SyntaxTerm::Fourth(exit_codes.iter().map(|c| match c {
            Some(code) => SyntaxTerm::B(Atom::Num(code.to_string())),
            None => SyntaxTerm::Nb,
        }).collect())),
    ];
    if let Some(ce) = change {
        fields.push(("change_mean".into(), num(ce.mean_change)));
        fields.push(("change_mean_lower".into(), num(ce.mean_change_ci.lower)));
        fields.push(("change_mean_upper".into(), num(ce.mean_change_ci.upper)));
        fields.push(("change_median".into(), num(ce.median_change)));
        fields.push(("p_value".into(), num(ce.p_value)));
        fields.push(("decision".into(), SyntaxTerm::B(Atom::Str(
            match ce.decision {
                criterion::ChangeDecision::Improved => "improved",
                criterion::ChangeDecision::Regressed => "regressed",
                criterion::ChangeDecision::NonSignificant => "no_change",
                criterion::ChangeDecision::ChangedUncertain => "uncertain",
            }.into()))));
    }
    SyntaxTerm::Bu(vec![("results".into(), SyntaxTerm::Fourth(vec![SyntaxTerm::Bu(fields)]))])
}

fn cmd_run(args: &[String]) {
    if args.is_empty() {
        eprintln!("usage: spbench run <command> [--binary name] [--warmup N] [--runs N] [--base run-id] [--nresamples N] [--confidence-level F] [--parameter-scan var min max step]");
        return;
    }
    let mut cmd_parts: Vec<String> = vec![];
    let mut binary = "bench".into();
    let mut warmup = 3u32;
    let mut runs = 10u32;
    let mut base_id: Option<String> = None;
    let mut config = criterion::BenchmarkConfig::default();
    let mut param_scan: Option<(String, f64, f64, f64)> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => { i += 1; binary = args.get(i).cloned().unwrap_or(binary); }
            "--warmup" => { i += 1; warmup = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(warmup); }
            "--runs" => { i += 1; runs = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(runs); }
            "--base" => { i += 1; base_id = args.get(i).cloned(); }
            "--nresamples" => { i += 1; config.nresamples = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(config.nresamples); }
            "--confidence-level" => { i += 1; config.confidence_level = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(config.confidence_level); }
            "--parameter-scan" => {
                let var = args.get(i + 1).cloned().unwrap_or_default();
                let min = args.get(i + 2).and_then(|s| s.parse().ok()).unwrap_or(0.0);
                let max = args.get(i + 3).and_then(|s| s.parse().ok()).unwrap_or(1.0);
                let step = args.get(i + 4).and_then(|s| s.parse().ok()).unwrap_or(1.0);
                param_scan = Some((var, min, max, step));
                i += 4;
            }
            a => cmd_parts.push(a.to_string()),
        }
        i += 1;
    }
    let template = cmd_parts.join(" ");

    // ── hyperfine invariant 8: parameter scan ────────────────────────
    // If --parameter-scan is given, expand the template across [min, max)
    // and run each value as a separate benchmark, stored as one run group.
    if let Some((var, min, max, step)) = param_scan {
        let mut param = min;
        let mut results = vec![];
        while param <= max {
            let cmd = template.replace(&var, &format!("{param}"));
            let (sample, exit_codes) = measure_external_command(&cmd, warmup, runs);
            let estimates = criterion::Estimates::new(sample.clone(), &config, None);
            let outliers = criterion::tukey_outliers(&sample.values);
            let term = run_to_term(&cmd, &sample, &estimates, &outliers, &exit_codes, None);
            results.push(SyntaxTerm::Bu(vec![
                ("parameter".into(), SyntaxTerm::B(Atom::Num(format!("{param}")))),
                ("results".into(), term),
            ]));
            param += step;
        }
        let n_results = results.len();
        let (_provider, owner, repo, _event, commit, branch) = ci_provider();
        let run_id = format!("{}:{}:scan", commit, std::process::id());
        eprintln!("spbench: parameter-scan {}: [{}..{}] step {}", var, min, max, step);
        let run = SyntaxTerm::Bu(vec![
            ("run_id".into(), SyntaxTerm::B(Atom::Str(run_id.clone()))),
            ("commit".into(), SyntaxTerm::B(Atom::Str(commit))),
            ("branch".into(), SyntaxTerm::B(Atom::Str(branch))),
            ("owner".into(), SyntaxTerm::B(Atom::Str(owner))),
            ("repository".into(), SyntaxTerm::B(Atom::Str(repo))),
            ("binary".into(), SyntaxTerm::B(Atom::Str(binary))),
            ("timestamp".into(), SyntaxTerm::B(Atom::Str(timestamp()))),
            ("parameter_scan".into(), SyntaxTerm::B(Atom::Str(var))),
            ("results".into(), SyntaxTerm::Fourth(results)),
        ]);
        store_run(&run_id, &run);
        eprintln!("  done — stored as {} ({} values)", run_id, n_results);
        return;
    }

    // ── single command: warmup → measure → estimate → compare ──────
    let cmd = template;
    let (_provider, owner, repo, _event, commit, branch) = ci_provider();
    let run_id = format!("{}:{}", commit, std::process::id());
    eprintln!("spbench: run {} (binary={}, warmup={}, runs={})", run_id, binary, warmup, runs);

    let (sample, exit_codes) = measure_external_command(&cmd, warmup, runs);
    let estimates = criterion::Estimates::new(sample.clone(), &config, None);
    let outliers = criterion::tukey_outliers(&sample.values);
    let zscore_idxs = criterion::modified_zscore_outliers(&sample.values, 14.826);

    // Comparison if base provided
    let change = base_id.as_ref().and_then(|base| {
        let base_run = fetch_run(&format!("run:{}", base))?;
        let base_times = field(&base_run, "results")
            .and_then(|r| match r { SyntaxTerm::Fourth(a) => a.first(), _ => None })
            .and_then(|r| field(r, "times"))
            .and_then(|t| match t {
                SyntaxTerm::Fourth(v) => Some(v.iter().filter_map(|x| match x {
                    SyntaxTerm::B(Atom::Num(s)) | SyntaxTerm::B(Atom::Str(s)) => s.parse::<f64>().ok(),
                    _ => None,
                }).collect::<Vec<f64>>()),
                _ => None,
            })?;
        let base_sample = criterion::Sample::new(base_times);
        Some(criterion::ChangeEstimates::new(&base_sample, &sample, &config))
    });

    let report = criterion::format_cli_report(&format!("{} ({})", binary, cmd),
        &estimates, change.as_ref(), &outliers);
    eprintln!("{}", report);
    if !zscore_idxs.is_empty() {
        eprintln!("  [hyperfine-style] modified Z-score outliers: {} (Iglewicz & Hoaglin, threshold=14.826)", zscore_idxs.len());
    }

    let results = run_to_term(&cmd, &sample, &estimates, &outliers, &exit_codes, change.as_ref());
    let run = SyntaxTerm::Bu(vec![
        ("run_id".into(), SyntaxTerm::B(Atom::Str(run_id.clone()))),
        ("commit".into(), SyntaxTerm::B(Atom::Str(commit))),
        ("branch".into(), SyntaxTerm::B(Atom::Str(branch))),
        ("owner".into(), SyntaxTerm::B(Atom::Str(owner))),
        ("repository".into(), SyntaxTerm::B(Atom::Str(repo))),
        ("binary".into(), SyntaxTerm::B(Atom::Str(binary))),
        ("timestamp".into(), SyntaxTerm::B(Atom::Str(timestamp()))),
        ("results".into(), results),
    ]);
    store_run(&run_id, &run);
    enqueue_processing(&run_id);
    eprintln!("  done — stored as {}", run_id);
}

// ── Test types: deterministic schedule exploration ────────────────
// A test type is Axiom V flaw-injection over a nondeterminism space —
// loom explores thread interleavings, turmoil explores network/timing
// schedules. Same run → observe → store pipeline, α = the schedule kind.

/// Best-effort parse of an explored-schedule count from a harness's output.
/// Returns None rather than inventing a number (THE BAR).
fn parse_explored(out: &str) -> Option<u64> {
    let lc = out.to_ascii_lowercase();
    for kw in ["interleaving", "execution", "permutation", "schedule", "branch"] {
        for line in lc.lines().filter(|l| l.contains(kw)) {
            // pull the first integer on a line that mentions the space
            let n: String = line.chars().skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(v) = n.parse::<u64>() {
                if v > 0 { return Some(v); }
            }
        }
    }
    None
}

/// Parse a cargo/libtest summary: "test result: ok. N passed; M failed; ...".
/// Returns (passed, failed) if present — the substance behind a green verdict.
fn parse_test_counts(out: &str) -> Option<(u64, u64)> {
    let line = out.lines().find(|l| l.contains("test result:"))?;
    let num_before = |kw: &str| -> Option<u64> {
        let idx = line.find(kw)?;
        line[..idx].rsplit(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())
            .and_then(|s| s.parse().ok())
    };
    Some((num_before("passed")?, num_before("failed").unwrap_or(0)))
}

fn cmd_test(args: &[String]) {
    if args.is_empty() {
        eprintln!("usage: spbench test <command> [--type loom|turmoil|unit] [--binary name] [--seed N]");
        return;
    }
    let mut cmd_parts: Vec<String> = vec![];
    let mut ttype = "unit".to_string();
    let mut binary = "test".to_string();
    let mut seed: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--type" => { i += 1; ttype = args.get(i).cloned().unwrap_or(ttype); }
            "--binary" => { i += 1; binary = args.get(i).cloned().unwrap_or(binary); }
            "--seed" => { i += 1; seed = args.get(i).cloned(); }
            a => cmd_parts.push(a.to_string()),
        }
        i += 1;
    }
    let cmd = cmd_parts.join(" ");
    let (_provider, owner, repo, _event, commit, branch) = ci_provider();
    let run_id = format!("{}:{}", commit, std::process::id());
    eprintln!("spbench: test {} (type={}, binary={})", run_id, ttype, binary);

    // Inject the cfg/env the harness expects, then capture the deterministic verdict.
    //   loom    → RUSTFLAGS=--cfg loom (compile the interleaving explorer in)
    //   turmoil → deterministic seeded sim; pass the seed through if given
    let mut c = Command::new("sh");
    c.args(["-c", &cmd]);
    match ttype.as_str() {
        "loom" => { c.env("RUSTFLAGS", "--cfg loom"); }
        "turmoil" => { if let Some(s) = &seed { c.env("TURMOIL_SEED", s); } }
        _ => {}
    }
    let start = std::time::Instant::now();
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
    let explored = parse_explored(&stdout).or_else(|| parse_explored(&stderr));
    let counts = parse_test_counts(&stdout).or_else(|| parse_test_counts(&stderr));

    let mut fields = vec![
        ("run_id".to_string(), SyntaxTerm::B(Atom::Str(run_id.clone()))),
        ("kind".into(), SyntaxTerm::B(Atom::Str("test".into()))),
        ("test_type".into(), SyntaxTerm::B(Atom::Str(ttype.clone()))),
        ("commit".into(), SyntaxTerm::B(Atom::Str(commit))),
        ("branch".into(), SyntaxTerm::B(Atom::Str(branch))),
        ("owner".into(), SyntaxTerm::B(Atom::Str(owner))),
        ("repository".into(), SyntaxTerm::B(Atom::Str(repo))),
        ("binary".into(), SyntaxTerm::B(Atom::Str(binary.clone()))),
        ("timestamp".into(), SyntaxTerm::B(Atom::Str(timestamp()))),
        ("command".into(), SyntaxTerm::B(Atom::Str(cmd.clone()))),
        ("passed".into(), SyntaxTerm::B(Atom::Bool(passed))),
        ("duration_ms".into(), SyntaxTerm::B(Atom::Num(format!("{:.2}", dur_ms)))),
    ];
    if let Some(s) = &seed {
        fields.push(("seed".into(), SyntaxTerm::B(Atom::Str(s.clone()))));
    }
    if let Some(n) = explored {
        fields.push(("explored".into(), SyntaxTerm::B(Atom::Num(n.to_string()))));
    }
    if let Some((p, f)) = counts {
        fields.push(("tests_passed".into(), SyntaxTerm::B(Atom::Num(p.to_string()))));
        fields.push(("tests_failed".into(), SyntaxTerm::B(Atom::Num(f.to_string()))));
    }
    store_test(&run_id, &SyntaxTerm::Bu(fields));

    let mark = if passed { "✅ PASS" } else { "❌ FAIL" };
    let exp = explored.map(|n| format!(", {} schedules explored", n)).unwrap_or_default();
    let cnt = counts.map(|(p, f)| format!(", {} passed/{} failed", p, f)).unwrap_or_default();
    println!("{} [{}] {} ({:.1} ms{}{})", mark, ttype, binary, dur_ms, cnt, exp);
    eprintln!("  stored as test:{}", run_id);
    if !passed {
        // Surface the failing schedule/output — the collapse's floor (the violation).
        let tail: String = stderr.lines().rev().take(20).collect::<Vec<_>>()
            .into_iter().rev().collect::<Vec<_>>().join("\n");
        if !tail.trim().is_empty() { eprintln!("{}", tail); }
    }
}

fn cmd_test_list() {
    let tests = load_all_tests();
    if tests.is_empty() {
        println!("  no test runs yet — spbench test <cmd> --type loom|turmoil");
        return;
    }
    for t in &tests {
        let g = |k: &str| field(t, k).and_then(as_str).unwrap_or_default();
        let passed = matches!(field(t, "passed"), Some(SyntaxTerm::B(Atom::Bool(true))));
        let mark = if passed { "✅" } else { "❌" };
        let exp = field(t, "explored").and_then(as_str)
            .map(|n| format!("  {}sched", n)).unwrap_or_default();
        let np = field(t, "tests_passed").and_then(as_str).unwrap_or_default();
        let cnt = if np.is_empty() { String::new() } else {
            format!("  {}p/{}f", np, field(t, "tests_failed").and_then(as_str).unwrap_or_default())
        };
        println!("  {} [{}] {}{}  {}ms{}  {}",
            mark, g("test_type"), g("binary"), cnt, g("duration_ms"), exp, g("timestamp"));
    }
}

// ── Comparison engine ─────────────────────────────────────────────

fn compare_results(base: &SyntaxTerm, head: &SyntaxTerm) -> String {
    let get_val = |st: &SyntaxTerm| -> Option<f64> {
        let fields = match st { SyntaxTerm::Bu(f) => f, _ => return None };
        fields.iter().find(|(k, _)| k == "results")
            .and_then(|(_, v)| match v {
                SyntaxTerm::Fourth(arr) => arr.first(),
                _ => None,
            })
            .and_then(|r| match r {
                SyntaxTerm::Bu(f) => f.iter().find(|(k, _)| k == "mean" || k == "value")
                    .and_then(|(_, v)| match v { SyntaxTerm::B(Atom::Num(s)) => s.parse().ok(), _ => None }),
                _ => None,
            })
    };
    match (get_val(base), get_val(head)) {
        (Some(bv), Some(hv)) => {
            let change = if bv != 0.0 { ((hv - bv) / bv) * 100.0 } else { 0.0 };
            let cat = if change.abs() < 0.5 { "no change" }
            else if change > 0.0 { "regression" } else { "improvement" };
            let icon = match cat { "regression" => "🔴", "improvement" => "🟢", _ => "⚪" };
            format!("| benchmark | base | head | change | status |\n|---|---|---|---|---|\n| run | {:.4} | {:.4} | {:+.2}% | {} {} |\n",
                    bv, hv, change, icon, cat)
        }
        _ => "insufficient data for comparison".into(),
    }
}

fn cmd_list() {
    let db = db_dir();
    let out = Command::new(sang_bin())
        .args(["db", "kv", "keys", &db, "runs", "run:"])
        .output();
    if let Ok(o) = out {
        let body = String::from_utf8_lossy(&o.stdout);
        for line in body.lines().filter(|l| l.starts_with("run:")) {
            if let Some(run) = fetch_run(line) {
                let fields = match &run { SyntaxTerm::Bu(f) => f, _ => continue };
                let get = |name: &str| -> String {
                    fields.iter().find(|(k, _)| k == name)
                        .and_then(|(_, v)| match v { SyntaxTerm::B(Atom::Str(s)) => Some(s.clone()), SyntaxTerm::B(Atom::Num(s)) => Some(s.clone()), _ => None })
                        .unwrap_or_default()
                };
                println!("  {}  {}  {}  {}", line, get("binary"), get("commit"), get("timestamp"));
            }
        }
    }
    let dir = std::path::Path::new(&db).join("runs");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
            if !name.ends_with(".json") { continue }
            let key = name.trim_end_matches(".json").replace('_', ":");
            if let Some(run) = fetch_run(&key) {
                let fields = match &run { SyntaxTerm::Bu(f) => f, _ => continue };
                let get = |name: &str| -> String { fields.iter().find(|(k, _)| k == name).and_then(|(_, v)| match v { SyntaxTerm::B(Atom::Str(s)) | SyntaxTerm::B(Atom::Num(s)) => Some(s.clone()), _ => None }).unwrap_or_default() };
                println!("  {}  {}  {}  {}", key, get("binary"), get("commit"), get("timestamp"));
            }
        }
    }
}

fn cmd_compare(args: &[String]) {
    if args.len() < 2 {
        eprintln!("usage: spbench compare <base-run-id> <head-run-id>");
        return;
    }
    match (fetch_run(&format!("run:{}", args[0])), fetch_run(&format!("run:{}", args[1]))) {
        (Some(base), Some(head)) => println!("{}", compare_results(&base, &head)),
        (None, _) => eprintln!("base not found: {}", args[0]),
        (_, None) => eprintln!("head not found: {}", args[1]),
    }
}

fn cmd_query(args: &[String]) {
    let mut surface = Surface::Json;
    let mut spec_parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--surface" => {
                i += 1;
                surface = match args.get(i).map(|s| s.as_str()) {
                    Some("csv") => Surface::Csv,
                    Some("yaml") => Surface::Yaml,
                    Some("toon") => Surface::Toon,
                    Some("poml") => Surface::Poml,
                    Some("baml") => Surface::Baml,
                    _ => Surface::Json,
                };
            }
            a => spec_parts.push(a.to_string()),
        }
        i += 1;
    }
    let spec = spec_parts.join(" ");
    let out = Command::new(sang_bin()).args(["data", &spec]).output();
    if let Ok(o) = out {
        let body = String::from_utf8_lossy(&o.stdout);
        if matches!(surface, Surface::Json) {
            print!("{body}");
            return;
        }
        let result = bedrock::ui::dashboard::build_result(&body);
        if !result.rows.is_empty() || !result.columns.is_empty() {
            let term = result.to_term();
            print!("{}", render_surface(&term, surface));
        } else {
            let parsed = parse_surface(Surface::Json, &body).or_else(|_| parse_surface(Surface::Csv, &body));
            match parsed {
                Ok(term) => print!("{}", render_surface(&term, surface)),
                Err(_) => print!("{body}"),
            }
        }
    }
}

fn cmd_kiosk(_args: &[String]) {
    eprintln!("sang-dashboard: use `spbench serve [port] [dashboard-dir]`");
    eprintln!("  Default: http://localhost:8080  (sang-dashboard WASM kiosk)");
}

fn cmd_config() {
    println!("spbench config (Bridge policy for benchmarking):");
    println!("  measurement:    native walltime loop / eBPF (simulation) / time -v (memory)");
    println!("  test types:     loom (interleaving space) / turmoil (network-fault space) / unit");
    println!("                  — one schedule-explorer, α = schedule kind (Axiom V flaw injection)");
    println!("  storage:        sang db redis :6379 + sang db pg :5432");
    println!("  archival:       syncfold s3 backup → S3/R2/rustfs");
    println!("  processing:     hexis (HashTrinity work queue, replaces Temporal)");
    println!("  serialization:  hashtrinity codec (replaces serde), query --surface csv");
    println!("  dashboard:      bedrock kiosk (spbench serve :PORT)");
    println!("  queries:        sang data SELECT ...");
    println!("  CI action:      sang serve --app :8080");
}

fn cmd_report() {
    println!("## spbench Benchmark Report");
    println!("");
    println!("To compare: `spbench compare <base-id> <head-id>`");
    println!("To dashboard: `spbench kiosk`");
    println!("To query: `spbench query [--surface csv] \"<spec>\"`");
}

// ── HTTP server (bedrock) — CodSpeed SaaS parity ─────────

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
     .replace('"', "&quot;").replace('\'', "&#39;")
}

fn page_layout(title: &str, active: &str, content: &str) -> String {
    let active_str = active;
    let tab = |name: &str, label: &str, path: &str| -> String {
        let cls = if name == active_str { "active" } else { "" };
        format!(r#"<a href="{p}" class="{c}">{l}</a>"#, p=path, c=cls, l=label)
    };
    let tabs = tab("overview","Overview","/")
        + &tab("branches","Branches","/branches")
        + &tab("benchmarks","Benchmarks","/benchmarks")
        + &tab("runs","Runs","/runs")
        + &tab("settings","Settings","/settings");
    format!(r###"<!DOCTYPE html><html lang="en" data-theme="dark"><head>
<meta charset="utf-8"><title>{t} — spbench</title>
<style>
:root{{--bg:#0f1014;--panel-bg:#181b20;--text:#c8ccd4;--tw:rgba(200,204,212,0.5);--te:#e8ecf4;--bar-bg:#252830;--accent:#6c8cff;--green:#2f9e44;--red:#e03131;--orange:#e8590c;--yellow:#f08c00;--font:Inter,-apple-system,sans-serif;--mono:'SF Mono',SFMono-Regular,Consolas,monospace}}
*{{margin:0;padding:0;box-sizing:border-box}}body{{background:var(--bg);color:var(--text);font-family:var(--font);font-size:13px;overflow-x:hidden}}
.nav{{display:flex;align-items:center;height:48px;padding:0 24px;gap:16px;border-bottom:1px solid rgba(255,255,255,0.06);background:#0d0e12}}
.nav .brand{{font-size:15px;font-weight:700;color:var(--te);letter-spacing:-.02em}}
.nav .brand span{{color:var(--accent)}}
.nav a{{color:var(--tw);text-decoration:none;font-size:12px;font-weight:600;padding:4px 10px;border-radius:4px;transition:all .1s}}
.nav a:hover,.nav a.active{{color:var(--te);background:rgba(255,255,255,0.04)}}
.nav .sp{{flex:1}}
.nav .user{{font-size:11px;color:var(--tw)}}
.page{{max-width:1200px;margin:0 auto;padding:24px}}
.page h1{{font-size:20px;font-weight:700;color:var(--te);margin-bottom:4px}}
.page .sub{{color:var(--tw);font-size:12px;margin-bottom:20px}}
.card{{background:var(--panel-bg);border:1px solid rgba(255,255,255,0.06);border-radius:6px;padding:16px;margin-bottom:12px}}
.card h2{{font-size:14px;font-weight:600;color:var(--te);margin-bottom:8px}}
.card .num{{font-size:28px;font-weight:700;color:var(--te);font-family:var(--mono)}}
.card .num.g{{color:var(--green)}} .card .num.r{{color:var(--red)}} .card .num.o{{color:var(--orange)}}
.card .lbl{{font-size:11px;color:var(--tw)}}
.grid2{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}}
.grid3{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;margin-bottom:12px}}
.grid4{{display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:12px;margin-bottom:12px}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th{{text-align:left;padding:8px;color:var(--tw);font-weight:600;font-size:10px;text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid rgba(255,255,255,0.06)}}
td{{padding:8px;border-bottom:1px solid rgba(255,255,255,0.03);font-family:var(--mono);font-size:11px;vertical-align:middle}}
tr:hover td{{background:rgba(255,255,255,0.02)}}
.badge{{display:inline-block;padding:1px 6px;border-radius:3px;font-size:10px;font-weight:700;text-transform:uppercase}}
.bad-g{{background:rgba(47,158,68,0.12);color:var(--green)}} .bad-r{{background:rgba(224,49,49,0.12);color:var(--red)}} .bad-o{{background:rgba(232,89,12,0.12);color:var(--orange)}} .bad-n{{background:rgba(200,204,212,0.08);color:var(--tw)}}
.bad-y{{background:rgba(240,140,0,0.12);color:var(--yellow)}}
.cta{{display:inline-block;padding:6px 14px;border-radius:4px;background:var(--accent);color:#fff;font-size:12px;font-weight:600;text-decoration:none;border:none;cursor:pointer}}
.cta:hover{{filter:brightness(1.1)}}
.cta-outline{{background:transparent;color:var(--accent);border:1px solid var(--accent);padding:5px 13px}}
.empty{{padding:40px;text-align:center;color:var(--tw);font-size:13px}}
.empty code{{background:rgba(255,255,255,0.04);padding:2px 6px;border-radius:3px;font-family:var(--mono);font-size:11px}}
.mono{{font-family:var(--mono)}}
.bar-row{{display:flex;align-items:center;gap:8px;margin:2px 0}}
.bar{{height:6px;border-radius:3px;background:var(--bar-bg);flex:1;overflow:hidden}}
.bar-fill{{height:100%;border-radius:3px;background:var(--accent);transition:width .2s}}
.bar-fill.g{{background:var(--green)}} .bar-fill.r{{background:var(--red)}} .bar-fill.o{{background:var(--orange)}}
.bar-val{{font-family:var(--mono);font-size:11px;width:70px;text-align:right;color:var(--text)}}
.summary-line{{display:flex;gap:24px;margin-bottom:16px;flex-wrap:wrap}}
.summary-line .sl{{font-size:11px}}
.summary-line .sl b{{color:var(--te);font-size:14px;font-weight:700}}
</style></head><body><div class="nav">
<div class="brand"><span>sang</span>-codspeed</div>
{tabs}</div><div class="page">{c}</div></body></html>"###,
        t=esc(title), c=content)
}

fn run_link(run_id: &str) -> String {
    let stripped = run_id.strip_prefix("run:").unwrap_or(run_id);
    format!("/runs/{}", esc(stripped))
}

fn change_badge(change_pct: f64) -> String {
    if change_pct.abs() < 0.5 { r#"<span class="badge bad-n">no change</span>"#.into() }
    else if change_pct > 0.0 { format!(r#"<span class="badge bad-r">+{:.1}%</span>"#, change_pct) }
    else { format!(r#"<span class="badge bad-g">{:.1}%</span>"#, change_pct) }
}

fn cmd_serve(args: &[String]) {
    let port = args.first().and_then(|s| s.parse::<u16>().ok()).unwrap_or(8080);
    let rt = tokio::runtime::Runtime::new().expect("failed to start tokio runtime");
    rt.block_on(async move {
        serve_http(port).await;
    });
}

async fn serve_http(port: u16) {
    let overview = |_req| {
        let html = render_overview();
        bedrock::Response::ok(html.into_bytes())
            .with_header("content-type", "text/html; charset=utf-8")
    };
    let branches_page = |_req| {
        let html = render_branches_page();
        bedrock::Response::ok(html.into_bytes())
            .with_header("content-type", "text/html; charset=utf-8")
    };
    let benchmarks_page = |_req| {
        let html = render_benchmarks_page();
        bedrock::Response::ok(html.into_bytes())
            .with_header("content-type", "text/html; charset=utf-8")
    };
    let runs_page = |_req| {
        let html = render_runs_list_page();
        bedrock::Response::ok(html.into_bytes())
            .with_header("content-type", "text/html; charset=utf-8")
    };
    let settings_page = |_req| {
        let html = render_settings_page();
        bedrock::Response::ok(html.into_bytes())
            .with_header("content-type", "text/html; charset=utf-8")
    };

    let oauth_start = |_req| handle_github_oauth_start();
    let oauth_cb = |req| handle_github_oauth_callback(req);
    let webhook = |req| handle_github_webhook(req);

    let router = bedrock::Router::new()
        .route_sync(bedrock::Method::GET, "/", overview)
        .route_sync(bedrock::Method::GET, "/index.html", overview)
        .route_sync(bedrock::Method::GET, "/overview", overview)
        .route_sync(bedrock::Method::GET, "/branches", branches_page)
        .route_sync(bedrock::Method::GET, "/benchmarks", benchmarks_page)
        .route_sync(bedrock::Method::GET, "/runs", runs_page)
        .route_sync(bedrock::Method::GET, "/settings", settings_page)
        .route_sync(bedrock::Method::GET, "/health", |_| {
            bedrock::Response::ok(b"ok".to_vec())
                .with_header("content-type", "text/plain")
        })
        .route_sync(bedrock::Method::GET, "/api/runs", |_| api_runs())
        .route_sync(bedrock::Method::POST, "/api/query", |req| api_query(req))
        // GitHub OAuth
        .route_sync(bedrock::Method::GET, "/auth/github/start", oauth_start)
        .route_sync(bedrock::Method::GET, "/auth/github/callback", oauth_cb)
        // GitHub webhook
        .route_sync(bedrock::Method::POST, "/api/webhook/github", webhook)
        // Settings API
        .route_sync(bedrock::Method::GET, "/api/settings", |_| api_settings_get())
        .route_sync(bedrock::Method::POST, "/api/settings", |req| api_settings_set(req));

    eprintln!("spbench serve: http://0.0.0.0:{}", port);
    eprintln!("  overview:    http://localhost:{}/", port);
    eprintln!("  branches:    http://localhost:{}/branches", port);
    eprintln!("  benchmarks:  http://localhost:{}/benchmarks", port);
    eprintln!("  runs:        http://localhost:{}/runs", port);
    eprintln!("  settings:    http://localhost:{}/settings", port);
    eprintln!("  oauth:       http://localhost:{}/auth/github/start", port);
    eprintln!("  webhook:     http://localhost:{}/api/webhook/github", port);
    bedrock::serve(format!("0.0.0.0:{}", port), router).await.unwrap();
}

// ── Page renderers ──────────────────────────────────────────

fn render_overview() -> String {
    let runs = load_all_runs();
    let tests = load_all_tests();
    let n_runs = runs.len();
    let n_tests = tests.len();

    let latest = runs.first();
    let latest_mean = latest.and_then(metrics)
        .and_then(|m| field(m, "mean").and_then(as_f64))
        .map(|v| format!("{:.2}", v * 1000.0)).unwrap_or_default();
    let latest_bin = latest.and_then(|r| field(r, "binary").and_then(as_str)).unwrap_or_default();
    let _latest_commit = latest.and_then(|r| field(r, "commit").and_then(as_str)).unwrap_or_default();

    let binaries: std::collections::HashSet<String> = runs.iter()
        .filter_map(|r| field(r, "binary").and_then(as_str))
        .collect();
    let n_bins = binaries.len();

    // Compute recent trend: last run vs the one before it (per binary, first match)
    let mut trend_ms = String::new();
    let mut trend_dir = 'n';
    if runs.len() >= 2 {
        let m0 = metrics(&runs[0]).and_then(|m| field(m, "mean").and_then(as_f64));
        let m1 = metrics(&runs[1]).and_then(|m| field(m, "mean").and_then(as_f64));
        if let (Some(cur), Some(prev)) = (m0, m1) {
            let pct = if prev != 0.0 { ((cur - prev) / prev) * 100.0 } else { 0.0 };
            trend_dir = if pct.abs() < 0.5 { 'n' } else if pct > 0.0 { 'r' } else { 'g' };
            trend_ms = format!("{}", pct.abs() as i64);
        }
    }

    let cards = format!(r#"<div class="grid4">
<div class="card"><div class="num">{n_runs}</div><div class="lbl">Benchmark Runs</div></div>
<div class="card"><div class="num">{n_tests}</div><div class="lbl">Test Runs</div></div>
<div class="card"><div class="num">{n_bins}</div><div class="lbl">Benchmarks</div></div>
<div class="card"><div class="num {tc}">{tr}</div><div class="lbl">Latest vs Previous (%)</div></div>
</div>"#,
        tc = if trend_dir == 'r' { "r" } else if trend_dir == 'g' { "g" } else { "" },
        tr = if trend_ms.is_empty() { "—" } else { &trend_ms });

    let mut latest_info = String::new();
    if let Some(r) = latest {
        let g = |k: &str| field(r, k).and_then(as_str).unwrap_or_default();
        let short = if g("commit").len() > 8 { &g("commit")[..8] } else { &g("commit") };
        latest_info = format!("<div class=\"summary-line\">
<div class=\"sl\">Latest binary: <b>{}</b></div>
<div class=\"sl\">Commit: <b>{}</b></div>
<div class=\"sl\">Branch: <b>{}</b></div>
<div class=\"sl\">Mean: <b>{} ms</b></div>
<div class=\"sl\">Timestamp: <b>{}</b></div>
</div>",
            esc(&latest_bin), esc(short), esc(&g("branch")), esc(&latest_mean), esc(&g("timestamp")));
    }

    // Recent runs table
    let mut rows = String::new();
    for r in runs.iter().take(25) {
        let g = |k: &str| field(r, k).and_then(as_str).unwrap_or_default();
        let m = metrics(r);
        let ms = |k: &str| m.and_then(|m| field(m, k)).and_then(as_f64)
            .map(|v| format!("{:.2}", v * 1000.0)).unwrap_or_default();
        let run_id = g("run_id");
        let link = run_link(&run_id);
        let short = if g("commit").len() > 8 { &g("commit")[..8] } else { &g("commit") };
        rows.push_str(&format!("<tr><td><a href=\"{link}\" style=\"color:var(--accent);text-decoration:none\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(short), esc(&g("binary")), esc(&g("branch")), esc(&ms("mean")), esc(&ms("min")), esc(&ms("max")), esc(&g("timestamp"))));
    }
    let tbl = if rows.is_empty() {
        r#"<div class="empty">No benchmark runs yet. Run <code>spbench run &lt;command&gt;</code><br>or <code>spbench serve</code> to start the dashboard.</div>"#.into()
    } else {
        format!("<table><tr><th>Commit</th><th>Binary</th><th>Branch</th><th>Mean (ms)</th><th>Min (ms)</th><th>Max (ms)</th><th>Timestamp</th></tr>{rows}</table>")
    };

    let content = format!("<h1>Overview</h1><div class=\"sub\">spbench — benchmark and test dashboard</div>{cards}{latest_info}<div class=\"card\"><h2>Recent Benchmark Runs</h2>{tbl}</div>");
    page_layout("Overview", "overview", &content)
}

fn render_branches_page() -> String {
    let runs = load_all_runs();
    let mut branches: std::collections::BTreeMap<String, std::collections::BTreeMap<String, Vec<f64>>> = std::collections::BTreeMap::new();
    for r in &runs {
        let br = field(r, "branch").and_then(as_str).unwrap_or_else(|| "unknown".into());
        let bin = field(r, "binary").and_then(as_str).unwrap_or_else(|| "default".into());
        if let Some(m) = metrics(r) {
            if let Some(v) = field(m, "mean").and_then(as_f64) {
                branches.entry(br).or_default().entry(bin).or_default().push(v);
            }
        }
    }

    if branches.is_empty() {
        let c = r#"<div class="empty">No branch data yet</div>"#.to_string();
        return page_layout("Branches", "branches", &c);
    }

    let mut sections = String::new();
    for (branch, binaries) in &branches {
        let mut b_rows = String::new();
        for (bin, vals) in binaries {
            let avg = vals.iter().sum::<f64>() / vals.len() as f64;
            let min = vals.iter().cloned().fold(f64::MAX, f64::min);
            let max = vals.iter().cloned().fold(f64::MIN, f64::max);
            let last = vals.last().map(|v| format!("{:.2}", v * 1000.0)).unwrap_or_default();
            b_rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td><td>{}</td></tr>",
                esc(bin), vals.len(), avg * 1000.0, min * 1000.0, max * 1000.0, esc(&last)));
        }
        sections.push_str(&format!("<h2 style=\"font-size:15px;font-weight:600;color:var(--te);margin:16px 0 8px\">{}</h2><table><tr><th>Binary</th><th>Runs</th><th>Mean (ms)</th><th>Min (ms)</th><th>Max (ms)</th><th>Latest (ms)</th></tr>{}</table>", esc(branch), b_rows));
    }

    let content = format!("<h1>Branches</h1><div class=\"sub\">{} branch(es) tracked</div>{}", branches.len(), sections);
    page_layout("Branches", "branches", &content)
}

fn render_benchmarks_page() -> String {
    let runs = load_all_runs();
    let mut bins: std::collections::BTreeMap<String, Vec<f64>> = std::collections::BTreeMap::new();
    for r in &runs {
        let b = field(r, "binary").and_then(as_str).unwrap_or_else(|| "default".into());
        if let Some(m) = metrics(r) {
            if let Some(v) = field(m, "mean").and_then(as_f64) {
                bins.entry(b).or_default().push(v);
            }
        }
    }

    if bins.is_empty() {
        let c = r#"<div class="empty">No benchmarks yet</div>"#.to_string();
        return page_layout("Benchmarks", "benchmarks", &c);
    }

    let global_max = bins.values().flatten().cloned().fold(f64::MIN, f64::max);

    let mut rows = String::new();
    for (name, vals) in &bins {
        let n = vals.len();
        let avg = vals.iter().sum::<f64>() / n as f64;
        let min = vals.iter().cloned().fold(f64::MAX, f64::min);
        let max = vals.iter().cloned().fold(f64::MIN, f64::max);
        let latest = vals.last().copied().unwrap_or(0.0);
        let pct = if global_max > 0.0 { (latest / global_max) * 100.0 } else { 0.0 };
        let bar_color = if latest > avg * 1.1 { "r" } else if latest < avg * 0.9 { "g" } else { "" };
        rows.push_str(&format!(r#"<tr><td><a href="/benchmarks/{}" style="color:var(--accent);text-decoration:none">{}</a></td>
<td>{}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td>
<td>{:.2}</td>
<td><div class="bar-row"><div class="bar"><div class="bar-fill {bc}" style="width:{pw:.0}%"></div></div><div class="bar-val">{lv:.2}</div></div></td></tr>"#,
            esc(name), esc(name), n, avg * 1000.0, min * 1000.0, max * 1000.0, latest * 1000.0,
            bc=bar_color, pw=pct, lv=latest * 1000.0));
    }

    let tbl = format!("<table><tr><th>Benchmark</th><th>Runs</th><th>Mean (ms)</th><th>Min (ms)</th><th>Max (ms)</th><th>Latest (ms)</th><th>Trend</th></tr>{rows}</table>");
    let content = format!("<h1>Benchmarks</h1><div class=\"sub\">{} benchmark(s) tracked</div><div class=\"card\">{tbl}</div>", bins.len());
    page_layout("Benchmarks", "benchmarks", &content)
}

fn render_runs_list_page() -> String {
    let runs = load_all_runs();
    let tests = load_all_tests();

    // Runs table
    let mut rows = String::new();
    for r in &runs {
        let g = |k: &str| field(r, k).and_then(as_str).unwrap_or_default();
        let m = metrics(r);
        let _v_mean = m.and_then(|m| field(m, "mean")).and_then(as_f64);
        let ms = |k: &str| m.and_then(|m| field(m, k)).and_then(as_f64)
            .map(|v| format!("{:.2}", v * 1000.0)).unwrap_or_default();
        let run_id = g("run_id");
        let link = run_link(&run_id);
        let short = if g("commit").len() > 8 { &g("commit")[..8] } else { &g("commit") };
        let ts = g("timestamp");
        let short_ts = if ts.len() > 16 { &ts[..16] } else { &ts };

        // Decide status badge based on memory or no status
        let has_mem = m.map(|m| field(m, "memory_usage_byte").is_some()).unwrap_or(false);
        let badge = if has_mem { r#"<span class="badge bad-g">mem</span>"# } else { "" };

        let pct = percentiles_ms(m);
        let (p50, p95, p99) = match pct {
            Some((p50, p95, p99, n)) => (
                format!("{:.2}", p50),
                format!("{:.2} <span class=\"lbl\">(n={})</span>", p95, n),
                format!("{:.2}", p99),
            ),
            None => (String::new(), String::new(), String::new()),
        };

        rows.push_str(&format!(
            "<tr><td><a href=\"{link}\" style=\"color:var(--accent);text-decoration:none\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(short), esc(&g("binary")), esc(&g("branch")), esc(&ms("mean")), esc(&ms("min")),
            p50, p95, p99, esc(&ms("max")), badge, esc(short_ts)));
    }
    let runs_tbl = if rows.is_empty() {
        r#"<div class="empty">No runs yet</div>"#.into()
    } else {
        format!("<table><tr><th>Commit</th><th>Binary</th><th>Branch</th><th>Mean (ms)</th><th>Min (ms)</th><th>P50 (ms)</th><th>P95 (ms)</th><th>P99 (ms)</th><th>Max (ms)</th><th>Flags</th><th>Timestamp</th></tr>{rows}</table>")
    };

    // Tests table
    let mut t_rows = String::new();
    for t in &tests {
        let g = |k: &str| field(t, k).and_then(as_str).unwrap_or_default();
        let passed = matches!(field(t, "passed"), Some(SyntaxTerm::B(Atom::Bool(true))));
        let badge = if passed { r#"<span class="badge bad-g">pass</span>"# } else { r#"<span class="badge bad-r">fail</span>"# };
        let np = field(t, "tests_passed").and_then(as_str).unwrap_or_default();
        let nf = field(t, "tests_failed").and_then(as_str).unwrap_or_default();
        let counts = if np.is_empty() { String::new() } else { format!("{}/{}", np, nf) };
        t_rows.push_str(&format!("<tr><td>{badge}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&g("test_type")), esc(&g("binary")), esc(&counts), esc(&g("duration_ms")), esc(&g("timestamp"))));
    }
    let tests_tbl = if t_rows.is_empty() {
        String::new()
    } else {
        format!("<div class=\"card\"><h2>Test Verdicts</h2><table><tr><th>Result</th><th>Type</th><th>Binary</th><th>Pass/Fail</th><th>Duration (ms)</th><th>Timestamp</th></tr>{t_rows}</table></div>")
    };

    let content = format!("<h1>Runs</h1><div class=\"sub\">{} benchmark run(s), {} test run(s)</div><div class=\"card\"><h2>Benchmark Runs</h2>{runs_tbl}</div>{tests_tbl}", runs.len(), tests.len());
    page_layout("Runs", "runs", &content)
}

fn render_settings_page() -> String {
    let content = r###"<h1>Settings</h1><div class="sub">Project-level configuration</div>
<div class="grid3">
<div class="card"><h2>Regression Threshold</h2><div class="num">10%</div><div class="lbl">Default threshold for regression alerts</div></div>
<div class="card"><h2>PR Comments</h2><div class="num" style="font-size:24px">On Change</div><div class="lbl">Report on improvement, regression, or drop</div></div>
<div class="card"><h2>Retention</h2><div class="num">90d</div><div class="lbl">Automatic run retention period</div></div>
</div>
<div class="card"><h2>Informational Checks on Failure</h2><p style="color:var(--tw);font-size:12px;margin-top:4px">When enabled, status checks will be informational instead of failing when the threshold is exceeded.</p>
<p style="margin-top:8px"><span class="badge bad-y">Informational checks disabled</span></p>
<p style="margin-top:12px"><a class="cta cta-outline" href="#">Configure</a></p></div>
<div class="card"><h2>API Access</h2><p style="color:var(--tw);font-size:12px;margin-top:4px">REST API for programmatic access to benchmark data.</p>
<table style="margin-top:8px"><tr><th>Endpoint</th><th>Method</th><th>Description</th></tr>
<tr><td>/api/runs</td><td>GET</td><td>List all run IDs</td></tr>
<tr><td>/api/query</td><td>POST</td><td>Query benchmark data</td></tr>
<tr><td>/health</td><td>GET</td><td>Health check</td></tr>
</table></div>"###;
    page_layout("Settings", "settings", content)
}

fn api_runs() -> bedrock::Response {
    let db = db_dir();
    let out = Command::new(sang_bin())
        .args(["db", "kv", "keys", &db, "runs", "run:"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let body = String::from_utf8_lossy(&o.stdout).into_owned();
            let runs: Vec<String> = body.lines()
                .filter(|l| l.starts_with("run:")).map(|l| l.to_string()).collect();
            let json = format!("[{}]", runs.iter()
                .map(|r| format!("\"{}\"", r))
                .collect::<Vec<_>>().join(","));
            bedrock::Response::ok(json.into_bytes())
                .with_header("content-type", "application/json")
        }
        _ => bedrock::Response::new(
            bedrock::StatusCode::INTERNAL_SERVER_ERROR,
            b"sang db query failed".to_vec()
        ).with_header("content-type", "text/plain"),
    }
}

fn api_settings_get() -> bedrock::Response {
    let db = db_dir();
    let out = Command::new(sang_bin())
        .args(["db", "kv", "get", &db, "settings", "project"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let body = String::from_utf8_lossy(&o.stdout).into_owned();
            if body.trim().is_empty() || body.trim() == "(nil)" {
                let default = r#"{"threshold":10,"pr_comments":"on_change","informational":false,"retention_days":90}"#;
                bedrock::Response::ok(default.as_bytes().to_vec())
                    .with_header("content-type", "application/json")
            } else {
                bedrock::Response::ok(body.into_bytes())
                    .with_header("content-type", "application/json")
            }
        }
        _ => bedrock::Response::new(
            bedrock::StatusCode::INTERNAL_SERVER_ERROR,
            b"sang db query failed".to_vec()
        ).with_header("content-type", "text/plain"),
    }
}

fn api_settings_set(req: bedrock::Request) -> bedrock::Response {
    let db = db_dir();
    let body = String::from_utf8_lossy(req.body());
    let _ = Command::new(sang_bin())
        .args(["db", "kv", "set", &db, "settings", "project", body.trim()])
        .output();
    bedrock::Response::ok(b"ok".to_vec())
        .with_header("content-type", "text/plain")
}

fn api_query(req: bedrock::Request) -> bedrock::Response {
    let spec = String::from_utf8_lossy(req.body());
    let out = Command::new(sang_bin()).args(["data", spec.trim()]).output();
    match out {
        Ok(o) if o.status.success() => {
            bedrock::Response::ok(o.stdout)
                .with_header("content-type", "application/json")
        }
        Ok(o) => bedrock::Response::new(
            bedrock::StatusCode::BAD_REQUEST, o.stderr
        ).with_header("content-type", "text/plain"),
        Err(e) => bedrock::Response::new(
            bedrock::StatusCode::INTERNAL_SERVER_ERROR,
            e.to_string().into_bytes()
        ).with_header("content-type", "text/plain"),
    }
}

// ═══════════════════════════════════════════════════════════════
// GitHub App infrastructure — CI/CD integration, OAuth, webhooks
// ═══════════════════════════════════════════════════════════════

const WORKFLOW_YML: &str = r###"# Auto-generated by spbench ci-setup

name: spbench Benchmarks
on:
  push:
    branches: [main, master]
  pull_request:
    types: [opened, synchronize, reopened]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  benchmark:
    name: Performance Analysis
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install spbench
        run: |
          curl -sSfL https://github.com/your-org/spbench/releases/latest/download/spbench-$(uname -m)-linux.tar.gz | tar xz
          sudo mv spbench /usr/local/bin/
      - name: Build benchmark binary
        run: cargo build --release --bin {binary}
      - name: Run benchmarks
        run: spbench ci-run ./target/release/{binary} --binary {binary}
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          SANG_CODSPEED_HOST: {host}
"###;

const APP_MANIFEST_YML: &str = r###"# spbench GitHub App — auto-generated by ci-setup
# Register at: https://github.com/settings/apps/new?manifest=app.yml

name: spbench-{instance}
url: {host}
hook_attributes:
  url: {host}/api/webhook/github
redirect_url: {host}/auth/github/callback
public: true
default_events:
  - pull_request
  - check_run
  - push
default_permissions:
  pull_requests: write
  checks: write
  contents: read
  issues: read
  metadata: read
"###;

fn cmd_ci_setup(args: &[String]) {
    let mut binary = "bench".to_string();
    let mut host = "http://localhost:8080".to_string();
    let mut instance = "selfhosted".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => { i += 1; binary = args.get(i).cloned().unwrap_or(binary); }
            "--host" => { i += 1; host = args.get(i).cloned().unwrap_or(host.clone()); }
            "--instance" => { i += 1; instance = args.get(i).cloned().unwrap_or(instance.clone()); }
            _ => {}
        }
        i += 1;
    }

    // Write .github/workflows/benchmark.yml
    let wf = WORKFLOW_YML
        .replace("{binary}", &binary)
        .replace("{host}", &host);
    let wf_path = ".github/workflows/benchmark.yml";
    if let Some(parent) = std::path::Path::new(wf_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(wf_path, &wf);
    println!("✅ Created {}", wf_path);

    // Write app.yml manifest
    let app = APP_MANIFEST_YML
        .replace("{instance}", &instance)
        .replace("{host}", &host);
    let _ = std::fs::write("app.yml", &app);
    println!("✅ Created app.yml — register at https://github.com/settings/apps/new");
    println!();
    println!("Next steps:");
    println!("  1. Register the app at the URL above using app.yml");
    println!("  2. Set GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY in your env or sang db");
    println!("  3. Install the app on your repos");
    println!("  4. Commit and push .github/workflows/benchmark.yml to your repo");
    println!("  5. Set SANG_CODSPEED_HOST to your server's public URL");
}

fn cmd_ci_run(args: &[String]) {
    let mut cmd_parts: Vec<String> = vec![];
    let mut binary: String = "bench".into();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => { i += 1; binary = args.get(i).cloned().unwrap_or(binary.clone()); }
            a => cmd_parts.push(a.to_string()),
        }
        i += 1;
    }
    let cmd = cmd_parts.join(" ");
    if cmd.is_empty() {
        eprintln!("usage: spbench ci-run <command> [--binary name]");
        return;
    }

    let token = std::env::var("GITHUB_TOKEN").unwrap_or_default();
    let repo_full = std::env::var("GITHUB_REPOSITORY").unwrap_or_default();
    let sha = std::env::var("GITHUB_SHA").unwrap_or_else(|_| git_commit());
    let event_name = std::env::var("GITHUB_EVENT_NAME").unwrap_or_default();
    let ref_name = std::env::var("GITHUB_HEAD_REF")
        .or_else(|_| std::env::var("GITHUB_REF_NAME"))
        .unwrap_or_else(|_| git_branch());
    let (owner, repo) = repo_full.split_once('/').unwrap_or(("", ""));

    // Determine the base SHA (for PRs, the base branch SHA)
    let base_sha = if event_name == "pull_request" {
        std::env::var("GITHUB_BASE_REF").unwrap_or_default()
    } else {
        String::new()
    };

    eprintln!("spbench ci-run: {} (binary={}, owner={}, repo={})", cmd, binary, owner, repo);

    // Native measurement + criterion statistics (subsumes hyperfine entirely)
    let run_id = format!("{}:{}", sha, std::process::id());
    let config = criterion::BenchmarkConfig::default();
    let (sample, exit_codes) = measure_external_command(&cmd, 3, 10);
    let estimates = criterion::Estimates::new(sample.clone(), &config, None);
    let outliers = criterion::tukey_outliers(&sample.values);

    // Compare with base if available
    let change = if !base_sha.is_empty() {
        let base_run_id = format!("run:{}:{}", base_sha, binary);
        fetch_run(&base_run_id).and_then(|br| {
            field(&br, "results").and_then(|r| match r { SyntaxTerm::Fourth(a) => a.first(), _ => None })
                .and_then(|r| field(r, "times"))
                .and_then(|t| match t {
                    SyntaxTerm::Fourth(v) => Some(v.iter().filter_map(|x| match x {
                        SyntaxTerm::B(Atom::Num(s)) | SyntaxTerm::B(Atom::Str(s)) => s.parse::<f64>().ok(),
                        _ => None,
                    }).collect::<Vec<f64>>()),
                    _ => None,
                })
                .map(|bt| criterion::ChangeEstimates::new(&criterion::Sample::new(bt), &sample, &config))
        })
    } else { None };
    let has_regression = change.as_ref().map_or(false, |c| c.decision == criterion::ChangeDecision::Regressed);

    let results = run_to_term(&cmd, &sample, &estimates, &outliers, &exit_codes, change.as_ref());
    let report = criterion::format_cli_report(&format!("{} ({})", binary, cmd),
        &estimates, change.as_ref(), &outliers);

    let run_obj = SyntaxTerm::Bu(vec![
        ("run_id".into(), SyntaxTerm::B(Atom::Str(run_id.clone()))),
        ("commit".into(), SyntaxTerm::B(Atom::Str(sha.clone()))),
        ("branch".into(), SyntaxTerm::B(Atom::Str(ref_name.clone()))),
        ("owner".into(), SyntaxTerm::B(Atom::Str(owner.into()))),
        ("repository".into(), SyntaxTerm::B(Atom::Str(repo.into()))),
        ("binary".into(), SyntaxTerm::B(Atom::Str(binary.clone()))),
        ("timestamp".into(), SyntaxTerm::B(Atom::Str(timestamp()))),
        ("results".into(), results),
    ]);
    store_run(&run_id, &run_obj);

    let summary = report;

    // Create GitHub Check Run
    #[cfg(feature = "github")]
    if !token.is_empty() && !repo_full.is_empty() {
        let mean_val = metrics(&run_obj).and_then(|m| field(m, "mean").and_then(as_f64))
            .map(|v| format!("{:.2} ms", v * 1000.0)).unwrap_or_default();
        let conclusion = if has_regression { "failure" } else { "success" };
        let summary_text = format!(
            "Binary: {}  |  Mean: {}  |  Commit: {}\\n\\n{}",
            binary, mean_val, sha, summary
        );
        let body = format!(
            r##"{{"name":"spbench Performance Analysis","head_sha":"{}","status":"completed","conclusion":"{}","output":{{"title":"Performance Analysis — {}","summary":"{}","text":"{}"}}}}"##,
            sha, conclusion, if has_regression { "regression detected" } else { "all good" },
            summary_text.replace('"', "\\\"").replace('\n', "\\n"),
            summary.replace('"', "\\\"").replace('\n', "\\n"),
        );
        // Every call below goes through GitHub's own OpenAPI-derived surface
        // (`github_connector`/`openapi::call`) — real TLS, no shell-out, no hand-typed
        // endpoint table; `checks/create`/`issues/create-comment` are GitHub's own
        // operationIds, read off its spec.
        let rt = tokio::runtime::Runtime::new().expect("failed to start tokio runtime");
        rt.block_on(async {
            let conn = match github_connector().await {
                Ok(c) => c,
                Err(e) => { eprintln!("  ⚠ could not derive GitHub API surface: {}", e); return; }
            };

            match bedrock::httpsrv::openapi::call(&conn, "checks/create", &token,
                &[("owner", owner), ("repo", repo)], Some(&body)).await
            {
                Ok(resp) => {
                    let ok = resp.status().is_success();
                    let out = resp.text().await.unwrap_or_default();
                    if ok && out.contains("\"id\"") {
                        eprintln!("  ✅ Check run created");
                    } else {
                        eprintln!("  ⚠ Check run: {}", out);
                    }
                }
                Err(e) => eprintln!("  ⚠ Check run failed: {}", e),
            }

            // Post PR comment
            if event_name == "pull_request" {
                let pr_num = std::env::var("GITHUB_REF_NAME").unwrap_or_default()
                    .split('/').last().unwrap_or("").to_string();
                if !pr_num.is_empty() && pr_num.chars().all(|c| c.is_ascii_digit()) {
                    let comment_body = format!(
                        "## spbench Benchmark Results\\n\\n**Binary:** {}  |  **Commit:** `{}`\\n\\n{}",
                        binary, sha, summary
                    );
                    let c_body = format!(r##"{{"body":"{}"}}"##,
                        comment_body.replace('"', "\\\"").replace('\n', "\\n"));
                    match bedrock::httpsrv::openapi::call(&conn, "issues/create-comment", &token,
                        &[("owner", owner), ("repo", repo), ("issue_number", &pr_num)], Some(&c_body)).await
                    {
                        Ok(_) => eprintln!("  ✅ PR comment posted"),
                        Err(e) => eprintln!("  ⚠ PR comment failed: {}", e),
                    }
                }
            }
        });
    }

    println!("{}", summary);
    eprintln!("  done — stored as {}", run_id);
}

// ── GitHub API helpers ─────────────────────────────────────
// Real Rust crypto/TLS in-process — no shelling to curl/openssl. The previous shell-based
// forms built `sh -c "... '{value}' ..."` with unescaped interpolation of the JWT payload /
// webhook body / secret: a genuine command-injection hole, not just an architecture smell.

fn b64u(bytes: &[u8]) -> String {
    hashtrinity::base64::Engine::encode(&hashtrinity::base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

/// A GitHub App JWT (RS256) — signed in-process with the app's PEM private key
/// (PKCS#1 or PKCS#8, GitHub issues either). Used to mint installation access tokens;
/// not yet wired into `ci-run` (that still reads `GITHUB_TOKEN` directly) — this fixes
/// the crypto, wiring the full App-auth exchange is a separate, larger feature.
#[cfg(feature = "github")]
fn github_app_jwt(app_id: &str, key_path: &str) -> Option<String> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use sha2::Sha256;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    let header = r#"{"alg":"RS256","typ":"JWT"}"#;
    let payload = format!(r#"{{"iat":{},"exp":{},"iss":"{}"}}"#, now, now + 600, app_id);
    let msg = format!("{}.{}", b64u(header.as_bytes()), b64u(payload.as_bytes()));

    let pem = std::fs::read_to_string(key_path).ok()?;
    let private_key = rsa::RsaPrivateKey::from_pkcs1_pem(&pem)
        .or_else(|_| rsa::RsaPrivateKey::from_pkcs8_pem(&pem))
        .ok()?;
    let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(private_key);
    let signature = signing_key.sign(msg.as_bytes());
    Some(format!("{}.{}", msg, b64u(&signature.to_bytes())))
}

/// Derive (or load the cached derivation of) GitHub's REST API surface from its own live
/// OpenAPI spec — `bedrock::openapi`, the same "no per-service endpoint table"
/// mechanism used everywhere else. Cached to disk once (12.6MB) so `ci-run` doesn't
/// refetch it on every invocation; delete the cache file to force a refresh.
#[cfg(feature = "github")]
async fn github_connector() -> bedrock::Result<bedrock::httpsrv::openapi::Connector> {
    const SPEC_URL: &str = "https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json";
    let cache_path = format!("{}/.spbench/github-openapi-spec.json",
        std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()));

    let body = match std::fs::read_to_string(&cache_path) {
        Ok(cached) => cached,
        Err(_) => {
            let resp = bedrock::get(SPEC_URL).await?;
            let text = resp.text().await
                .map_err(|e| bedrock::Error::Parse(e.to_string()))?;
            if let Some(parent) = std::path::Path::new(&cache_path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&cache_path, &text);
            text
        }
    };
    let spec = bedrock::httpsrv::openapi::derive(&body)?;
    Ok(bedrock::httpsrv::openapi::Connector {
        base_url: "https://api.github.com".to_string(),
        auth_header: |tok| ("Authorization".to_string(), format!("Bearer {tok}")),
        spec,
    })
}

fn hmac_sha256_hex(key: &str, data: &str) -> Option<String> {
    let tag = hashtrinity::crypto::hmac_sha256(key.as_bytes(), data.as_bytes());
    Some(tag.iter().map(|b| format!("{b:02x}")).collect())
}

// ── OAuth handlers ─────────────────────────────────────────

fn handle_github_oauth_start() -> bedrock::Response {
    let client_id = std::env::var("GITHUB_CLIENT_ID").unwrap_or_default();
    if client_id.is_empty() {
        return bedrock::Response::new(
            bedrock::StatusCode::INTERNAL_SERVER_ERROR,
            b"GITHUB_CLIENT_ID not set".to_vec()
        ).with_header("content-type", "text/plain");
    }
    let host = std::env::var("SANG_CODSPEED_HOST").unwrap_or_else(|_| "http://localhost:8080".into());
    let redirect = format!(
        "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}/auth/github/callback&scope=repo,checks:write",
        client_id, host
    );
    bedrock::Response::new(bedrock::StatusCode::from_u16(302).unwrap(), vec![])
        .with_header("Location", redirect.as_str())
}

fn handle_github_oauth_callback(req: bedrock::Request) -> bedrock::Response {
    let query = req.uri().path_and_query().to_string();
    let code = query.split("code=").nth(1)
        .and_then(|s| s.split('&').next())
        .unwrap_or("");
    if code.is_empty() {
        return bedrock::Response::new(bedrock::StatusCode::BAD_REQUEST,
            b"missing code parameter".to_vec()
        ).with_header("content-type", "text/plain");
    }
    let client_id = std::env::var("GITHUB_CLIENT_ID").unwrap_or_default();
    let client_secret = std::env::var("GITHUB_CLIENT_SECRET").unwrap_or_default();
    let host = std::env::var("SANG_CODSPEED_HOST").unwrap_or_else(|_| "http://localhost:8080".into());

    // Exchange code for access token
    let url = format!(
        "https://github.com/login/oauth/access_token?client_id={}&client_secret={}&code={}&redirect_uri={}/auth/github/callback",
        client_id, client_secret, code, host
    );
    // Runs inside the server's already-active tokio runtime, so bridge with
    // `block_in_place` rather than spinning up a nested `Runtime` (which would panic).
    let exchange = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async {
            let r = bedrock::Client::new()
                .post(&url)
                .header("Accept", "application/json")
                .send()
                .await
                .map_err(|e| e.to_string())?;
            r.text().await.map_err(|e| e.to_string())
        })
    });
    let resp = match exchange {
        Ok(text) => text,
        Err(_) => return bedrock::Response::new(bedrock::StatusCode::INTERNAL_SERVER_ERROR,
            b"token exchange failed".to_vec()
        ).with_header("content-type", "text/plain"),
    };
    // Parse JSON response for access_token
    let token = resp.split("\"access_token\":\"")
        .nth(1).and_then(|s| s.split('"').next()).unwrap_or("");
    if token.is_empty() {
        return bedrock::Response::new(bedrock::StatusCode::BAD_REQUEST,
            resp.into_bytes()
        ).with_header("content-type", "text/plain");
    }

    // Store token in sang db
    let db = db_dir();
    let _ = Command::new(sang_bin())
        .args(["db", "kv", "set", &db, "github_oauth", &format!("token:global"), token])
        .output();

    let html = format!(r###"<!DOCTYPE html><html><body><script>window.opener.postMessage({{type:"spbench-oauth",token:"{}"}},"*");window.close()</script><p>Authenticated — close this tab.</p></body></html>"###, token);
    bedrock::Response::ok(html.into_bytes())
        .with_header("content-type", "text/html; charset=utf-8")
}

// ── Webhook handler ────────────────────────────────────────

fn handle_github_webhook(req: bedrock::Request) -> bedrock::Response {
    let secret = std::env::var("CODESPEED_WEBHOOK_SECRET").unwrap_or_default();
    let body = req.body();
    // Verify HMAC signature
    if !secret.is_empty() {
        let sig_header = req.headers().get("x-hub-signature-256")
            .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
            .unwrap_or("")
            .to_string();
        let body_str = String::from_utf8_lossy(body);
        if let Some(expected) = hmac_sha256_hex(&secret, &body_str) {
            let expected_full = format!("sha256={}", expected);
            if sig_header != expected_full {
                return bedrock::Response::new(
                    bedrock::StatusCode::UNAUTHORIZED,
                    b"signature mismatch".to_vec()
                ).with_header("content-type", "text/plain");
            }
        }
    }

    let event = req.headers().get("x-github-event")
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .unwrap_or("")
        .to_string();

    match event.as_str() {
        "pull_request" => {
            let body_str = String::from_utf8_lossy(body);
            // Extract action and PR info for logging / triggering
            let action = body_str.split("\"action\":\"")
                .nth(1).and_then(|s| s.split('"').next()).unwrap_or("unknown");
            eprintln!("  webhook: pull_request {}", action);
            // TODO: trigger benchmark run on PR open/sync
        }
        "check_run" => {
            eprintln!("  webhook: check_run event");
            // TODO: update dashboard with check run status
        }
        "ping" => {
            eprintln!("  webhook: ping — app is live");
        }
        _ => {
            eprintln!("  webhook: unhandled event {}", event);
        }
    }

    bedrock::Response::ok(b"ok".to_vec())
        .with_header("content-type", "text/plain")
}

// ── Token management ───────────────────────────────────────

fn store_github_token(owner: &str, token: &str) {
    let db = db_dir();
    let key = format!("github_token:{}", owner);
    let _ = Command::new(sang_bin())
        .args(["db", "kv", "set", &db, "github_oauth", &key, token])
        .output();
}

fn get_github_token(owner: &str) -> Option<String> {
    let db = db_dir();
    let key = format!("github_token:{}", owner);
    let out = Command::new(sang_bin())
        .args(["db", "kv", "get", &db, "github_oauth", &key]).output().ok()?;
    let body = String::from_utf8(out.stdout).ok()?;
    let body = body.trim();
    if body.is_empty() || body == "(nil)" { None } else { Some(body.to_string()) }
}

fn usage() {
    println!("spbench — full CodSpeed SaaS subsumption (hashtrinity codec, no serde)");
    println!("");
    println!("USAGE:");
    println!("  spbench run <command> [--binary name] [--mode walltime|memory|simulation] [--warmup N] [--runs N] [--base run-id]");
    println!("  spbench test <command> [--type loom|turmoil|unit] [--binary name] [--seed N]");
    println!("  spbench test-list");
    println!("  spbench list");
    println!("  spbench compare <base-run-id> <head-run-id>");
    println!("  spbench query <sql-spec>");
    println!("  spbench serve [port] [dashboard-dir]");
    println!("  spbench report");
    println!("  spbench kiosk");
    println!("  spbench config");
    println!("  spbench ci-setup [--binary bench] [--host http://localhost:8080] [--instance selfhosted]");
    println!("  spbench ci-run <command> [--binary name]");
    println!("");
    println!("Feature parity with CodSpeed SaaS:");
    println!("  ✅ Walltime (native loop)              ✅ Comparison (regression/improvement)");
    println!("  ✅ eBPF simulation (parca/kepler)      ✅ Memory tracking (/proc/time -v)");
    println!("  ✅ sang db storage (RESP + PG)         ✅ syncfold archival (S3/R2/local)");
    println!("  ✅ hexis work queue (Temporal repl.)   ✅ sanged observability (sang sec)");
    println!("  ✅ bedrock kiosk (live dashboard) ✅ hashtrinity codec (no serde)");
    println!("  ✅ .s invariants from merged seeds     ✅ CI detection (GHA/GitLab/local)");
    println!("  ✅ GitHub App manifest (app.yml)       ✅ CI workflow (ci-setup)");
    println!("  ✅ GitHub Check Run (ci-run)           ✅ PR comments (ci-run)");
    println!("  ✅ OAuth flow (serve /auth/github/*)   ✅ Webhook receiver (serve /api/webhook/github)");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { usage(); return; }
    match args[1].as_str() {
        "run" => cmd_run(&args[2..]),
        "test" => cmd_test(&args[2..]),
        "test-list" | "tests" => cmd_test_list(),
        "list" => cmd_list(),
        "compare" => cmd_compare(&args[2..]),
        "query" => cmd_query(&args[2..]),
        "report" => cmd_report(),
        "serve" | "server" => cmd_serve(&args[2..]),
        "kiosk" | "dashboard" => cmd_kiosk(&args[2..]),
        "config" => cmd_config(),
        "ci-setup" | "ci_setup" => cmd_ci_setup(&args[2..]),
        "ci-run" | "ci_run" => cmd_ci_run(&args[2..]),
        _ => usage(),
    }
}
