//! Measure an external command, describe the run as a record, compare two runs.

use std::process::Command;
use std::time::Instant;

use serde_json::{json, Value};

use crate::impurity::{self, Impurities, ImpurityFingerprint};
use crate::stats::{BenchmarkConfig, ChangeDecision, ChangeEstimates, Estimates, OutlierLabel, Sample};

/// Where a run happened: CI provider and git coordinates.
#[derive(Debug, Clone)]
pub struct CiInfo {
    pub provider: &'static str,
    pub owner: String,
    pub repo: String,
    pub commit: String,
    pub branch: String,
}

fn git(args: &[&str]) -> String {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Detect GitHub Actions, GitLab CI or a local checkout from the environment.
pub fn ci_info() -> CiInfo {
    let var = |k: &str| std::env::var(k).ok();
    let commit_or_git = |v: Option<String>| v.unwrap_or_else(|| git(&["rev-parse", "HEAD"]));
    let branch_or_git = |v: Option<String>| v.unwrap_or_else(|| git(&["rev-parse", "--abbrev-ref", "HEAD"]));
    if var("GITHUB_ACTIONS").is_some() {
        let full = var("GITHUB_REPOSITORY").unwrap_or_default();
        CiInfo {
            provider: "github",
            owner: var("GITHUB_REPOSITORY_OWNER").unwrap_or_default(),
            repo: full,
            commit: commit_or_git(var("GITHUB_SHA")),
            branch: branch_or_git(var("GITHUB_HEAD_REF").or_else(|| var("GITHUB_REF_NAME"))),
        }
    } else if var("GITLAB_CI").is_some() {
        let path = var("CI_PROJECT_PATH").unwrap_or_default();
        let (owner, repo) = path
            .split_once('/')
            .map_or((String::new(), path.clone()), |(o, r)| (o.into(), r.into()));
        CiInfo {
            provider: "gitlab",
            owner,
            repo,
            commit: commit_or_git(var("CI_COMMIT_SHA")),
            branch: branch_or_git(var("CI_COMMIT_BRANCH")),
        }
    } else {
        CiInfo {
            provider: "local",
            owner: "local".into(),
            repo: "benchmarks".into(),
            commit: commit_or_git(None),
            branch: branch_or_git(None),
        }
    }
}

/// RFC 3339 UTC timestamp.
pub fn timestamp() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Run `cmd` through `sh -c` `warmup` times unmeasured, then `runs` times measured. Returns the wall times in
/// nanoseconds and each run's exit code (`None` when it could not start or was signalled).
pub fn measure_external_command(cmd: &str, warmup: u32, runs: u32) -> (Sample, Vec<Option<i32>>) {
    for _ in 0..warmup {
        let _ = Command::new("sh").args(["-c", cmd]).output();
    }
    let n = runs.max(1) as usize;
    let mut times = Vec::with_capacity(n);
    let mut codes = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        let out = Command::new("sh").args(["-c", cmd]).output();
        times.push(start.elapsed().as_secs_f64() * 1e9);
        codes.push(out.ok().and_then(|o| o.status.code()));
    }
    (Sample::new(times), codes)
}

fn label(l: &OutlierLabel) -> &'static str {
    match l {
        OutlierLabel::LowSevere => "low_severe",
        OutlierLabel::LowMild => "low_mild",
        OutlierLabel::NotAnOutlier => "none",
        OutlierLabel::HighMild => "high_mild",
        OutlierLabel::HighSevere => "high_severe",
    }
}

pub fn decision_str(d: ChangeDecision) -> &'static str {
    match d {
        ChangeDecision::Improved => "improved",
        ChangeDecision::Regressed => "regressed",
        ChangeDecision::NonSignificant => "no_change",
        ChangeDecision::ChangedUncertain => "uncertain",
    }
}

/// The per-command result object (`run.results.results[i]`).
pub fn result_json(
    cmd: &str,
    sample: &Sample,
    est: &Estimates,
    outliers: &[(f64, OutlierLabel)],
    codes: &[Option<i32>],
    change: Option<&ChangeEstimates>,
) -> Value {
    let mut v = json!({
        "command": cmd, "mean": sample.mean, "stddev": sample.std_dev, "median": sample.median, "mad": sample.mad,
        "min": sample.min, "max": sample.max, "n": sample.n, "mean_lower": est.mean_ci.lower, "mean_upper": est.mean_ci.upper,
        "times": sample.values,
        "outlier_labels": outliers.iter().map(|(_, l)| label(l)).collect::<Vec<_>>(),
        "exit_codes": codes,
    });
    if let (Some(ce), Some(obj)) = (change, v.as_object_mut()) {
        obj.insert("change_mean".into(), json!(ce.mean_change));
        obj.insert("change_mean_lower".into(), json!(ce.mean_change_ci.lower));
        obj.insert("change_mean_upper".into(), json!(ce.mean_change_ci.upper));
        obj.insert("change_median".into(), json!(ce.median_change));
        obj.insert("p_value".into(), json!(ce.p_value));
        obj.insert("decision".into(), json!(decision_str(ce.decision)));
    }
    v
}

/// The wall times stored in a run record.
pub fn run_times(run: &Value) -> Option<Vec<f64>> {
    Some(
        run["results"]["results"].get(0)?["times"]
            .as_array()?
            .iter()
            .filter_map(Value::as_f64)
            .collect(),
    )
}

/// What could differ between two runs of the same command: kernel, `RUSTFLAGS`, and the binary itself.
pub fn impurities_for(cmd: &str) -> ImpurityFingerprint {
    let mut m = Impurities::new();
    for (k, v) in [impurity::kernel_release(), impurity::env_var("RUSTFLAGS")] {
        m.insert(k, v);
    }
    if let Some(first) = cmd.split_whitespace().next() {
        if std::path::Path::new(first).is_file() {
            let (k, v) = impurity::binary_hash(std::path::Path::new(first));
            m.insert(k, v);
        }
    }
    ImpurityFingerprint::compute(m)
}

/// A full run record: provenance plus `results`.
pub fn run_record(
    run_id: &str,
    ci: &CiInfo,
    binary: &str,
    results: Value,
    fp: &ImpurityFingerprint,
) -> Value {
    json!({
        "run_id": run_id, "commit": ci.commit, "branch": ci.branch, "owner": ci.owner, "repository": ci.repo,
        "binary": binary, "timestamp": timestamp(), "results": results,
        "impurity": {"hex": fp.hex, "inputs": fp.inputs},
    })
}

/// Statistical comparison of two run records when both kept their raw times.
pub fn compare_runs(base: &Value, head: &Value, config: &BenchmarkConfig) -> Option<ChangeEstimates> {
    let (b, h) = (run_times(base)?, run_times(head)?);
    if b.len() < 2 || h.len() < 2 {
        return None;
    }
    Some(ChangeEstimates::new(&Sample::new(b), &Sample::new(h), config))
}

/// A mean-over-mean regression between two consecutive runs of one binary.
#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub binary: String,
    pub previous: f64,
    pub latest: f64,
    pub change_pct: f64,
}

fn mean_of(run: &Value) -> Option<f64> {
    run["results"]["results"].get(0)?["mean"].as_f64()
}

/// For every binary: if its latest run's mean is more than `threshold_pct` above the run before it, an alert.
/// `runs` must be oldest first, as [`crate::store::Store::runs`] returns them.
pub fn regression_alerts(runs: &[Value], threshold_pct: f64) -> Vec<Alert> {
    let mut by_binary: std::collections::BTreeMap<String, Vec<f64>> = Default::default();
    for r in runs {
        if let (Some(b), Some(m)) = (r["binary"].as_str(), mean_of(r)) {
            by_binary.entry(b.to_owned()).or_default().push(m);
        }
    }
    by_binary
        .into_iter()
        .filter_map(|(binary, means)| {
            let [.., previous, latest] = means[..] else {
                return None;
            };
            let change_pct = if previous.abs() > 1e-30 {
                (latest / previous - 1.0) * 100.0
            } else {
                return None;
            };
            (change_pct > threshold_pct).then_some(Alert {
                binary,
                previous,
                latest,
                change_pct,
            })
        })
        .collect()
}

/// Best-effort count of explored schedules in a loom/turmoil harness's output: the first integer on a line
/// that mentions the schedule space. `None` rather than a guess.
pub fn parse_explored(out: &str) -> Option<u64> {
    let lc = out.to_ascii_lowercase();
    for kw in ["interleaving", "execution", "permutation", "schedule", "branch"] {
        for line in lc.lines().filter(|l| l.contains(kw)) {
            let n: String = line
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(v) = n.parse::<u64>() {
                if v > 0 {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// `test result: ok. N passed; M failed; ...` as printed by libtest: `(passed, failed)`.
pub fn parse_test_counts(out: &str) -> Option<(u64, u64)> {
    let line = out.lines().find(|l| l.contains("test result:"))?;
    let num_before = |kw: &str| -> Option<u64> {
        let idx = line.find(kw)?;
        line[..idx]
            .rsplit(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())
            .and_then(|s| s.parse().ok())
    };
    Some((num_before("passed")?, num_before("failed").unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(binary: &str, mean: f64) -> Value {
        json!({"binary": binary, "run_id": format!("{binary}{mean}"), "results": {"results": [{"mean": mean}]}})
    }

    #[test]
    fn alert_fires_only_above_threshold_on_the_latest_pair() {
        let runs = vec![
            rec("a", 100.0),
            rec("a", 105.0),
            rec("b", 100.0),
            rec("b", 130.0),
            rec("c", 100.0),
            rec("c", 50.0),
        ];
        let alerts = regression_alerts(&runs, 10.0);
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].binary, "b");
        assert!((alerts[0].change_pct - 30.0).abs() < 1e-9);
        assert!(
            regression_alerts(&[rec("solo", 1.0)], 10.0).is_empty(),
            "one run has nothing to compare to"
        );
    }

    #[test]
    fn libtest_counts_and_schedule_counts_are_parsed_or_absent() {
        assert_eq!(
            parse_test_counts("running 3 tests\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured"),
            Some((3, 0))
        );
        assert_eq!(parse_test_counts("no summary here"), None);
        assert_eq!(parse_explored("explored 1024 interleavings"), Some(1024));
        assert_eq!(parse_explored("nothing countable"), None);
    }

    #[test]
    fn external_command_is_timed_and_its_exit_code_kept() {
        let (s, codes) = measure_external_command("exit 3", 0, 3);
        assert_eq!((s.n, codes), (3, vec![Some(3); 3]));
        assert!(s.mean > 0.0);
    }

    #[test]
    fn compare_runs_uses_stored_times_and_needs_two_of_them() {
        let mk = |times: Vec<f64>| json!({"results": {"results": [{"times": times}]}});
        let cfg = BenchmarkConfig {
            nresamples: 200,
            seed: Some(1),
            ..Default::default()
        };
        assert!(compare_runs(&mk(vec![1.0]), &mk(vec![1.0, 2.0]), &cfg).is_none());
        assert!(compare_runs(&mk(vec![1.0, 2.0, 3.0]), &mk(vec![1.0, 2.0, 3.0]), &cfg).is_some());
    }
}
