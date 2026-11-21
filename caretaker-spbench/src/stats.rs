// Statistical engine ported from Criterion.rs (MIT OR Apache-2.0): warmup, sampling modes, bootstrap
// confidence intervals, Welch t-statistic with a bootstrap null, change decision, Tukey outliers.
// This is the single statistics home in caretaker: `caretaker-bench` drives criterion itself, everything that
// compares two samples (spbench run/compare, tinybench, profile regression checks) goes through here.
//
// The invariants (spec/criterion-invariants.s) implemented here:
//   Face 1: warmup, sampling mode resolution, iteration counts, bencher, quick mode
//   Face 2: point estimates, one/two-sample/mixed/bivariate bootstrap, CIs, Tukey outliers
//   Face 3: t-statistic, p-value, change estimates, change decision, linear regression
//   Face 4: CLI report formatting
//
// Resampling is seeded: set `BenchmarkConfig::seed` and every confidence interval, p-value and decision
// reproduces exactly, which is what lets the regression tests below assert on them without flakiness.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

// ── CONFIGURATION ──────────────────────────────────────────

/// Matches Criterion's BenchmarkConfig (defaults from Criterion 0.8.x).
#[derive(Clone, Debug)]
pub struct BenchmarkConfig {
    pub sample_size: usize,
    pub warm_up_time_secs: f64,
    pub measurement_time_secs: f64,
    pub nresamples: usize,
    pub noise_threshold: f64,
    pub confidence_level: f64,
    pub significance_level: f64,
    pub quick_mode: bool,
    /// Seed for the bootstrap resampling; `None` draws from the OS.
    pub seed: Option<u64>,
}

impl BenchmarkConfig {
    /// The resampling RNG for this configuration.
    pub fn rng(&self) -> StdRng {
        self.seed.map_or_else(StdRng::from_os_rng, StdRng::seed_from_u64)
    }
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            sample_size: 100,
            warm_up_time_secs: 3.0,
            measurement_time_secs: 5.0,
            nresamples: 100_000,
            noise_threshold: 0.01,
            confidence_level: 0.95,
            significance_level: 0.05,
            quick_mode: false,
            seed: None,
        }
    }
}

// ── SAMPLING MODE ──────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SamplingMode {
    Linear,
    Flat,
}

/// Resolve Auto → Linear/Flat based on warmup cost (per-iteration nanoseconds).
/// Criterion's heuristic: if target_time < met * sample_size² / 2, use Flat.
pub fn resolve_sampling_mode(met_ns: f64, sample_size: usize, measurement_time_secs: f64) -> SamplingMode {
    let target_ns = measurement_time_secs * 1e9;
    if target_ns < met_ns * (sample_size * sample_size) as f64 * 0.5 {
        SamplingMode::Flat
    } else {
        SamplingMode::Linear
    }
}

/// Compute per-sample iteration counts.
/// Linear:  iters = [d, 2d, 3d, ..., n·d]
/// Flat:    iters = [d, d, d, ..., d]
pub fn iteration_counts(
    mode: SamplingMode,
    met_ns: f64,
    sample_size: usize,
    measurement_time_secs: f64,
) -> Vec<u64> {
    let target_ns = measurement_time_secs * 1e9;
    match mode {
        SamplingMode::Linear => {
            let sum_k = sample_size as f64 * (sample_size as f64 + 1.0) * 0.5;
            let d = (target_ns / sum_k / met_ns.max(1.0)).ceil() as u64;
            (1..=sample_size).map(|k| (k as u64).saturating_mul(d)).collect()
        }
        SamplingMode::Flat => {
            let d = (target_ns / sample_size as f64 / met_ns.max(1.0)).ceil() as u64;
            vec![d.max(1); sample_size]
        }
    }
}

// ── SAMPLE STATISTICS ──────────────────────────────────────

/// The B/U face: a sorted sample with precomputed point statistics.
#[derive(Clone, Debug)]
pub struct Sample {
    pub values: Vec<f64>,
    pub n: usize,
    pub mean: f64,
    pub std_dev: f64,
    pub median: f64,
    pub mad: f64, // median absolute deviation
    pub min: f64,
    pub max: f64,
}

impl Sample {
    pub fn new(values: Vec<f64>) -> Self {
        let n = values.len();
        if n == 0 {
            return Self {
                values: vec![],
                n: 0,
                mean: 0.0,
                std_dev: 0.0,
                median: 0.0,
                mad: 0.0,
                min: 0.0,
                max: 0.0,
            };
        }
        let mut sorted = values.clone();
        sorted.sort_unstable_by(|a, b| a.total_cmp(b));
        let mean = values.iter().sum::<f64>() / n as f64;
        let variance = if n < 2 {
            0.0
        } else {
            values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64
        };
        let std_dev = variance.sqrt();
        let median = percentile(&sorted, 0.5);
        let mad = {
            let devs: Vec<f64> = sorted.iter().map(|v| (v - median).abs()).collect();
            let mut devs_sorted = devs.clone();
            devs_sorted.sort_unstable_by(|a, b| a.total_cmp(b));
            percentile(&devs_sorted, 0.5)
        };
        let min = sorted[0];
        let max = sorted[n - 1];
        Self {
            values,
            n,
            mean,
            std_dev,
            median,
            mad,
            min,
            max,
        }
    }

    /// Percentile at position p (0.0–1.0) using linear interpolation.
    ///
    /// `values` keeps the order the timings arrived in, so the percentile is taken over a sorted copy.
    pub fn percentile(&self, p: f64) -> f64 {
        let mut sorted = self.values.clone();
        sorted.sort_unstable_by(|a, b| a.total_cmp(b));
        percentile(&sorted, p)
    }

    /// Welch's t-test against another sample.
    pub fn t_statistic(&self, other: &Sample) -> f64 {
        let se = ((self.std_dev.powi(2) / self.n as f64) + (other.std_dev.powi(2) / other.n as f64)).sqrt();
        if se < 1e-30 {
            0.0
        } else {
            (self.mean - other.mean) / se
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n == 1 {
        return sorted[0];
    }
    let idx = p * (n - 1) as f64;
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = idx - lo as f64;
        sorted[lo] + frac * (sorted[hi] - sorted[lo])
    }
}

// ── OUTLIER DETECTION (Tukey's method) ─────────────────────
//
// NB: the outer fences are the Non-Being — the break from the sample body.
// B/U: the IQR multiplier (1.5 inner / 3.0 outer) is the coupling constant.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum OutlierLabel {
    LowSevere,
    LowMild,
    NotAnOutlier,
    HighMild,
    HighSevere,
}

/// Modified Z-score (Iglewicz & Hoaglin 1993). hyperfine's own outlier method.
/// Returns indices of flagged outliers (not labels — hyperfine just counts them).
/// M = 0.6745 · median(|x_i - median(x)|); threshold default 3.5 (hyperfine uses
/// 1.4826 × 10.0 ≈ 14.826, which is more permissive than the standard 3.5).
pub fn modified_zscore_outliers(values: &[f64], threshold: f64) -> Vec<usize> {
    if values.len() < 4 {
        return vec![];
    }
    let n = values.len();
    let mut sorted: Vec<f64> = values.to_vec();
    sorted.sort_unstable_by(|a, b| a.total_cmp(b));
    let med = sorted[n / 2];
    let mut abs_dev: Vec<f64> = values.iter().map(|v| (v - med).abs()).collect();
    abs_dev.sort_unstable_by(|a, b| a.total_cmp(b));
    let mad = 1.4826 * abs_dev[n / 2];
    let mad = if mad > 0.0 { mad } else { f64::EPSILON };
    values
        .iter()
        .enumerate()
        .filter(|(_, &v)| (v - med).abs() / mad > threshold)
        .map(|(i, _)| i)
        .collect()
}

/// Tukey's fences classification. Returns labels aligned with input order.
pub fn tukey_outliers(values: &[f64]) -> Vec<(f64, OutlierLabel)> {
    let n = values.len();
    if n < 4 {
        return values.iter().map(|v| (*v, OutlierLabel::NotAnOutlier)).collect();
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable_by(|a, b| a.total_cmp(b));
    let q1 = percentile(&sorted, 0.25);
    let q3 = percentile(&sorted, 0.75);
    let iqr = q3 - q1;
    let inner_low = q1 - 1.5 * iqr;
    let inner_high = q3 + 1.5 * iqr;
    let outer_low = q1 - 3.0 * iqr;
    let outer_high = q3 + 3.0 * iqr;
    values
        .iter()
        .map(|v| {
            let label = if *v < outer_low {
                OutlierLabel::LowSevere
            } else if *v < inner_low {
                OutlierLabel::LowMild
            } else if *v > outer_high {
                OutlierLabel::HighSevere
            } else if *v > inner_high {
                OutlierLabel::HighMild
            } else {
                OutlierLabel::NotAnOutlier
            };
            (*v, label)
        })
        .collect()
}

// ── CONFIDENCE INTERVAL ────────────────────────────────────

#[derive(Clone, Debug)]
pub struct ConfidenceInterval {
    pub lower: f64,
    pub upper: f64,
    pub confidence_level: f64,
}

/// Percentile-method CI: [p((1-cl)/2), p((1+cl)/2)]
pub fn confidence_interval(distribution: &[f64], confidence_level: f64) -> ConfidenceInterval {
    let mut sorted = distribution.to_vec();
    sorted.sort_unstable_by(|a, b| a.total_cmp(b));
    let lower = percentile(&sorted, (1.0 - confidence_level) / 2.0);
    let upper = percentile(&sorted, (1.0 + confidence_level) / 2.0);
    ConfidenceInterval {
        lower,
        upper,
        confidence_level,
    }
}

// ── BOOTSTRAP (one-sample, two-sample, mixed, bivariate) ──
//
// The bootstrap IS the B/U face: the data's own boundary measured by itself.
// Each resample is a re-measurement of the same Term at a different applicative.

fn next_idx(rng: &mut impl Rng, max: usize) -> usize {
    if max == 0 {
        0
    } else {
        rng.random_range(0..max)
    }
}

/// One-sample bootstrap: resample with replacement, compute `f` each iteration.
pub fn bootstrap_one_sample(
    rng: &mut impl Rng,
    values: &[f64],
    nresamples: usize,
    f: fn(&[f64]) -> f64,
) -> Vec<f64> {
    let n = values.len();
    let mut dist = Vec::with_capacity(nresamples);
    for _ in 0..nresamples {
        let resampled: Vec<f64> = (0..n).map(|_| values[next_idx(rng, n)]).collect();
        dist.push(f(&resampled));
    }
    dist
}

/// Two-sample independent bootstrap: resample each, compute `f(a,b)`.
pub fn bootstrap_two_sample(
    rng: &mut impl Rng,
    a: &[f64],
    b: &[f64],
    nresamples: usize,
    f: fn(&[f64], &[f64]) -> f64,
) -> Vec<f64> {
    let mut dist = Vec::with_capacity(nresamples);
    for _ in 0..nresamples {
        let ra: Vec<f64> = (0..a.len()).map(|_| a[next_idx(rng, a.len())]).collect();
        let rb: Vec<f64> = (0..b.len()).map(|_| b[next_idx(rng, b.len())]).collect();
        dist.push(f(&ra, &rb));
    }
    dist
}

/// Mixed bootstrap (pooled): concatenate, resample from pool, split by original sizes.
/// Used for the null distribution of the t-statistic.
pub fn bootstrap_mixed(rng: &mut impl Rng, a: &[f64], b: &[f64], nresamples: usize) -> Vec<f64> {
    let pool: Vec<f64> = a.iter().chain(b.iter()).copied().collect();
    let n_pool = pool.len();
    let n_a = a.len();
    let mut dist = Vec::with_capacity(nresamples);
    for _ in 0..nresamples {
        let resampled: Vec<f64> = (0..n_pool).map(|_| pool[next_idx(rng, n_pool)]).collect();
        let sa = Sample::new(resampled[..n_a].to_vec());
        let sb = Sample::new(resampled[n_a..].to_vec());
        dist.push(sa.t_statistic(&sb));
    }
    dist
}

/// Bivariate bootstrap: resample paired (x,y) values with replacement, compute slope.
pub fn bootstrap_bivariate(rng: &mut impl Rng, data: &[(f64, f64)], nresamples: usize) -> Vec<f64> {
    let n = data.len();
    let mut dist = Vec::with_capacity(nresamples);
    for _ in 0..nresamples {
        let resampled: Vec<(f64, f64)> = (0..n).map(|_| data[next_idx(rng, n)]).collect();
        dist.push(ols_through_origin(&resampled));
    }
    dist
}

// ── LINEAR REGRESSION (OLS through origin) ─────────────────
// y = m·x,  m = sum(x·y) / sum(x²)
// R² = 1 - SS_res / SS_tot
// B/U: the slope is the ratio of covariance to variance — the coupling.

pub fn ols_through_origin(data: &[(f64, f64)]) -> f64 {
    let sum_xy: f64 = data.iter().map(|(x, y)| x * y).sum();
    let sum_xx: f64 = data.iter().map(|(x, _)| x * x).sum();
    if sum_xx.abs() < 1e-30 {
        0.0
    } else {
        sum_xy / sum_xx
    }
}

pub fn r_squared(data: &[(f64, f64)], slope: f64) -> f64 {
    let mean_y = data.iter().map(|(_, y)| y).sum::<f64>() / data.len() as f64;
    let ss_res: f64 = data.iter().map(|(x, y)| (y - slope * x).powi(2)).sum();
    let ss_tot: f64 = data.iter().map(|(_, y)| (y - mean_y).powi(2)).sum();
    if ss_tot.abs() < 1e-30 {
        0.0
    } else {
        1.0 - ss_res / ss_tot
    }
}

// ── FULL ESTIMATES ─────────────────────────────────────────

/// Point estimates + bootstrap CIs for mean, std_dev, median, MAD, and optional slope.
#[derive(Clone, Debug)]
pub struct Estimates {
    pub sample: Sample,
    pub mean_ci: ConfidenceInterval,
    pub std_dev_ci: ConfidenceInterval,
    pub median_ci: ConfidenceInterval,
    pub mad_ci: ConfidenceInterval,
    pub slope: Option<f64>,
    pub r2: Option<f64>,
    pub slope_ci: Option<ConfidenceInterval>,
}

impl Estimates {
    pub fn new(sample: Sample, config: &BenchmarkConfig, iteration_data: Option<&[(f64, f64)]>) -> Self {
        let cl = config.confidence_level;
        let nr = config.nresamples;
        let mut rng = config.rng();

        let mean_ci = {
            let d = bootstrap_one_sample(&mut rng, &sample.values, nr, |s| Sample::new(s.to_vec()).mean);
            confidence_interval(&d, cl)
        };
        let std_dev_ci = {
            let d = bootstrap_one_sample(&mut rng, &sample.values, nr, |s| Sample::new(s.to_vec()).std_dev);
            confidence_interval(&d, cl)
        };
        let median_ci = {
            let d = bootstrap_one_sample(&mut rng, &sample.values, nr, |s| Sample::new(s.to_vec()).median);
            confidence_interval(&d, cl)
        };
        let mad_ci = {
            let d = bootstrap_one_sample(&mut rng, &sample.values, nr, |s| Sample::new(s.to_vec()).mad);
            confidence_interval(&d, cl)
        };

        let (slope, r2, slope_ci) = if let Some(data) = iteration_data {
            let s = ols_through_origin(data);
            let r2v = r_squared(data, s);
            let d = bootstrap_bivariate(&mut rng, data, nr);
            let sci = confidence_interval(&d, cl);
            (Some(s), Some(r2v), Some(sci))
        } else {
            (None, None, None)
        };

        Self {
            sample,
            mean_ci,
            std_dev_ci,
            median_ci,
            mad_ci,
            slope,
            r2,
            slope_ci,
        }
    }
}

// ── COMPARISON / CHANGE ESTIMATES ──────────────────────────
//
// x = B/U:  B = base sample, U = head sample, / = the comparison itself.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ChangeDecision {
    Improved,
    Regressed,
    NonSignificant,
    ChangedUncertain,
}

#[derive(Clone, Debug)]
pub struct ChangeEstimates {
    pub mean_change: f64,
    pub median_change: f64,
    pub mean_change_ci: ConfidenceInterval,
    pub median_change_ci: ConfidenceInterval,
    pub t_statistic: f64,
    pub p_value: f64,
    pub decision: ChangeDecision,
}

impl ChangeEstimates {
    pub fn new(base: &Sample, head: &Sample, config: &BenchmarkConfig) -> Self {
        let nr = config.nresamples;
        let cl = config.confidence_level;
        let mut rng = config.rng();

        // Point change estimates
        let mean_change = if base.mean.abs() > 1e-30 {
            head.mean / base.mean - 1.0
        } else {
            0.0
        };
        let median_change = if base.median.abs() > 1e-30 {
            head.median / base.median - 1.0
        } else {
            0.0
        };

        // Bootstrap the ratios
        let mean_change_dist = bootstrap_two_sample(&mut rng, &head.values, &base.values, nr, |h, b| {
            let sh = Sample::new(h.to_vec());
            let sb = Sample::new(b.to_vec());
            if sb.mean.abs() > 1e-30 {
                sh.mean / sb.mean - 1.0
            } else {
                0.0
            }
        });
        let median_change_dist = bootstrap_two_sample(&mut rng, &head.values, &base.values, nr, |h, b| {
            let sh = Sample::new(h.to_vec());
            let sb = Sample::new(b.to_vec());
            if sb.median.abs() > 1e-30 {
                sh.median / sb.median - 1.0
            } else {
                0.0
            }
        });

        let mean_change_ci = confidence_interval(&mean_change_dist, cl);
        let median_change_ci = confidence_interval(&median_change_dist, cl);

        // Welch's t-test
        let t_stat = head.t_statistic(base);

        // Bootstrap p-value via mixed bootstrap
        let t_dist = bootstrap_mixed(&mut rng, &base.values, &head.values, nr);

        // Two-tailed p-value
        let n = t_dist.len();
        let hits = t_dist.iter().filter(|&&t| t < t_stat).count();
        let p_value = if n == 0 {
            1.0
        } else {
            let raw = std::cmp::min(hits, n - hits) as f64 / n as f64 * 2.0;
            raw.clamp(0.0, 1.0)
        };

        // Decision
        let noise = config.noise_threshold;
        let decision = if p_value < config.significance_level {
            if mean_change_ci.upper < -noise {
                ChangeDecision::Improved
            } else if mean_change_ci.lower > noise {
                ChangeDecision::Regressed
            } else {
                ChangeDecision::ChangedUncertain
            }
        } else if mean_change_ci.upper < -noise || mean_change_ci.lower > noise {
            ChangeDecision::ChangedUncertain
        } else {
            ChangeDecision::NonSignificant
        };

        Self {
            mean_change,
            median_change,
            mean_change_ci,
            median_change_ci,
            t_statistic: t_stat,
            p_value,
            decision,
        }
    }
}

// ── REPORT FORMATTING ─────────────────────────────────────

/// Format a time value (nanoseconds) to a human-readable string with auto-scaling.
pub fn format_time(ns: f64) -> String {
    if ns >= 1e9 {
        format!("{:.4} s", ns / 1e9)
    } else if ns >= 1e6 {
        format!("{:.4} ms", ns / 1e6)
    } else if ns >= 1e3 {
        format!("{:.4} µs", ns / 1e3)
    } else {
        format!("{ns:.4} ns")
    }
}

/// Format a change fraction (e.g. -0.0078) as a percentage string.
pub fn format_change(change: f64) -> String {
    if change >= 0.0 {
        format!("+{:.2}%", change * 100.0)
    } else {
        format!("{:.2}%", change * 100.0)
    }
}

/// Criterion-compatible CLI output.
pub fn format_cli_report(
    benchmark_id: &str,
    estimates: &Estimates,
    change: Option<&ChangeEstimates>,
    outliers: &[(f64, OutlierLabel)],
) -> String {
    let mut out = String::new();
    use std::fmt::Write;

    write!(out, "{benchmark_id}").ok();
    write!(
        out,
        "\n  time:   [{:>10} {:>10} {:>10}]",
        format_time(estimates.mean_ci.lower),
        format_time(estimates.sample.mean),
        format_time(estimates.mean_ci.upper),
    )
    .ok();

    if let Some(slope) = estimates.slope {
        write!(
            out,
            "\n  thrpt:  [{:>10} {:>10} {:>10}]",
            format_time(estimates.slope_ci.as_ref().unwrap_or(&estimates.mean_ci).lower),
            format_time(slope),
            format_time(estimates.slope_ci.as_ref().unwrap_or(&estimates.mean_ci).upper),
        )
        .ok();
        if let Some(r2) = estimates.r2 {
            write!(out, "  R² = {r2:.4}").ok();
        }
    }

    if let Some(ce) = change {
        write!(
            out,
            "\n  change: [{:>10} {:>10} {:>10}] (p = {:.4})",
            format_change(ce.mean_change_ci.lower),
            format_change(ce.mean_change),
            format_change(ce.mean_change_ci.upper),
            ce.p_value,
        )
        .ok();
        let verdict = match ce.decision {
            ChangeDecision::Improved => "Performance has improved.",
            ChangeDecision::Regressed => "Performance has regressed.",
            ChangeDecision::ChangedUncertain => "Change detected (direction uncertain).",
            ChangeDecision::NonSignificant => "No change detected.",
        };
        write!(out, "\n  {verdict}").ok();
    }

    // Outlier summary (Criterion format)
    let outlier_count = outliers
        .iter()
        .filter(|(_, l)| *l != OutlierLabel::NotAnOutlier)
        .count();
    if outlier_count > 0 {
        let total = outliers.len();
        let pct = outlier_count as f64 / total as f64 * 100.0;
        write!(
            out,
            "\n  Found {outlier_count} outliers among {total} measurements ({pct:.2}%)"
        )
        .ok();
        for &label in &[
            OutlierLabel::LowSevere,
            OutlierLabel::LowMild,
            OutlierLabel::HighMild,
            OutlierLabel::HighSevere,
        ] {
            let n = outliers.iter().filter(|(_, l)| *l == label).count();
            if n > 0 {
                let label_str = match label {
                    OutlierLabel::LowSevere => "low severe",
                    OutlierLabel::LowMild => "low mild",
                    OutlierLabel::HighMild => "high mild",
                    OutlierLabel::HighSevere => "high severe",
                    _ => "",
                };
                write!(
                    out,
                    "\n    {n} ({:.2}%) {label_str}",
                    n as f64 / total as f64 * 100.0
                )
                .ok();
            }
        }
    }

    out
}

// ── MEASUREMENT PIPELINE ──────────────────────────────────

/// Run one iteration of a benchmark function, measuring wall-clock time in nanoseconds.
/// Uses `std::time::Instant` as the Measurement (Criterion's WallTime).
pub fn measure_once<F>(mut f: F) -> u64
where
    F: FnMut(),
{
    let start = std::time::Instant::now();
    f();
    let elapsed = start.elapsed();
    elapsed.as_nanos() as u64
}

/// Run `iters` iterations of a benchmark function, measuring total elapsed nanoseconds.
/// Applies a compiler fence (black_box via `std::hint::black_box`) to prevent elision.
pub fn measure_iters<F>(f: &mut F, iters: u64) -> u64
where
    F: FnMut(),
{
    let start = std::time::Instant::now();
    for _ in 0..iters {
        f();
        std::hint::black_box(());
    }
    let elapsed = start.elapsed();
    elapsed.as_nanos() as u64
}

/// Warmup phase: run doubling iterations until elapsed > warm_up_time.
/// Returns (per-iteration cost estimate in ns, total elapsed ns, total iters).
pub fn warmup<F>(f: &mut F, warm_up_time_secs: f64) -> (f64, u64, u64)
where
    F: FnMut(),
{
    let target_ns = (warm_up_time_secs * 1e9) as u64;
    let mut iters: u64 = 1;
    let mut total_elapsed: u64 = 0;
    let mut total_iters: u64 = 0;
    let mut cost: f64 = 0.0;

    while total_elapsed < target_ns {
        let elapsed = measure_iters(f, iters);
        cost = elapsed as f64 / iters as f64;
        total_elapsed += elapsed;
        total_iters += iters;
        iters = iters.saturating_mul(2);
    }

    (cost, total_elapsed, total_iters)
}

/// Full measurement pipeline: warmup → resolve mode → compute iters → collect samples.
/// Returns per-iteration times (nanoseconds) and the raw (iters, elapsed) pairs.
pub fn measure_pipeline<F>(f: &mut F, config: &BenchmarkConfig) -> (Vec<f64>, Vec<(u64, u64)>)
where
    F: FnMut(),
{
    if config.quick_mode {
        return quick_measure(f, config);
    }

    // 1. Warmup
    let (met_ns, _wu_elapsed, _wu_iters) = warmup(f, config.warm_up_time_secs);

    // 2. Resolve sampling mode
    let mode = resolve_sampling_mode(met_ns, config.sample_size, config.measurement_time_secs);

    // 3. Iteration counts
    let iters = iteration_counts(mode, met_ns, config.sample_size, config.measurement_time_secs);

    // 4. Run batches
    let mut per_iter: Vec<f64> = Vec::with_capacity(iters.len());
    let mut raw: Vec<(u64, u64)> = Vec::with_capacity(iters.len());

    for &n in &iters {
        let elapsed = measure_iters(f, n);
        let avg = elapsed as f64 / n as f64;
        per_iter.push(avg);
        raw.push((n, elapsed));
    }

    (per_iter, raw)
}

/// Quick mode: early exit when running stdev drops below significance-level × mean.
fn quick_measure<F>(f: &mut F, config: &BenchmarkConfig) -> (Vec<f64>, Vec<(u64, u64)>)
where
    F: FnMut(),
{
    let max_ns = (config.measurement_time_secs * 1e9) as u64;
    let min_ns: u64 = 100_000_000;
    let significance = config.significance_level;

    let mut n: u64 = 1;
    let mut t_prev: f64 = 0.0;
    let mut stdev: f64 = f64::MAX;
    let mut elapsed_total: u64 = 0;
    let mut per_iter: Vec<f64> = Vec::new();
    let mut raw: Vec<(u64, u64)> = Vec::new();

    while elapsed_total < max_ns && (elapsed_total < min_ns || stdev > significance * t_prev) {
        let elapsed_ns = measure_iters(f, n);
        elapsed_total += elapsed_ns;
        let t_now = elapsed_ns as f64 / n as f64;
        per_iter.push(t_now);
        raw.push((n, elapsed_ns));

        if t_prev > 0.0 {
            let d1 = t_prev - t_now;
            let d2 = t_now - 2.0 * t_prev;
            stdev = (d1 * d1 + d2 * d2).sqrt() / 5.0;
        }
        t_prev = t_now;
        n = n.saturating_mul(2);
    }

    (per_iter, raw)
}

// ── RUN FULL BENCHMARK ─────────────────────────────────────

/// Results of a full benchmark run.
#[derive(Clone, Debug)]
pub struct BenchmarkResults {
    pub config: BenchmarkConfig,
    pub sample: Sample,
    pub estimates: Estimates,
    pub outliers: Vec<(f64, OutlierLabel)>,
    pub change: Option<ChangeEstimates>,
    pub per_iter_times: Vec<f64>,
    pub raw_iteration_data: Vec<(u64, u64)>,
    pub report: String,
}

impl BenchmarkResults {
    /// Run a complete benchmark: measure → estimate → compare (if baseline given).
    pub fn run<F>(
        benchmark_id: &str,
        config: &BenchmarkConfig,
        mut f: F,
        baseline_sample: Option<&Sample>,
    ) -> Self
    where
        F: FnMut(),
    {
        // Measure
        let (per_iter_times, raw_data) = measure_pipeline(&mut f, config);

        // Build sample
        let sample = Sample::new(per_iter_times.clone());

        // Build estimates
        let iteration_vec: Vec<(f64, f64)> = if raw_data.iter().any(|(n, _)| *n > 1) {
            raw_data.iter().map(|(n, e)| (*n as f64, *e as f64)).collect()
        } else {
            vec![]
        };
        let iteration_data: Option<&[(f64, f64)]> = if iteration_vec.is_empty() {
            None
        } else {
            Some(&iteration_vec)
        };
        let estimates = Estimates::new(sample.clone(), config, iteration_data);

        // Outliers
        let outliers = tukey_outliers(&sample.values);

        // Compare
        let change = baseline_sample.map(|base| ChangeEstimates::new(base, &sample, config));

        // Report
        let report = format_cli_report(benchmark_id, &estimates, change.as_ref(), &outliers);

        Self {
            config: config.clone(),
            sample,
            estimates,
            outliers,
            change,
            per_iter_times,
            raw_iteration_data: raw_data,
            report,
        }
    }
}
