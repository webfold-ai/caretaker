//! In-code benchmarking with a persisted baseline, the workflow of `tiny-bench` (Apache-2.0,
//! <https://github.com/EmbarkStudios/tiny-bench>: `bench`, `bench_with_setup`, `run_timed`, `run_timed_times`,
//! `TimedIterator`) reimplemented on [`crate::stats`], with no dependency on it.
//!
//! What this gives that `caretaker-bench` (criterion, `cargo bench`, HTML reports) does not:
//!
//! * it runs from anywhere: a unit test, a binary, a CI step, with no harness or `[[bench]]` target;
//! * the previous run of the same id is loaded from disk, compared with the bootstrap/Welch engine, and the
//!   *decision* comes back as a value ([`BenchOutcome::regressed`]) a test or gate can act on;
//! * a regressed run does not replace the baseline, so the regression keeps being reported until it is fixed
//!   or deliberately accepted ([`Bench::accept`]); tiny-bench itself overwrites the baseline every run, which
//!   makes the second run of a regressed build look clean.
//!
//! ```no_run
//! use caretaker_spbench::tinybench::Bench;
//! let outcome = Bench::new("parse_manifest").run(|| { /* code under test */ });
//! assert!(!outcome.regressed(), "{}", outcome.report);
//! ```

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::stats::{
    format_cli_report, tukey_outliers, BenchmarkConfig, BenchmarkResults, ChangeDecision, ChangeEstimates,
    Estimates, Sample,
};

/// One benchmark id with its configuration and baseline directory.
#[derive(Debug, Clone)]
pub struct Bench {
    id: String,
    dir: PathBuf,
    config: BenchmarkConfig,
}

/// The result of one run, including the comparison with the previous one.
#[derive(Debug, Clone)]
pub struct BenchOutcome {
    pub id: String,
    pub sample: Sample,
    pub previous: Option<Sample>,
    pub change: Option<ChangeEstimates>,
    /// Criterion-style text report.
    pub report: String,
    /// Whether this run became the new baseline.
    pub saved: bool,
}

impl BenchOutcome {
    fn decision(&self) -> Option<ChangeDecision> {
        self.change.as_ref().map(|c| c.decision)
    }

    /// Significantly slower than the previous run.
    pub fn regressed(&self) -> bool {
        self.decision() == Some(ChangeDecision::Regressed)
    }

    /// Significantly faster than the previous run.
    pub fn improved(&self) -> bool {
        self.decision() == Some(ChangeDecision::Improved)
    }

    /// There was no previous run to compare with.
    pub fn first_run(&self) -> bool {
        self.previous.is_none()
    }
}

fn file_stem(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

impl Bench {
    /// A benchmark whose baseline lives in `$CARETAKER_BENCH_DIR`, else `target/caretaker-bench`.
    pub fn new(id: &str) -> Self {
        let dir = std::env::var_os("CARETAKER_BENCH_DIR")
            .map_or_else(|| PathBuf::from("target/caretaker-bench"), PathBuf::from);
        Bench {
            id: id.to_owned(),
            dir,
            config: BenchmarkConfig::default(),
        }
    }

    pub fn dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.dir = dir.as_ref().to_path_buf();
        self
    }

    pub fn config(mut self, config: BenchmarkConfig) -> Self {
        self.config = config;
        self
    }

    /// A short configuration for tests and smoke gates: about a tenth of a second per run.
    pub fn quick(mut self) -> Self {
        self.config = BenchmarkConfig {
            sample_size: 20,
            warm_up_time_secs: 0.02,
            measurement_time_secs: 0.1,
            nresamples: 2_000,
            ..self.config
        };
        self
    }

    fn path(&self) -> PathBuf {
        self.dir.join(format!("{}.json", file_stem(&self.id)))
    }

    fn load(&self) -> Option<Sample> {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(self.path()).ok()?).ok()?;
        let times: Vec<f64> = v["times"].as_array()?.iter().filter_map(Value::as_f64).collect();
        (times.len() >= 2).then(|| Sample::new(times))
    }

    fn save(&self, sample: &Sample) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(
            self.path(),
            serde_json::to_vec_pretty(&json!({"id": self.id, "times": sample.values}))?,
        )
    }

    /// Time `f`, compare with the previous run of this id, and persist the baseline.
    pub fn run<F: FnMut()>(&self, f: F) -> BenchOutcome {
        let mut f = f;
        let r = BenchmarkResults::run(&self.id, &self.config, &mut f, None);
        self.finish(r.sample)
    }

    /// Like [`Bench::run`], with `setup` outside the timed region and its product handed to `f` each iteration.
    pub fn run_with_setup<S, T, F>(&self, mut setup: S, mut f: F) -> BenchOutcome
    where
        S: FnMut() -> T,
        F: FnMut(T),
    {
        // Setup cost is excluded by timing only the call. At least `sample_size` calls, then until the
        // measurement time has passed, capped so a very fast `f` cannot run away.
        let min = self.config.sample_size.max(2);
        let deadline = Instant::now() + Duration::from_secs_f64(self.config.measurement_time_secs);
        let mut times = Vec::with_capacity(min);
        loop {
            let input = setup();
            let t = Instant::now();
            f(std::hint::black_box(input));
            times.push(t.elapsed().as_secs_f64() * 1e9);
            if times.len() >= 10_000 || (times.len() >= min && Instant::now() >= deadline) {
                break;
            }
        }
        self.finish(Sample::new(times))
    }

    /// Feed an already-measured sample (nanoseconds per iteration) through the same compare-and-persist path.
    pub fn run_samples(&self, per_iter_ns: Vec<f64>) -> BenchOutcome {
        self.finish(Sample::new(per_iter_ns))
    }

    /// Make the last run the baseline even though it regressed.
    pub fn accept(&self, outcome: &BenchOutcome) -> std::io::Result<()> {
        self.save(&outcome.sample)
    }

    fn finish(&self, sample: Sample) -> BenchOutcome {
        let previous = self.load();
        let change = previous
            .as_ref()
            .filter(|_| sample.n >= 2)
            .map(|p| ChangeEstimates::new(p, &sample, &self.config));
        let estimates = Estimates::new(sample.clone(), &self.config, None);
        let outliers = tukey_outliers(&sample.values);
        let report = format_cli_report(&self.id, &estimates, change.as_ref(), &outliers);
        let regressed = change
            .as_ref()
            .is_some_and(|c| c.decision == ChangeDecision::Regressed);
        let saved = !regressed && self.save(&sample).is_ok();
        BenchOutcome {
            id: self.id.clone(),
            sample,
            previous,
            change,
            report,
            saved,
        }
    }
}

/// Time one closure: its result and how long it took (`run_timed`).
pub fn time<R>(f: impl FnOnce() -> R) -> (R, Duration) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed())
}

/// Summary of repeated timings (`TimingData`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TimingData {
    pub iterations: u64,
    pub total: Duration,
    pub min: Duration,
    pub max: Duration,
}

impl TimingData {
    pub fn mean(&self) -> Duration {
        u32::try_from(self.iterations)
            .ok()
            .filter(|n| *n > 0)
            .map_or(Duration::ZERO, |n| self.total / n)
    }
}

/// Run `f` `times` times and report min, max, total and mean (`run_timed_times`).
pub fn time_times(times: u64, mut f: impl FnMut()) -> TimingData {
    let (mut total, mut min, mut max) = (Duration::ZERO, Duration::MAX, Duration::ZERO);
    for _ in 0..times {
        let (_, d) = time(&mut f);
        total += d;
        min = min.min(d);
        max = max.max(d);
    }
    TimingData {
        iterations: times,
        total,
        min: if times == 0 { Duration::ZERO } else { min },
        max,
    }
}

/// Wrap an iterator so the time spent producing and consuming each item is recorded (`TimedIterator`).
/// Time between `next` calls is the consumer's work on the previous item.
pub struct TimedIterator<I> {
    inner: I,
    last: Option<Instant>,
    data: TimingData,
}

impl<I: Iterator> TimedIterator<I> {
    pub fn new(inner: I) -> Self {
        TimedIterator {
            inner,
            last: None,
            data: TimingData {
                iterations: 0,
                total: Duration::ZERO,
                min: Duration::ZERO,
                max: Duration::ZERO,
            },
        }
    }

    /// The timings so far.
    pub fn data(&self) -> TimingData {
        self.data
    }
}

impl<I: Iterator> Iterator for TimedIterator<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<I::Item> {
        let start = self.last.take().unwrap_or_else(Instant::now);
        let item = self.inner.next();
        if item.is_some() {
            let d = start.elapsed();
            self.data.min = if self.data.iterations == 0 {
                d
            } else {
                self.data.min.min(d)
            };
            self.data.max = self.data.max.max(d);
            self.data.total += d;
            self.data.iterations += 1;
            self.last = Some(Instant::now());
        }
        item
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    use super::*;

    /// SYNTHETIC per-iteration times: `mean_ns` with +-`spread` uniform noise, 40 samples.
    fn synthetic(seed: u64, mean_ns: f64, spread: f64) -> Vec<f64> {
        let mut rng = StdRng::seed_from_u64(seed);
        (0..40)
            .map(|_| mean_ns * (1.0 + rng.random_range(-spread..spread)))
            .collect()
    }

    fn bench(dir: &Path) -> Bench {
        Bench::new("parse").dir(dir).config(BenchmarkConfig {
            nresamples: 1_000,
            seed: Some(42),
            ..Default::default()
        })
    }

    #[test]
    fn clean_rerun_is_not_flagged() {
        let td = tempfile::tempdir().unwrap();
        let b = bench(td.path());
        assert!(b.run_samples(synthetic(1, 1_000.0, 0.03)).first_run());
        // SYNTHETIC: same distribution, different draw.
        let second = b.run_samples(synthetic(2, 1_000.0, 0.03));
        assert!(!second.first_run());
        assert!(!second.regressed(), "{}", second.report);
        assert!(!second.improved(), "{}", second.report);
        assert!(second.saved);
    }

    #[test]
    fn seeded_twenty_five_percent_slowdown_is_caught() {
        let td = tempfile::tempdir().unwrap();
        let b = bench(td.path());
        b.run_samples(synthetic(1, 1_000.0, 0.03));
        // SYNTHETIC: the code got 25% slower.
        let slow = b.run_samples(synthetic(3, 1_250.0, 0.03));
        assert!(slow.regressed(), "{}", slow.report);
        assert!(slow.report.contains("regressed"), "{}", slow.report);
        assert!(slow.change.as_ref().unwrap().mean_change > 0.2);
    }

    #[test]
    fn a_regression_does_not_become_the_baseline_until_accepted() {
        let td = tempfile::tempdir().unwrap();
        let b = bench(td.path());
        b.run_samples(synthetic(1, 1_000.0, 0.03));
        let slow = b.run_samples(synthetic(3, 1_250.0, 0.03));
        assert!(slow.regressed() && !slow.saved);
        // Running the same slow build again must still be flagged (tiny-bench would call it clean here).
        assert!(b.run_samples(synthetic(4, 1_250.0, 0.03)).regressed());
        b.accept(&slow).unwrap();
        assert!(
            !b.run_samples(synthetic(5, 1_250.0, 0.03)).regressed(),
            "after accept the slower time is the baseline"
        );
    }

    #[test]
    fn speedup_is_reported_as_improved() {
        let td = tempfile::tempdir().unwrap();
        let b = bench(td.path());
        b.run_samples(synthetic(1, 1_000.0, 0.03));
        assert!(b.run_samples(synthetic(6, 700.0, 0.03)).improved());
    }

    #[test]
    fn real_timing_path_persists_and_compares() {
        let td = tempfile::tempdir().unwrap();
        let b = Bench::new("real").dir(td.path()).quick();
        let first = b.run(|| {
            std::hint::black_box((0..200u64).sum::<u64>());
        });
        assert!(first.first_run() && first.sample.n >= 2 && first.saved);
        let second = b.run(|| {
            std::hint::black_box((0..200u64).sum::<u64>());
        });
        assert!(
            second.change.is_some(),
            "the second run must compare against the first"
        );
        assert!(td.path().join("real.json").is_file());
    }

    #[test]
    fn setup_is_not_timed() {
        let td = tempfile::tempdir().unwrap();
        let b = Bench::new("setup").dir(td.path()).quick();
        let o = b.run_with_setup(
            || std::thread::sleep(Duration::from_millis(5)),
            |()| {
                std::hint::black_box(1 + 1);
            },
        );
        // Each iteration's setup sleeps 5 ms; the measured median must be far below that.
        assert!(
            o.sample.median < 1_000_000.0,
            "median {} ns includes setup",
            o.sample.median
        );
    }

    #[test]
    fn repeated_timing_and_timed_iterator_account_for_every_iteration() {
        let d = time_times(5, || std::thread::sleep(Duration::from_millis(2)));
        assert_eq!(d.iterations, 5);
        assert!(d.min >= Duration::from_millis(2) && d.max >= d.min && d.total >= d.min * 5);
        assert!(d.mean() >= Duration::from_millis(2));
        assert_eq!(time_times(0, || {}).mean(), Duration::ZERO);

        let mut it = TimedIterator::new(0..4);
        let sum: i32 = it.by_ref().sum();
        assert_eq!(sum, 6);
        assert_eq!(it.data().iterations, 4);
    }

    #[test]
    fn time_returns_value_and_duration() {
        let (v, d) = time(|| 7);
        assert_eq!(v, 7);
        assert!(d < Duration::from_secs(1));
    }
}
