//! Property tests for `caretaker_spbench::stats` (proptest).
//!
//! Every oracle here is a law the statistic must satisfy for ALL inputs, not a re-implementation of the
//! statistic: bounds, monotonicity, symmetry, translation and permutation invariance, determinism. A failing
//! case is shrunk by proptest to a minimal input and persisted under `proptest-regressions/`; commit that file.
//!
//! See `docs/practices/testing-engine.md` for when to use a property test and how to run it on the box.

use caretaker_spbench::stats::{
    confidence_interval, tukey_outliers, BenchmarkConfig, ChangeDecision, ChangeEstimates, Sample,
};
use proptest::prelude::*;

/// Finite, well-scaled timings. Bounded so sums cannot overflow and the laws below hold in `f64`.
fn timing() -> impl Strategy<Value = f64> {
    -1.0e6_f64..1.0e6_f64
}

fn timings(min: usize, max: usize) -> impl Strategy<Value = Vec<f64>> {
    prop::collection::vec(timing(), min..=max)
}

/// Small integers held exactly by `f64`, so translation and permutation laws are exact, not approximate.
fn exact_timings(min: usize, max: usize) -> impl Strategy<Value = Vec<f64>> {
    prop::collection::vec((-1_000_i32..1_000).prop_map(f64::from), min..=max)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// A percentile lies between the sample's minimum and maximum, p=0 is the minimum and p=1 is the maximum.
    #[test]
    fn percentile_is_bounded_by_min_and_max(values in timings(1, 64), p in 0.0_f64..=1.0) {
        let s = Sample::new(values);
        let q = s.percentile(p);
        prop_assert!(s.min <= q && q <= s.max, "p={p} gave {q} outside [{}, {}]", s.min, s.max);
        prop_assert_eq!(s.percentile(0.0), s.min);
        prop_assert_eq!(s.percentile(1.0), s.max);
    }

    /// A larger p never gives a smaller percentile.
    #[test]
    fn percentile_is_monotone_in_p(values in timings(1, 64), a in 0.0_f64..=1.0, b in 0.0_f64..=1.0) {
        let s = Sample::new(values);
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        prop_assert!(s.percentile(lo) <= s.percentile(hi));
    }

    /// The order the timings arrived in does not change the order statistics.
    #[test]
    fn order_statistics_ignore_arrival_order(values in exact_timings(1, 64), seed in any::<u64>()) {
        let mut shuffled = values.clone();
        // Deterministic permutation from the seed (rotation by a seed-derived amount, then reverse).
        let k = (seed as usize) % shuffled.len();
        shuffled.rotate_left(k);
        shuffled.reverse();
        let a = Sample::new(values);
        let b = Sample::new(shuffled);
        prop_assert_eq!(a.min, b.min);
        prop_assert_eq!(a.max, b.max);
        prop_assert_eq!(a.median, b.median);
        prop_assert_eq!(a.mad, b.mad);
    }

    /// Welch's t is antisymmetric: swapping the two samples negates the statistic.
    #[test]
    fn t_statistic_is_antisymmetric(a in timings(2, 32), b in timings(2, 32)) {
        let (sa, sb) = (Sample::new(a), Sample::new(b));
        prop_assert_eq!(sa.t_statistic(&sb), -sb.t_statistic(&sa));
    }

    /// A confidence interval is ordered and never leaves the range of the distribution it summarises.
    #[test]
    fn confidence_interval_is_ordered_and_inside_the_data(
        dist in timings(1, 128),
        cl in 0.01_f64..0.999,
    ) {
        let ci = confidence_interval(&dist, cl);
        let lo = dist.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = dist.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        prop_assert!(ci.lower <= ci.upper, "lower {} above upper {}", ci.lower, ci.upper);
        prop_assert!(lo <= ci.lower && ci.upper <= hi);
    }

    /// Tukey labels depend on the shape of the data, not on where it sits or the order it arrived in.
    #[test]
    fn tukey_labels_are_translation_and_order_invariant(
        values in exact_timings(4, 48),
        shift in -10_000_i32..10_000,
    ) {
        let base: Vec<_> = tukey_outliers(&values).into_iter().map(|(_, l)| l).collect();

        let shifted: Vec<f64> = values.iter().map(|v| v + f64::from(shift)).collect();
        let moved: Vec<_> = tukey_outliers(&shifted).into_iter().map(|(_, l)| l).collect();
        prop_assert_eq!(&base, &moved, "translation changed the labels");

        let mut reversed = values.clone();
        reversed.reverse();
        let mut back: Vec<_> = tukey_outliers(&reversed).into_iter().map(|(_, l)| l).collect();
        back.reverse();
        prop_assert_eq!(&base, &back, "arrival order changed the labels");
    }
}

fn quick_config(seed: u64) -> BenchmarkConfig {
    BenchmarkConfig {
        nresamples: 200,
        seed: Some(seed),
        ..BenchmarkConfig::default()
    }
}

proptest! {
    // The bootstrap is the slow part: fewer cases, still shrunk on failure.
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Comparing a run with itself never reports a change, whatever the data.
    #[test]
    fn a_run_compared_with_itself_never_changes(values in timings(2, 24).prop_map(|v| v.into_iter().map(f64::abs).map(|x| x + 1.0).collect::<Vec<_>>()), seed in any::<u64>()) {
        let s = Sample::new(values);
        let est = ChangeEstimates::new(&s, &s, &quick_config(seed));
        prop_assert_eq!(est.mean_change, 0.0);
        prop_assert_eq!(est.median_change, 0.0);
        prop_assert_eq!(est.t_statistic, 0.0);
        prop_assert!(
            est.decision != ChangeDecision::Improved && est.decision != ChangeDecision::Regressed,
            "identical samples decided {:?}", est.decision
        );
    }

    /// The same seed gives the same answer: the regression gate must not flake.
    #[test]
    fn a_seeded_comparison_reproduces_exactly(
        base in timings(2, 24).prop_map(|v| v.into_iter().map(f64::abs).map(|x| x + 1.0).collect::<Vec<_>>()),
        head in timings(2, 24).prop_map(|v| v.into_iter().map(f64::abs).map(|x| x + 1.0).collect::<Vec<_>>()),
        seed in any::<u64>(),
    ) {
        let (b, h) = (Sample::new(base), Sample::new(head));
        let one = ChangeEstimates::new(&b, &h, &quick_config(seed));
        let two = ChangeEstimates::new(&b, &h, &quick_config(seed));
        prop_assert_eq!(one.decision, two.decision);
        prop_assert_eq!(one.p_value, two.p_value);
        prop_assert_eq!(one.mean_change_ci.lower, two.mean_change_ci.lower);
        prop_assert_eq!(one.mean_change_ci.upper, two.mean_change_ci.upper);
    }
}

/// The shrunk counterexample proptest found against `Sample::percentile` (it read the values in arrival order,
/// not sorted): kept as a plain test so the case survives a change to the strategies above.
#[test]
fn percentile_of_an_unsorted_pair_is_the_minimum_at_zero() {
    let s = Sample::new(vec![0.0, -625007.0635325316]);
    assert_eq!(s.percentile(0.0), -625007.0635325316);
    assert_eq!(s.percentile(1.0), 0.0);
}
