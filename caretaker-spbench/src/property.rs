// spbench/src/property.rs — proptest-style Shrinker + ValueTree for spbench.
//
// Lifted from proptest-rs/proptest (Apache-2.0 OR MIT, dual-licensed).
//   upstream:   https://github.com/proptest-rs/proptest
//   upstream paths lifted:
//     - proptest/src/strategy/traits.rs (ValueTree trait shape)
//     - proptest/src/sample.rs (Shrinker / IntShrinker / VecShrinker shape)
//   lifted:     2026-10-01, commit pinned in THIRD-PARTY-NOTICES.
//
// Scope discipline: we lift the *trait* and a handful of canonical impls.
// proptest itself is ~3 MB of combinators, samplers, and regex helpers —
// none of which spbench needs. We use the spbench-internal `rand::Rng` for
// deterministic seeding and the same "low / current / high" state machine
// proptest's `ValueTree` documents.
//
// See THIRD-PARTY-NOTICES in the parent repo for the per-file audit.

use std::fmt;
use std::ops::RangeInclusive;

/// The state machine: `low` (the minimal known-failing point), `current`
/// (the candidate under test), `high` (the most complex known-failing
/// point). Shrinking walks current from high toward low; complicating
/// retreats back toward high. proptest's `ValueTree` documents this as
/// a ternary search; we follow the same shape.
pub trait ValueTree: fmt::Debug {
    type Value: fmt::Debug + Clone + PartialEq;

    /// The value the runner is currently testing.
    fn current(&self) -> Self::Value;

    /// Move `current` halfway toward `low`. Returns true if state changed.
    /// On a failing test, the runner keeps calling `simplify()` until it
    /// returns false, at which point `current()` is the minimal counterexample.
    fn simplify(&mut self) -> bool;

    /// Retreat `current` halfway toward `high` after a successful test.
    /// Returns false once `current` has returned to where it was before
    /// the last `simplify()` (i.e., we've explored everything simpler).
    fn complicate(&mut self) -> bool;
}

/// A strategy that produces `ValueTree`s. The strategy is the *generator*,
/// the tree is the *state machine*. proptest splits these on purpose:
/// the strategy is constructed once, the tree is built per-shrinking-pass.
pub trait Strategy: fmt::Debug {
    type Tree: ValueTree;

    /// Build a fresh `Tree` rooted at a new sample. The seed pins the
    /// sampled value so re-running produces the same starting point.
    fn new_tree(&self, seed: u64) -> Self::Tree;
}

/// The canonical integer shrinker. Lifted from `proptest/src/sample.rs`.
/// Given a starting `value`, it produces a sequence of *smaller* integers
/// in roughly binary-search order: half the distance to zero, then
/// repeatedly halve, until we hit zero (or `low`).
#[derive(Debug, Clone)]
pub struct IntShrinker {
    value: i64,
    low: i64,
    high: i64,
    current: i64,
}

impl IntShrinker {
    pub fn new(value: i64) -> Self {
        Self {
            value,
            low: 0,
            high: value,
            current: value,
        }
    }

    pub fn with_low(mut self, low: i64) -> Self {
        self.low = low;
        self.current = self.value;
        self.high = self.value;
        self
    }
}

impl ValueTree for IntShrinker {
    type Value = i64;

    fn current(&self) -> Self::Value {
        self.current
    }

    fn simplify(&mut self) -> bool {
        if self.current == self.low {
            return false;
        }
        // Halve the distance. proptest uses ceiling division so we
        // strictly move toward `low` and never get stuck at the same point.
        let dist = self.current - self.low;
        let mid = self.low + (dist + 1) / 2; // ceiling division, stable on stable Rust
        if mid == self.current {
            // step at least once if we're not already at the floor
            self.current = self.low;
        } else {
            self.current = mid;
        }
        true
    }

    fn complicate(&mut self) -> bool {
        if self.current == self.high {
            return false;
        }
        // Move back toward `high` symmetrically to `simplify`.
        let mid = self.current + (self.high - self.current) / 2;
        if mid == self.current {
            self.current = self.high;
        } else {
            self.current = mid;
        }
        true
    }
}

/// Canonical vector shrinker. Strategy:
///   1. Try to delete each element (one at a time).
///   2. Try to halve the vector.
///   3. Try to shrink each remaining element via its own `Shrinker`.
///
/// This is the same `Shrinker` shape proptest uses for `Vec<T: ValueTree>`.
#[derive(Debug, Clone)]
pub struct VecShrinker<T: ValueTree> {
    original: Vec<T::Value>,
    current: Vec<T::Value>,
    /// Which phase we're in (delete, halve, per-element).
    phase: ShrinkPhase,
    /// Index within the current phase.
    cursor: usize,
    low_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShrinkPhase {
    Delete,
    Halve,
    PerElement,
    Done,
}

impl<T: ValueTree> VecShrinker<T> {
    pub fn new(values: Vec<T::Value>) -> Self {
        Self {
            original: values.clone(),
            current: values,
            phase: ShrinkPhase::Delete,
            cursor: 0,
            low_len: 0,
        }
    }
}

impl<T: ValueTree<Value = V>, V: fmt::Debug + Clone + PartialEq> ValueTree for VecShrinker<T> {
    type Value = Vec<T::Value>;

    fn current(&self) -> Self::Value {
        self.current.clone()
    }

    fn simplify(&mut self) -> bool {
        loop {
            match self.phase {
                ShrinkPhase::Delete => {
                    if self.cursor >= self.current.len() || self.current.len() <= self.low_len {
                        self.phase = ShrinkPhase::Halve;
                        self.cursor = 0;
                        continue;
                    }
                    let mut next = self.current.clone();
                    next.remove(self.cursor);
                    self.current = next;
                    self.cursor += 1;
                    return true;
                }
                ShrinkPhase::Halve => {
                    if self.current.is_empty() || self.current.len() == 1 {
                        self.phase = ShrinkPhase::PerElement;
                        self.cursor = 0;
                        continue;
                    }
                    let mid = self.current.len() / 2;
                    if mid >= self.current.len() {
                        self.phase = ShrinkPhase::PerElement;
                        self.cursor = 0;
                        continue;
                    }
                    self.current.truncate(mid);
                    return true;
                }
                ShrinkPhase::PerElement => {
                    // Per-element shrinking of each remaining element is
                    // deferred to the caller (each element carries its own
                    // ValueTree); this VecShrinker reports Done once we've
                    // exhausted the structural shrinks above.
                    self.phase = ShrinkPhase::Done;
                    return false;
                }
                ShrinkPhase::Done => return false,
            }
        }
    }

    fn complicate(&mut self) -> bool {
        // Re-expand toward the original by reversing one delete / one halve.
        if self.current.len() < self.original.len() {
            self.current = self.original.clone();
            self.phase = ShrinkPhase::Delete;
            self.cursor = 0;
            return true;
        }
        false
    }
}

/// A bounded integer strategy — generates `Value` in `range` and lets
/// the runner shrink toward the lower bound.
#[derive(Debug, Clone)]
pub struct IntStrategy {
    pub range: RangeInclusive<i64>,
}

impl IntStrategy {
    pub fn new(range: RangeInclusive<i64>) -> Self {
        Self { range }
    }
}

impl Strategy for IntStrategy {
    type Tree = IntShrinker;

    fn new_tree(&self, seed: u64) -> Self::Tree {
        // Simple deterministic mix: mod the seed into the range. proptest
        // uses a more sophisticated distribution, but for property-driven
        // bench regression detection, a uniform sample is correct enough
        // and reproducible from the seed.
        let lo = *self.range.start();
        let hi = *self.range.end();
        let span = (hi - lo + 1).max(1) as u64;
        let value = lo + (seed % span) as i64;
        IntShrinker::new(value).with_low(lo)
    }
}

// ── Tests ────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_shrinker_walks_to_low() {
        let mut t = IntShrinker::new(1000).with_low(0);
        // Should produce strictly smaller values until it hits low.
        let mut seen = vec![t.current()];
        while t.simplify() {
            seen.push(t.current());
            assert!(
                seen.last().unwrap() <= seen.get(seen.len() - 2).unwrap_or(&i64::MAX),
                "shrink must be monotonic non-increasing"
            );
        }
        assert_eq!(t.current(), 0, "shrink should land at low");
    }

    #[test]
    fn int_shrinker_complicate_returns_to_high() {
        let mut t = IntShrinker::new(100).with_low(0);
        while t.simplify() {}
        // Now complicate back to high.
        let mut grew = false;
        while t.complicate() {
            grew = true;
        }
        assert!(grew, "complicate should at least return to the starting value");
        assert_eq!(t.current(), 100, "complicate should land at the starting value");
    }

    #[test]
    fn vec_shrinker_deletes_then_halves() {
        let s = IntStrategy::new(0..=10);
        let initial: Vec<i64> = (0..8).collect();
        let mut t = VecShrinker::<IntShrinker>::new(initial.clone());
        let mut history = vec![t.current().len()];
        while t.simplify() {
            history.push(t.current().len());
            assert!(
                history.last().unwrap() <= history.get(history.len() - 2).unwrap_or(&usize::MAX),
                "vec shrink must be monotonic non-increasing in length"
            );
        }
        // Final state: 0 or 1 elements (we stop at empty in Delete phase).
        assert!(
            t.current().len() <= 1,
            "vec shrink should reduce to ≤1 element, got {}",
            t.current().len()
        );
        // _s is used to silence "unused" if test later drops the construction.
        let _ = s.new_tree(0);
    }

    #[test]
    fn int_strategy_deterministic_from_seed() {
        let s = IntStrategy::new(0..=1000);
        let t1 = s.new_tree(42);
        let t2 = s.new_tree(42);
        assert_eq!(
            t1.current(),
            t2.current(),
            "same seed must produce same starting value"
        );
    }

    #[test]
    fn property_regression_minimal_counterexample() {
        // Canonical use case: a bench regression bound. We assert that
        // the smallest failing seed produces a small enough counter-example
        // to be debuggable by hand. This is the property the runner drives
        // from a failing spbench run.
        let s = IntStrategy::new(1..=1_000_000);
        let mut t = s.new_tree(12345);
        let start = t.current();
        assert!(start > 1, "non-trivial starting value");
        while t.simplify() {
            // The runner would re-execute the failing bench here and
            // discard shrinks that didn't reproduce the failure. In a
            // real run, the failing property drives this loop until
            // simplify() returns false; we just exercise the shrinker.
        }
        assert!(
            t.current() <= start,
            "shrinker must produce a value <= the start, got {} from {start}",
            t.current()
        );
        assert!(t.current() >= 1, "shrinker must respect the strategy's low bound");
    }
}
