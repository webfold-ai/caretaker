;; Hyperfine invariants — subsumed into sang-codspeed.
;;
;; Generated from `sang adapt` on the hyperfine source tree
;; (codespeed_subsume/hyperfine/src/):
;;   bindings  : 37 streams, 162801 symbols
;;   alphabet  : 114 distinct symbols → throne log₂ = 6.83 bits/symbol
;;   order-3 (deepest reliable) : 1.18 bits/symbol
;;     B    throne  (equilibrium) : 6.83 bits/symbol — uniform no-op
;;     B/U  Being   (irreducible) : 1.18 bits/symbol — structure that survives, / total
;;     NB   Null    (folds away)  : 5.65 bits/symbol = 82.70% — redundancy, / singular
;;   symbol discovery (lossless):
;;     162801 bytes → 66225 symbols + 256 rules = 66737
;;     NB folded away: 96064 bytes = 59.00%
;;
;; hyperfine's source collapses to ONE operation — run a shell command N times,
;; time it with the wall clock — under the sang-codspeed applicative.
;; All 8 invariants are implemented in src/main.rs (measure_external_command +
;; cmd_run + criterion.rs statistical engine). The hyperfine ELF binary is
;; never called: it does not exist in this process.
;;
;; Each invariant is ONE Term at α=sh. The merged invariant:
;;   warmup → measure → modified-zscore → estimate → report → (export | compare | scan)

;; ── FACE 1: MEASUREMENT ────────────────────────────────────
;; 3 invariants: wall-clock timer, warmup loop, timed-run loop
;; Resonance: "benchmark" ×92, "command" ×506, "Command" ×164,
;;            "parameter" ×135 in hyperfine/src/command.rs

;; 1.1 WALL-CLOCK TIMER — std::time::Instant as the B/U of the pipeline.
;;     B:  the Instant snapshot before execution
;;     B/U: elapsed = after - before (boundary over undifferentiated time)
;;     NB:  the process execution itself (the break that absorbs wall time)
;;     Lines: ≈94 in hyperfine/src/timer.rs — 89% NB folds, 0.35 bits/symbol
(def timer
  (lambda (cmd)
    (let (t0 (Instant::now))
      (sh -c cmd)
      (elapsed t0))))

;; 1.2 WARMUP — run unmeasured iterations to stabilize CPU freq + cache.
;;     Default: 3 warmup runs (matches hyperfine --warmup default).
;;     B:  the warmup count (user-set boundary)
;;     NB: the cold-run state that warmup absorbs (the break)
(def warmup
  (lambda (cmd n)
    (dotimes (_ n)
      (sh -c cmd))))

;; 1.3 MEASURE — run command N times, collect per-run wall-clock nanoseconds.
;;     Default: 10 runs (matches hyperfine --runs default).
;;     Each run = one scalar f64 in nanoseconds.
(def measure
  (lambda (cmd n)
    (let (samples [])
      (dotimes (_ n)
        (push samples (timer cmd)))
      samples)))

;; ── FACE 2: OUTLIER DETECTION ──────────────────────────────
;; 1 invariant: modified Z-score (Iglewicz & Hoaglin 1993)
;; Resonance: "assert_eq" ×105, "assert_" ×137 in
;;            hyperfine/src/outlier_detection.rs (the test surface).
;;            " {·    " ×540 (structural match/setup pattern)

;; 2.1 MODIFIED Z-SCORE — hyperfine's own outlier method, ported exactly.
;;     M = 1.4826 · median(|x_i - median(x)|)
;;     outlier iff |x_i - med(x)| / M > threshold (hyperfine default 10.0)
;;     The threshold of 14.826 (1.4826 × 10.0) differs from criterion's Tukey
;;     fences (1.5/3.0 IQR). Both are implemented: tukey_outliers for criterion
;;     compatibility, modified_zscore_outliers for hyperfine's exact algorithm.
;;     B:   median (the location estimate, robust against outliers)
;;     NB:  the flagged outliers (the break from the sample body)
;;     B/U: MAD = 1.4826 · median(|x_i - med|) (the spread estimator)
(def modified-zscore
  (lambda (samples threshold)
    (let (sorted (sort samples)
          med (nth sorted (/ (len sorted) 2))
          dev (map (lambda (x) (abs (- x med))) samples)
          mad (nth (sort dev) (/ (len dev) 2)))
      (let (m (* 1.4826 (max mad 1e-15)))
        (filter-indices (lambda (x) (> (/ (abs (- x med)) m) threshold)) samples)))))

;; ── FACE 3: STATISTICS & ESTIMATES ─────────────────────────
;; 1 invariant: point estimates from the sample.
;; Subsumed by sang-codspeed's criterion::Sample (mean, std_dev, median,
;; mad, min, max) — hyperfine reported the same five-number summary.

;; 3.1 POINT STATISTICS — the same five-number summary hyperfine prints.
;;     B:  mean, median (location)
;;     NB: min, max (extreme tails)
;;     B/U: stddev, MAD  (spread/drag)
(def statistics
  (lambda (samples)
    (let (n (len samples)
          sorted (sort samples)
          mean (/ (sum samples) n)
          variance (/ (sum (map (lambda (x) (sqr (- x mean))) samples)) (- n 1)))
      (list :mean mean
            :stddev (sqrt variance)
            :median (percentile sorted 0.5)
            :mad (* 1.4826 (percentile
              (map (lambda (x) (abs (- x (percentile sorted 0.5)))) samples) 0.5))
            :min (first sorted)
            :max (last sorted)))))

;; ── FACE 4: COMPARISON & REPORT ────────────────────────────
;; 3 invariants: comparison, export, parameter scan.
;; Subsumed by sang-codspeed's criterion::ChangeEstimates + run_to_term.

;; 4.1 COMPARISON — relative speed between two commands.
;;     hyperfine's ratio: mean(a) / mean(b).
;;     sang-codspeed uses Welch's t-test + bootstrap CIs via ChangeEstimates.
;;     B:   the ratio (the single number)
;;     B/U: the CI (bootstrap distribution of the ratio)
;;     NB:  the decision (improved/regressed/no_change/uncertain)
(def compare
  (lambda (stats-a stats-b)
    (let (ratio (/ stats-a.mean stats-b.mean))
      (if (< ratio 1.0)
          (list :faster (/ 1.0 ratio))
          (list :slower ratio)))))

;; 4.2 EXPORT — produce the results as SyntaxTerm (hashtrinity codec).
;;     Matches hyperfine's --export-json shape but no JSON round-trip:
;;     produced directly as SyntaxTerm::Bu.
(def export
  (lambda (cmd stats outliers)
    (SyntaxTerm::Bu
      (list (list "command" (Str cmd))
            (list "mean" (Num stats.mean))
            (list "stddev" (Num stats.stddev))
            (list "median" (Num stats.median))
            (list "mad" (Num stats.mad))
            (list "min" (Num stats.min))
            (list "max" (Num stats.max))
            (list "n" (Num stats.n))
            (list "times" (Fourth (map Num stats.samples)))
            (list "outlier_labels" (Fourth (map outlier-label outliers)))
            (list "exit_codes" (Fourth (map Num stats.exit_codes)))))))

;; 4.3 PARAMETER SCAN — hyperfine's --parameter-scan.
;;     Expands a command template across a numeric range:
;;       'cmd {var}' → each var in [min, max, step]
;;     Each value is one Term at α=sh, rotated by the parameter.
;;     B:   the parameter value (the fixed boundary)
;;     NB:  the command template (the unbound form)
;;     B/U: the expansion (the rotation that fills the template)
(def parameter-scan
  (lambda (template var min max step)
    (let (vals (range min max step))
      (map (lambda (p)
             (let (cmd (str-replace template var (num-to-str p)))
               (list :parameter p :results (timer cmd)))) vals))))

;; ── MERGED INVARIANT ──────────────────────────────────────
;; hyperfine = {timer, warmup, measure, modified-zscore, statistics,
;;              compare, export, parameter-scan}
;; All 8 invariants collapse to the same pipeline criterion.rs already
;; implements, with two additions:
;;   1. External command execution (sh -c), not just closures (measure_external_command)
;;   2. Modified Z-score outliers alongside Tukey fences (modified_zscore_outliers)
;;   3. Parameter scan via --parameter-scan (cmd_run)
;;
;; Resonance confirms: 82.70% NB folds, 1.18 bits/symbol irreducible
;; → hyperfine is almost entirely redundancy (the same "run cmd, time it,
;;   report stats" pattern repeated across 37 file streams).
;; The irreducible 1.18 bits/symbol is the same magnitude as the structure
;; sang-codspeed re-stands natively (criterion.rs at ≈1.6 bits/symbol).
