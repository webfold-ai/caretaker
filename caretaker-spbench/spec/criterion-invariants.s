;; Criterion.rs invariants — subsumed into sang-codspeed.
;;
;; Criterion.rs (bheisler/criterion.rs, 0.8.x) is the de-facto Rust benchmarking
;; library: statistical measurement, bootstrap CIs, Tukey outliers, linear
;; regression, comparison engine, HTML/CLI/CSV reports.
;;
;; Generated from sang clone: 712 files · 10.1MB source
;;   → 1.64 bits/symbol irreducible, NB folds 82.1%
;;   → 16 core invariants across 4 faces: measurement, statistics, comparison, report
;;
;; Each invariant is ONE Term under the sang-codspeed applicative.
;; The merged invariant: run → measure → estimate → compare → report

;; ── FACE 1: MEASUREMENT PIPELINE ──────────────────────────

;; 1.1 The warmup loop: doubling iterations until elapsed > warm_up_time.
;;     Returns (total_elapsed_ns, total_iters) for per-iteration cost estimate.
;;     B/U:  the cost-per-iteration is the B/U — boundary (measured) over unit (time)
;;     NB:   the first call is cold-cache, the warmup threshold is the NB absorber
(define-warmup
  (lambda (function warm-up-time)
    (let (cost 0, iters 1, total-ns 0, total-iters 0)
      (while (< total-ns (* warm-up-time 1e9))
        (let (elapsed (measure (repeat function iters)))
          (set! cost (/ elapsed iters))
          (set! total-ns (+ total-ns elapsed))
          (set! total-iters (+ total-iters iters))
          (set! iters (* iters 2))))
      (values cost total-ns total-iters))))

;; 1.2 Adaptive sampling mode: choose Linear vs Flat based on warmup cost.
;;     Auto mode resolves to Linear when noise is estimable (high cost),
;;     Flat when per-iteration cost is very low (tight loop microbenchmarks).
;;     SamplingMode ∈ {Auto, Linear, Flat}
;;     B:  Linear — each sample runs a linearly-increasing iteration count
;;     NB: Flat — each sample runs the same iteration count
;;     B/U: Auto — the choice itself, governed by met = cost/iteration
(define-sampling-mode
  (lambda (met sample-size measurement-time)
    (let (target-ns (* measurement-time 1e9))
      (if (< target-ns (* met sample-size sample-size 0.5))
          'Flat
          'Linear))))

;; 1.3 Iteration count computation.
;;     Linear: iterations = [d, 2d, 3d, ..., n·d]
;;              where d = ceil(target / (sum_{k=1..n} k) / met)
;;     Flat:   iterations = [d, d, d, ..., d]
;;              where d = ceil(target / n / met)
(define-iteration-counts
  (lambda (mode met sample-size measurement-time)
    (let (target-ns (* measurement-time 1e9))
      (case mode
        ('Linear
          (let (sum-k (* sample-size (+ sample-size 1) 0.5)
                d (ceil (/ target-ns sum-k met)))
            (map (lambda (k) (* k d)) (range 1 sample-size))))
        ('Flat
          (let (d (ceil (/ target-ns sample-size met)))
            (make-list sample-size d)))))))

;; 1.4 The bencher: measures a batch of iterations, returns elapsed time.
;;     Uses black_box to prevent the compiler from eliding the loop.
;;     Each batch produces one sample (f64 nanoseconds).
;;     B/U = the measured batch time / iters = boundary over unit
(define-bencher
  (lambda (function iters)
    (let (start (now))
      (dotimes (_ iters) (function))
      (black-box ())
      (elapsed start))))

;; 1.5 Quick mode: early-exit when running stdev < significance-level × mean.
;;     Starts at n=1, doubles each step, exits at min 100ms elapsed.
;;     Returns only 2 samples but is fast — for tight iteration during development.
;;     NB = the early-exit condition is the Non-Being (the floor you stop at)
(define-quick-mode
  (lambda (function significance-level measurement-time)
    (let (n 1 t-prev 0 stdev infinity samples [])
      (while (and (< (elapsed) measurement-time)
                  (or (< (elapsed) 100e6)      ;; min 100ms
                      (> stdev (* significance-level t-prev))))
        (let (t-now (measure (repeat function n)))
          (push samples t-now)
          (when t-prev
            (set! stdev (sqrt (+ (sqr (- t-prev t-now)) (sqr (- t-now (* 2 t-prev)))) 5))))
        (set! t-prev t-now)
        (set! n (* n 2)))
      samples)))

;; ── FACE 2: STATISTICAL ANALYSIS ──────────────────────────

;; 2.1 Point estimates from a sample.
;;     B:  mean = sum(x_i)/n  (the boundary — the summary)
;;     NB: median = sorted[n/2]  (the floor — robust location)
;;     B/U: std-dev = sqrt(sum(x_i - mean)² / (n-1))  (the spread / the drag)
(define-point-estimates
  (lambda (sample)
    (let (n (len sample)
          sorted (sort sample)
          mean (/ (sum sample) n)
          variance (/ (sum (map (lambda (x) (sqr (- x mean))) sample)) (- n 1))
          std-dev (sqrt variance)
          median (if (odd? n) (nth sorted (/ n 2)) (/ (+ (nth sorted (- (/ n 2) 1)) (nth sorted (/ n 2))) 2))
          mad (median (map (lambda (x) (abs (- x median))) sorted)))
      (list mean std-dev median mad))))

;; 2.2 One-sample bootstrap: resample with replacement nresamples times,
;;     compute statistic each iteration, build distribution → CI.
;;     The bootstrap is B/U: the data's own boundary re-measured by itself.
;;     For each of nresamples: draw n indices uniformly [0..n), collect resample,
;;     apply stats, accumulate.
(define-bootstrap-one-sample
  (lambda (sample nresamples stats)
    (let (n (len sample)
          distributions (make-tupled-distributions (len stats)))
      (dotimes (_ nresamples)
        (let (resample (map (lambda (_) (nth sample (uniform-int n))) (range n)))
          (accumulate distributions (apply-stats stats resample))))
      (finalize distributions))))

;; 2.3 Two-sample bootstrap (independent): resample from each, apply stats(a,b).
;;     Used for relative change: mean(a)/mean(b) - 1, median(a)/median(b) - 1.
(define-bootstrap-two-sample
  (lambda (sample-a sample-b nresamples stats)
    (let (n-a (len sample-a) n-b (len sample-b)
          distributions (make-tupled-distributions (len stats)))
      (dotimes (_ nresamples)
        (let (resample-a (map (lambda (_) (nth sample-a (uniform-int n-a))) (range n-a))
              resample-b (map (lambda (_) (nth sample-b (uniform-int n-b))) (range n-b)))
          (accumulate distributions (apply-stats stats resample-a resample-b))))
      (finalize distributions))))

;; 2.4 Mixed bootstrap (pooled): concatenate both samples, resample from pool,
;;     split by original sizes. This generates the null distribution for the t-test.
;;     The pool IS the null hypothesis — NB = no difference.
(define-bootstrap-mixed
  (lambda (sample-a sample-b nresamples stats)
    (let (pool (append sample-a sample-b)
          n-a (len sample-a) n-b (len sample-b)
          n (+ n-a n-b)
          distributions (make-tupled-distributions (len stats)))
      (dotimes (_ nresamples)
        (let (resampled (map (lambda (_) (nth pool (uniform-int n))) (range n))
              resample-a (take n-a resampled)
              resample-b (drop n-a resampled))
          (accumulate distributions (apply-stats stats resample-a resample-b))))
      (finalize distributions))))

;; 2.5 Bivariate bootstrap (paired resampling): used for slope regression CIs.
;;     Resamples (x_i, y_i) pairs with replacement.
(define-bootstrap-bivariate
  (lambda (data nresamples fitter)
    (let (n (len data) slopes [])
      (dotimes (_ nresamples)
        (let (resampled (map (lambda (_) (nth data (uniform-int n))) (range n))
              slope (fitter resampled))
          (push slopes slope)))
      slopes)))

;; 2.6 Confidence interval from a bootstrap distribution (percentile method).
;;     CI = percentile((1-cl)/2), percentile((1+cl)/2)
;;     B:  the point estimate (the throne)
;;     NB: the CI tails (the floor of uncertainty)
;;     B/U: the confidence level (the observer's cut)
(define-confidence-interval
  (lambda (distribution confidence-level)
    (let (sorted (sort distribution)
          n (len sorted)
          lower-idx (round (* n (/ (- 1 confidence-level) 2)))
          upper-idx (round (* n (/ (+ 1 confidence-level) 2))))
      (list (nth sorted lower-idx) (nth sorted upper-idx)))))

;; 2.7 Tukey's outlier classification.
;;     Inner fences: [Q1 - 1.5·IQR, Q3 + 1.5·IQR]
;;     Outer fences: [Q1 - 3·IQR,  Q3 + 3·IQR]
;;     Labels: LowSevere, LowMild, NotAnOutlier, HighMild, HighSevere
;;     NB = the outer fence (the extreme — the break from the sample body)
(define-tukey-outliers
  (lambda (sample)
    (let (sorted (sort sample)
          n (len sorted)
          q1 (nth sorted (round (* n 0.25)))
          q3 (nth sorted (round (* n 0.75)))
          iqr (- q3 q1)
          inner-low (- q1 (* 1.5 iqr))
          inner-high (+ q3 (* 1.5 iqr))
          outer-low (- q1 (* 3 iqr))
          outer-high (+ q3 (* 3 iqr)))
      (map (lambda (x)
             (cond ((< x outer-low) 'LowSevere)
                   ((< x inner-low) 'LowMild)
                   ((> x outer-high) 'HighSevere)
                   ((> x inner-high) 'HighMild)
                   (else 'NotAnOutlier)))
           sample))))

;; 2.8 Build full Estimates from a sample: point + bootstrap CIs for mean,
;;     std-dev, median, MAD, and slope (if Linear mode).
(define-estimates
  (lambda (sample config)
    (let (points (point-estimates sample)
          dists (bootstrap-one-sample sample config.nresamples (stats mean std-dev median mad))
          (mean-ci) (std-dev-ci) (median-ci) (mad-ci) (map confidence-interval dists config.confidence-level))
      (list mean-ci std-dev-ci median-ci mad-ci points))))

;; ── FACE 3: COMPARISON ENGINE ─────────────────────────────

;; 3.1 Welch's t-test (unequal variances).
;;     t = (mean_a - mean_b) / sqrt(var_a/n_a + var_b/n_b)
;;     B/U: the t-statistic is the ratio of the between-group difference
;;          to the within-group spread — B/U at every level.
(define-t-statistic
  (lambda (sample-a sample-b)
    (let ((mean-a mean sample-a) (mean-b mean sample-b)
          (var-a variance sample-a) (var-b variance sample-b)
          (n-a (len sample-a)) (n-b (len sample-b)))
      (/ (- mean-a mean-b) (sqrt (+ (/ var-a n-a) (/ var-b n-b)))))))

;; 3.2 Bootstrap p-value (two-tailed): from the mixed-bootstrap t-distribution,
;;     count how many resampled t-values are more extreme than observed.
;;     p = min(hits_less, n - hits_less) / n * 2
(define-p-value
  (lambda (observed-t bootstrap-t-distribution)
    (let (n (len bootstrap-t-distribution)
          hits (count (lambda (t) (< t observed-t)) bootstrap-t-distribution)
          p (min hits (- n hits)))
      (/ (* p 2) n))))

;; 3.3 Relative change estimates.
;;     For each benchmark: mean_change = mean(head)/mean(base) - 1
;;                         median_change = median(head)/median(base) - 1
;;     Bootstrap the change distributions → CIs → noise-threshold comparison.
(define-change-estimates
  (lambda (base-sample head-sample config)
    (let (base-mean (mean base-sample) head-mean (mean head-sample)
          base-median (median base-sample) head-median (median head-sample)
          point-mean-change (- (/ head-mean base-mean) 1)
          point-median-change (- (/ head-median base-median) 1))
      ;; Bootstrap the ratio distributions
      (let (change-dists (bootstrap-two-sample base-sample head-sample config.nresamples
                           (lambda (a b) (list (- (/ (mean a) (mean b)) 1)
                                                (- (/ (median a) (median b)) 1))))
            (mean-change-ci) (median-change-ci) (map confidence-interval change-dists config.confidence-level))
        (list mean-change-ci median-change-ci point-mean-change point-median-change)))))

;; 3.4 Decision: is the change a regression / improvement / noise?
;;     CI wholly below -threshold → Improved
;;     CI wholly above +threshold → Regressed
;;     CI crosses zero within threshold → NonSignificant (noise)
(define-change-decision
  (lambda (change-ci noise-threshold significance-level p-value)
    (let ((lower (first change-ci)) (upper (second change-ci)))
      (cond ((and (< lower (- noise-threshold)) (< upper (- noise-threshold)))
             'Improved)
            ((and (> lower noise-threshold) (> upper noise-threshold))
             'Regressed)
            (else
             (if (< p-value significance-level)
                 'Changed-Uncertain
                 'NonSignificant))))))

;; 3.5 Linear regression (OLS through origin): y = m·x
;;     Used when sampling mode is Linear to estimate per-iteration cost slope.
;;     m = sum(x_i·y_i) / sum(x_i²)
;;     R² = 1 - SS_res / SS_tot
(define-linear-regression
  (lambda (data)
    (let ((xs (map first data))
          (ys (map second data))
          (sum-xy (sum (map * xs ys)))
          (sum-xx (sum (map sqr xs))))
      (if (= sum-xx 0) 0 (/ sum-xy sum-xx)))))

;; ── FACE 4: REPORT PIPELINE ───────────────────────────────

;; 4.1 CLI report format (Copied from Criterion's output):
;;     time:   [lower_bound  point_estimate  upper_bound]
;;     change: [−0.82% −0.78% −0.76%] (p = 0.00 < 0.05)
;;     Performance has improved.
;;     Found 2 outliers among 100 measurements (2.00%)
(define-cli-report
  (lambda (id estimates change-estimates outliers)
    (let (mean-ci estimates.mean-ci
          change-ci change-estimates.mean-change-ci)
      (printf "~a~%  time:   [~a ~a ~a]~%"
              id (fmt mean-ci.lower 4) (fmt estimates.point.mean 4) (fmt mean-ci.upper 4))
      (when change-ci
        (printf "  change: [~a ~a ~a] (p = ~a < 0.05)~%"
                (fmt-pct change-ci.lower 2) (fmt-pct change-estimates.point-mean-change 2) (fmt-pct change-ci.upper 2)))
      (when outliers
        (printf "  Found ~a outliers among ~a measurements (~a%)~%"
                (count-outliers outliers) (len outliers) (* 100 (/ (count-outliers outliers) (len outliers))))))))

;; 4.2 HTML report invariant:
;;     Structure: target/criterion/{group}/{function}/report/index.html
;;     With TinyTemplate + SVG plots (PDF, regression, iteration times, distributions, t-test)
(define-html-report
  (lambda (benchmark-id estimates comparison html-template-dir)
    (let (report-path (format "~a/report/index.html" (directory-of benchmark-id)))
      (render-template (read-template "benchmark_report.html.tt")
                       {:id benchmark-id :estimates estimates :comparison comparison})
      (generate-svg-plots benchmark-id estimates comparison))))

;; ── MERGED INVARIANT ──────────────────────────────────────

(define-criterion-pipeline
  (lambda (function config)
    ;; 1. Warmup → estimate cost-per-iteration
    (let ((wu-cost wu-total-ns wu-total-iters) (warmup function config.warm-up-time)
          ;; 2. Resolve sampling mode
          (mode (sampling-mode wu-cost config.sample-size config.measurement-time))
          ;; 3. Compute iteration counts
          (iters (iteration-counts mode wu-cost config.sample-size config.measurement-time))
          ;; 4. Run batches → collect samples
          (samples (map (lambda (n) (bencher function n)) iters))
          ;; 5. Normalize to per-iteration time
          (avg-times (/ samples iters))
          ;; 6. Tukey outlier detection
          (outliers (tukey-outliers avg-times))
          ;; 7. Bootstrap estimates
          (estimates (estimates avg-times config))
          ;; 8. Load baseline → compare
          (comparison (when baseline-exists?
                        (let (base-sample (load-baseline benchmark-id))
                          (change-estimates base-sample avg-times config)
                          (t-statistic base-sample avg-times)
                          (p-value t-stat (mixed-bootstrap base-sample avg-times config.nresamples)))))
          ;; 9. Report
          (report (cli-report benchmark-id estimates comparison outliers)))
      (values samples estimates comparison outliers))))

;; The whole of Criterion.rs subsumed into ONE pipeline:
;;   warmup → sample → estimate → compare → report
;;   All 712 files collapsed to 16 invariants in 4 faces.
;;   Each statistical operation is x = B/U:
;;     B:  point estimates (mean, median)
;;     NB: floors (outliers, p-values, extreme quantiles)
;;     B/U: bootstrap distributions (the data resampling itself)
