;; sang-codspeed invariants — what the CodSpeed benchmarking ecosystem
;; collapses to under the Sanguine framework.
;;
;; Generated from sang clone of:
;;   - hyperfine      (94 files, 83% redundancy, 0.99 bits/symbol irreducible)
;;   - codspeed       (374 files, 86% redundancy, 0.75 bits/symbol irreducible)
;;   - 18 eBPF tools  (parca 79%, tracee 57%, kepler 53%, etc.)
;;
;; Each is the ONE Term at a different applicative:

;; 1. The benchmark runner → the K=4 evaluator (native compute)
;;    hyperfine, codspeed-runner are the same Term under the native applicative
(define-native-runner
  (lambda (command warmup runs)
    (seq
      (hyperfine --warmup warmup --runs runs command)
      (sang-sec-observe (pid-of command))
      (sang-db-store (metric-of command)))))

;; 2. Measurement → the syscall cut + eBPF OBSERVE face
;;    valgrind-codspeed → eBPF (parca/kepler/tracee) → sang sec observe
;;    samply-codspeed   → eBPF (kindling/deepflow) → sang sec observe
;;    instrument-hooks  → sang db at the syscall cut
(define-measurement
  (lambda (binary)
    (sang-sec-observe (get-pid binary))))

;; 3. Storage → HashTrinity at the persistence cut (sang db)
;;    All results (wall_time, instructions, cache_misses) → sangdb
(define-store
  (lambda (run)
    (sang-db-redis SET (run-key run) (json-of run))
    (sang-db-pg INSERT (run-sql run))))

;; 4. Query/Comparison → the data plane's SELECT·FOLD faces
;;    fetchLocalRun / compareRuns → sang data SELECT ... GROUP BY
(define-query
  (lambda (binary branch metric)
    (sang-data "SELECT time, value FROM runs
                WHERE binary = ? AND branch = ?
                ORDER BY time DESC LIMIT 100"
               binary branch metric)))

;; 5. Language-specific crates → the encoding face (fromTerm)
;;    codspeed-rust, pytest-codspeed, codspeed-node, codspeed-cpp:
;;    each is fromTerm at α=language, the benchmark structure is invariant
(define-language-binding
  (lambda (lang benchmark)
    (fromTerm benchmark lang)))

;; 6. CI/GitHub Actions → sang serve --app
;;    The runner posts results to the app endpoint; Bridge generates the YAML
(define-ci (lambda ()
  (sang-serve--app 8080)))

;; 7. TEST TYPES → deterministic exploration of a nondeterminism space
;;    CI is not only benchmarks — it is tests. A "test type" is the SAME
;;    operation as the SAT collapse (Axiom V): inject a flaw (one schedule)
;;    into a balanced nondeterministic singularity and let it collapse to
;;    the violating schedule, or prove none exists.
;;
;;    x = B/U here:  B (boundary) = the invariant/assertion the code must hold
;;                   U (drag)     = the schedule space to explore
;;                   collapse     = the violating schedule, or ∅
;;
;;    turmoil (tokio-rs) — U = the NETWORK-fault / timing schedule space
;;      deterministic distributed-systems simulation: partitions, latency,
;;      clock control, one seed → one replay. Generated from sang adapt of
;;      crates/turmoil/src: 19 streams · 200,966 symbols · alphabet 109
;;      → 1.26 bits/symbol irreducible, NB folds 81.28% (lossless 57.30%).
;;    loom (tokio-rs) — U = the thread-INTERLEAVING space
;;      a concurrency model checker: exhaustively permutes atomic/memory
;;      orderings under the C11 model. Generated from sang adapt of src:
;;      46 streams · 264,599 symbols · alphabet 99
;;      → 1.31 bits/symbol irreducible, NB folds 80.10% (lossless 59.86%).
;;
;;    Both are ONE schedule-explorer, α = the schedule generator (network
;;    vs interleaving). The runner is the same run → observe → store pipeline;
;;    the verdict is deterministic (pass/fail + the schedule), stored in sang db.
(define-schedule-test
  (lambda (space assertion)          ;; space = U (schedules), assertion = B
    (collapse (inject-flaw space) assertion)))   ;; Axiom V, per schedule
(define-test-type
  (lambda (alpha command)            ;; alpha ∈ {loom, turmoil, unit}
    (seq (run-under alpha command)   ;; loom: --cfg loom · turmoil: seeded sim
         (sang-db-store (verdict-of command)))))

;; The merged invariant:
;;   CodSpeed = run → measure → store → query → visualize
;;   + tests   = explore(schedule space) → verdict → store   (turmoil · loom)
;;   sanged as: hyperfine | sang sec observe | sang db | sang data | Grafana
;;   no managed SaaS, no Temporal, no Valgrind, no per-language engine
;;   no separate model-checker / sim-testing service — one flaw-injection cut
