# caretaker-spbench

Benchmark runner and statistics. Merged into caretaker from `webfold-ai/spbench` with its history
(`git log --follow` reaches it).

```text
spbench run "./target/release/deps/bench_webhook-abc" --binary bench_webhook --warmup 3 --runs 10
spbench run "<cmd>" --base <run-id> --fail-on-regression       # exit 1 on a significant slowdown
spbench compare <base-run-id> <head-run-id>
spbench report --threshold-pct 10                              # latest vs previous run per binary
spbench test "cargo test" --type loom                          # records a pass/fail verdict
```

Runs are JSON files under `$SPBENCH_DB/runs` (default `~/.spbench/db`; `SANG_CODSPEED_DB` still works).
`benchmarks/spbench_evidence.sh` reads that layout.

In code, the tiny-bench workflow:

```rust
let outcome = caretaker_spbench::tinybench::Bench::new("parse_manifest").run(|| parse());
assert!(!outcome.regressed(), "{}", outcome.report);
```

The baseline for each id is kept under `target/caretaker-bench` (`CARETAKER_BENCH_DIR` overrides). A run that regressed
does not replace the baseline, so it keeps being reported until it is fixed or `Bench::accept`ed.

`spec/` holds the invariant files the statistics engine was written against, `lanes/webfold-structured` the
structured-conversion lane, `skills/` the two CodSpeed agent skills. The web GUI design is `docs/spbench-web-gui-spec.md`.
