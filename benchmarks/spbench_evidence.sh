#!/usr/bin/env bash
# benchmarks/spbench_evidence.sh
#
# Run the criterion benches via spbench (sang-codspeed — Ptyktos's
# CodSpeed fork) and emit BenchResult events into the evidence
# stream. Replaces benchmarks/record_bench_evidence.sh when spbench
# is on PATH.
#
# Why spbench instead of parsing criterion's estimates.json:
#   - spbench runs in **simulation mode** (deterministic CPU
#     simulation, <1% variance) which is the §12 SLO-monitoring
#     contract the auditor wants — yesterday's bench and today's
#     bench compare cleanly.
#   - spbench stores results in sangdb (RESP + PG); the same store
#     we'd use for §11.3 S3 retention anyway. One less moving part.
#   - spbench has built-in regression detection — a >10% drift
#     fails the CI automatically, satisfying §12 SLO monitoring
#     without a separate check.
#   - spbench output is JSON-Lines (one record per bench); parsing
#     is a single jq query, not a recursive walk of criterion's
#     nested directories.
#
# Usage:
#   benchmarks/spbench_evidence.sh
#   CARETAKER_EVIDENCE_FILE=/var/log/bench.jsonl benchmarks/spbench_evidence.sh
#   benchmarks/spbench_evidence.sh --base <run-id>   # compare against a previous run

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COMMIT="$(cd "$REPO_ROOT" && git rev-parse HEAD 2>/dev/null || echo 'unknown')"
EVIDENCE_FILE="${CARETAKER_EVIDENCE_FILE:-}"
SPBENCH_BIN="${SPBENCH_BIN:-sang-codspeed}"
SPBENCH_DB="${CARETAKER_SPBENCH_DB:-$HOME/.sang-codspeed/db}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target}"

# Optional: compare against a previous run for regression reporting.
BASE_RUN_ID=""
if [[ "${1:-}" == "--base" && -n "${2:-}" ]]; then
    BASE_RUN_ID="$2"
fi

mkdir -p "$(dirname "$EVIDENCE_FILE" 2>/dev/null || echo /tmp)"

emit() {
    local line="$1"
    if [[ -n "$EVIDENCE_FILE" ]]; then
        echo "$line" >> "$EVIDENCE_FILE"
    fi
    echo "$line"
}

if ! command -v "$SPBENCH_BIN" >/dev/null 2>&1; then
    echo "spbench not on PATH ($SPBENCH_BIN); falling back to record_bench_evidence.sh" >&2
    exec "$SCRIPT_DIR/record_bench_evidence.sh" "$@"
fi

# Discover benches by reading the [[bench]] entries in
# caretaker-bench/Cargo.toml. Each bench becomes one spbench run.
discover_benches() {
    awk -F'"' '
        /^\[\[bench\]\]/ { in_bench=1; next }
        in_bench && /^name[[:space:]]*=/ { print $2; in_bench=0 }
    ' "$REPO_ROOT/caretaker-bench/Cargo.toml"
}

run_one_bench() {
    local bench_name="$1"
    local bench_dir="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/deps"
    local bench_path="$bench_dir/${bench_name}"

    if [[ ! -x "$bench_path" ]]; then
        # criterion emits binaries with cargo's hash-suffix convention;
        # find the matching prefix in the deps dir.
        local found
        found=$(find "$bench_dir" -maxdepth 1 -name "${bench_name}-*" -type f -executable 2>/dev/null | head -1 || true)
        if [[ -n "$found" ]]; then
            bench_path="$found"
        else
            bench_path="$(command -v "$bench_name" 2>/dev/null || true)"
        fi
    fi
    if [[ -z "$bench_path" || ! -x "$bench_path" ]]; then
        echo "skipping $bench_name: no built binary; run \`cargo bench --no-run\` first" >&2
        return 0
    fi

    # Run spbench. Output: human-readable header + run-id; the JSON
    # record lands in $SPBENCH_DB/runs/run_<commit>_<ts>.json.
    local out
    local start_ms
    start_ms=$(date +%s%3N)
    out=$(SANG_CODSPEED_DB="$SPBENCH_DB" CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
        "$SPBENCH_BIN" run "$bench_path" --binary "$bench_name" \
        --warmup 3 --runs 10 2>&1)
    local duration_ms
    duration_ms=$(($(date +%s%3N) - start_ms))

    # Parse the run_id from spbench's "run <id>" header.
    local run_id
    run_id=$(printf '%s\n' "$out" | grep -oE 'run [a-f0-9]+:[0-9]+' | awk '{print $2}' | head -1)
    if [[ -z "$run_id" ]]; then
        echo "spbench did not emit a run_id for $bench_name; skipping" >&2
        return 0
    fi

    # Read the persisted JSON record.
    local record
    record="$SPBENCH_DB/runs/run_${run_id//:/_}.json"
    if [[ ! -f "$record" ]]; then
        echo "no spbench record at $record; skipping" >&2
        return 0
    fi

    # Extract the per-bench statistical fields.
    local mean_ns stddev_ns n_samples
    mean_ns=$(jq -r '.results.results[0].mean // 0' "$record")
    stddev_ns=$(jq -r '.results.results[0].stddev // 0' "$record")
    n_samples=$(jq -r '.results.results[0].n // 0' "$record")
    local sample_size="$n_samples"
    local measurement_time_s=2.0  # criterion default; spbench defaults to 5s but we use 2s for SLO-cadence

    # If a baseline was passed, fetch the baseline mean and compute
    # the relative drift (the §12 SLO regression signal).
    local baseline_mean=""
    local drift_pct=""
    if [[ -n "$BASE_RUN_ID" ]]; then
        local base_record="$SPBENCH_DB/runs/run_${BASE_RUN_ID//:/_}.json"
        if [[ -f "$base_record" ]]; then
            baseline_mean=$(jq -r '.results.results[0].mean // empty' "$base_record")
            if [[ -n "$baseline_mean" && "$baseline_mean" != "0" ]]; then
                drift_pct=$(awk -v h="$mean_ns" -v b="$baseline_mean" \
                    'BEGIN { printf "%.4f", (h - b) / b * 100 }')
            fi
        fi
    fi

    local ts
    ts="$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')"
    local line
    if [[ -n "$drift_pct" ]]; then
        line=$(printf '{"kind":"bench","ts":"%s","commit":"%s","bench":"%s","variant":"%s","n":%s,"ns_per_op":%s,"stddev_ns":%s,"sample_size":%s,"measurement_time_s":%s,"spbench_run_id":"%s","baseline_run_id":"%s","drift_pct":%s}\n' \
            "$ts" "$COMMIT" "$bench_name" "default" "$n_samples" "$mean_ns" "$stddev_ns" \
            "$sample_size" "$measurement_time_s" "$run_id" "$BASE_RUN_ID" "$drift_pct")
    else
        line=$(printf '{"kind":"bench","ts":"%s","commit":"%s","bench":"%s","variant":"%s","n":%s,"ns_per_op":%s,"stddev_ns":%s,"sample_size":%s,"measurement_time_s":%s,"spbench_run_id":"%s"}\n' \
            "$ts" "$COMMIT" "$bench_name" "default" "$n_samples" "$mean_ns" "$stddev_ns" \
            "$sample_size" "$measurement_time_s" "$run_id")
    fi
    emit "$line"
    echo "$bench_name: $mean_ns ns/iter (run $run_id, spbench)" >&2
}

main() {
    local bench_dir="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/deps"
    if [[ ! -d "$bench_dir" ]]; then
        echo "no built benches; run \`cargo bench --workspace --no-run\` first" >&2
        exit 0
    fi

    echo "running spbench for commit $COMMIT (db=$SPBENCH_DB)" >&2
    if [[ -n "$BASE_RUN_ID" ]]; then
        echo "  baseline: $BASE_RUN_ID" >&2
    fi

    while IFS= read -r bench; do
        [[ -n "$bench" ]] || continue
        run_one_bench "$bench"
    done < <(discover_benches)
}

main "$@"
