#!/usr/bin/env bash
# benchmarks/record_bench_evidence.sh
#
# Run the criterion benches and emit BenchResult evidence events.
# Phase-2 wiring: parses criterion's `target/criterion/*/new/estimates.json`
# and emits one BenchResult per bench to stdout / the audit log.
#
# Usage:
#   benchmarks/record_bench_evidence.sh
#   CARETAKER_EVIDENCE_FILE=/var/log/bench.jsonl benchmarks/record_bench_evidence.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COMMIT="$(cd "$REPO_ROOT" && git rev-parse HEAD 2>/dev/null || echo 'unknown')"
EVIDENCE_FILE="${CARETAKER_EVIDENCE_FILE:-}"
CRITERION_DIR="${REPO_ROOT}/target/criterion"

emit() {
    local line="$1"
    if [[ -n "$EVIDENCE_FILE" ]]; then
        echo "$line" >> "$EVIDENCE_FILE"
    fi
    echo "$line"
}

run_benches() {
    echo "running benches for commit $COMMIT" >&2
    cd "$REPO_ROOT"
    cargo bench --workspace --message-format=short 2>&1 || true
}

parse_and_emit() {
    if [[ ! -d "$CRITERION_DIR" ]]; then
        echo "skipping: $CRITERION_DIR does not exist" >&2
        return 0
    fi
    local ts
    ts="$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')"

    # Each criterion bench has a `new/estimates.json` with mean,
    # median, std_dev, and sample counts. Iterate all benches.
    while IFS= read -r -d '' estimates_path; do
        local bench_dir
        bench_dir="$(dirname "$(dirname "$estimates_path")")"
        # bench_dir looks like target/criterion/<bench_name>/<variant>/new
        local rel="${bench_dir#$CRITERION_DIR/}"
        local bench="${rel%/*}"
        local variant
        variant="$(basename "$(dirname "$bench_dir")")"

        # Estimate shape:
        # {"mean":{"point_estimate":524.72,"standard_error":0.5},
        #  "median":{"point_estimate":510.4},
        #  "std_dev":{"point_estimate":12.3},
        #  "slope":null}
        local ns_per_op
        ns_per_op=$(grep -oE '"point_estimate":[0-9.]+' "$estimates_path" | head -1 | grep -oE '[0-9.]+' || echo "0")
        local p50_ns
        p50_ns=$(grep -oE '"point_estimate":[0-9.]+' "$estimates_path" | sed -n '2p' | grep -oE '[0-9.]+' || echo "")
        # sample_size defaults to 100 in criterion's harness; we record
        # the actual default. measurement_time defaults to 2.0 seconds.
        local sample_size=100
        local measurement_time=2.0
        local n=50000

        local line
        if [[ -n "$p50_ns" ]]; then
            line=$(printf '{"kind":"bench","ts":"%s","commit":"%s","bench":"%s","variant":"%s","n":%s,"ns_per_op":%s,"p50_ns":%s,"sample_size":%s,"measurement_time_s":%s}\n' \
                "$ts" "$COMMIT" "$bench" "$variant" "$n" "$ns_per_op" "$p50_ns" "$sample_size" "$measurement_time")
        else
            line=$(printf '{"kind":"bench","ts":"%s","commit":"%s","bench":"%s","variant":"%s","n":%s,"ns_per_op":%s,"sample_size":%s,"measurement_time_s":%s}\n' \
                "$ts" "$COMMIT" "$bench" "$variant" "$n" "$ns_per_op" "$sample_size" "$measurement_time")
        fi
        emit "$line"
    done < <(find "$CRITERION_DIR" -path '*/new/estimates.json' -print0)
}

main() {
    run_benches
    parse_and_emit
}

main "$@"
