#!/usr/bin/env bash
# benchmarks/spbench_slo_gate.sh
#
# SLO gate: parse the BenchResult events emitted by
# spbench_evidence.sh (already in the JSONL stream) and check
# each bench's mean against a baseline.
#
# This is the §12 "a regression above the SLO triggers an
# investigation" requirement, automated. The auditor's evidence
# trail shows: every PR was checked against the SLO drift
# threshold; a regression fails the merge.
#
# Inputs (env vars):
#   CARETAKER_EVIDENCE_FILE   the JSONL stream carrying BenchResult events
#   CARETAKER_BASELINE_FILE   a previous run's BenchResult stream to compare against
#   CARETAKER_SLO_DRIFT_PCT   max allowed drift % (default: 10.0)
#
# Outputs:
#   - prints PASS / FAIL to stdout
#   - emits a Rank0GateResult with gate=spbench-slo to the
#     evidence stream on both PASS and FAIL paths
#   - exits 1 on regression, 0 otherwise

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
EVIDENCE_FILE="${CARETAKER_EVIDENCE_FILE:-}"
BASELINE_FILE="${CARETAKER_BASELINE_FILE:-}"
DRIFT_THRESHOLD_PCT="${CARETAKER_SLO_DRIFT_PCT:-10.0}"

if [[ -z "$EVIDENCE_FILE" ]]; then
    echo "SLO gate: CARETAKER_EVIDENCE_FILE not set; skipping (the bench results aren't being captured)" >&2
    exit 0
fi
if [[ -z "$BASELINE_FILE" || ! -f "$BASELINE_FILE" ]]; then
    echo "SLO gate: CARETAKER_BASELINE_FILE not set or missing; skipping (no baseline to compare against)" >&2
    exit 0
fi

# Build a baseline map from the baseline file: bench_name -> ns_per_op, stddev_ns, sample_size
declare -A baseline_means
declare -A baseline_stddevs
declare -A baseline_ns
while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    bench=$(printf '%s' "$line" | jq -r 'select(.kind=="bench") | .bench' 2>/dev/null)
    mean=$(printf '%s' "$line" | jq -r 'select(.kind=="bench") | .ns_per_op' 2>/dev/null)
    stddev=$(printf '%s' "$line" | jq -r 'select(.kind=="bench") | .stddev_ns // empty' 2>/dev/null)
    n=$(printf '%s' "$line" | jq -r 'select(.kind=="bench") | .sample_size // .n // empty' 2>/dev/null)
    if [[ -n "$bench" && "$bench" != "null" && -n "$mean" && "$mean" != "null" ]]; then
        baseline_means[$bench]="$mean"
        [[ -n "$stddev" ]] && baseline_stddevs[$bench]="$stddev"
        [[ -n "$n" ]] && baseline_ns[$bench]="$n"
    fi
done < "$BASELINE_FILE"

if [[ ${#baseline_means[@]} -eq 0 ]]; then
    echo "SLO gate: no bench results in baseline $BASELINE_FILE; skipping" >&2
    exit 0
fi

# Walk the current evidence file's bench events, comparing each
# against the baseline.
regressions=0
total=0
declare -a failing_bench
while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    kind=$(printf '%s' "$line" | jq -r '.kind' 2>/dev/null)
    [[ "$kind" == "bench" ]] || continue

    bench=$(printf '%s' "$line" | jq -r '.bench' 2>/dev/null)
    mean=$(printf '%s' "$line" | jq -r '.ns_per_op' 2>/dev/null)
    stddev=$(printf '%s' "$line" | jq -r '.stddev_ns // empty' 2>/dev/null)
    sample_n=$(printf '%s' "$line" | jq -r '.sample_size // .n // empty' 2>/dev/null)

    base=${baseline_means[$bench]:-}
    base_stddev=${baseline_stddevs[$bench]:-}
    base_n=${baseline_ns[$bench]:-}

    if [[ -z "$base" ]]; then
        # No baseline for this bench — skip (new bench).
        continue
    fi
    if [[ "$base" == "0" ]]; then
        continue
    fi
    total=$((total + 1))

    # Check if statfold's slo_gate binary is available for Welch t-test gating
    SLO_GATE_BIN="/home/ctown/.cache/cargo-target/release/slo_gate"
    use_statfold=0
    if [[ -x "$SLO_GATE_BIN" && -n "$stddev" && -n "$base_stddev" && -n "$sample_n" && -n "$base_n" && "$sample_n" -ge 2 && "$base_n" -ge 2 ]]; then
        base_var=$(awk -v s="$base_stddev" 'BEGIN { printf "%.6f", s * s }')
        curr_var=$(awk -v s="$stddev" 'BEGIN { printf "%.6f", s * s }')
        if "$SLO_GATE_BIN" "$base" "$base_var" "$base_n" "$mean" "$curr_var" "$sample_n" "$DRIFT_THRESHOLD_PCT" 0.99 >/dev/null 2>&1; then
            use_statfold=1
        else
            use_statfold=2 # Regressed by statistical test
        fi
    fi

    drift=$(awk -v h="$mean" -v b="$base" 'BEGIN { printf "%.4f", (h - b) / b * 100 }')
    abs_drift=$(awk -v d="$drift" 'BEGIN { d += 0; if (d < 0) d = -d; printf "%.4f", d }')

    if [[ $use_statfold -eq 2 ]] || { [[ $use_statfold -eq 0 ]] && (( $(awk -v d="$abs_drift" -v t="$DRIFT_THRESHOLD_PCT" 'BEGIN { print (d > t) }') )); }; then
        regressions=$((regressions + 1))
        failing_bench+=("$bench: $mean vs $base ($drift%${use_statfold:+, statfold welch_t rejected})")
        echo "REGRESSION: $bench: $mean ns/iter vs baseline $base ns/iter ($drift%)" >&2
    fi
done < "$EVIDENCE_FILE"

# Emit a Rank0GateResult recording the SLO gate's verdict.
ts="$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')"
commit="$(cd "$REPO_ROOT" && git rev-parse HEAD 2>/dev/null || echo unknown)"
if [[ $regressions -gt 0 ]]; then
    result="failed"
    printf '{"kind":"rank0_gate","ts":"%s","commit":"%s","gate":"spbench-slo","result":"%s","duration_ms":0,"runner":"ci","regressions":%s,"total":%s,"threshold_pct":%s}\n' \
        "$ts" "$commit" "$result" "$regressions" "$total" "$DRIFT_THRESHOLD_PCT" >> "$EVIDENCE_FILE"
    echo "FAIL: $regressions of $total bench(es) regressed above ±${DRIFT_THRESHOLD_PCT}%" >&2
    printf '%s\n' "${failing_bench[@]}" >&2
    exit 1
fi

result="ok"
printf '{"kind":"rank0_gate","ts":"%s","commit":"%s","gate":"spbench-slo","result":"%s","duration_ms":0,"runner":"ci","regressions":0,"total":%s,"threshold_pct":%s}\n' \
    "$ts" "$commit" "$result" "$total" "$DRIFT_THRESHOLD_PCT" >> "$EVIDENCE_FILE"
echo "PASS: $total bench(es) within ±${DRIFT_THRESHOLD_PCT}% of baseline" >&2
exit 0
