#!/usr/bin/env bash
# scripts/assert_evidence_jsonl_valid.sh
#
# Rank-0 helper: assert that the evidence JSONL produced by
# `benchmarks/collect_evidence.sh` is parseable AND has every
# required schema field. Runs in <5s.
#
# Required by docs/COMPLIANCE.md §11.6 (rank-0 gate). The same
# parser is exercised in `caretaker-evidence/tests/integration.rs`
# (nightly); this script catches schema changes BEFORE the merge
# lands.

set -euo pipefail

FILE="${1:-evidence.jsonl}"
# The collector writes to stdout when CARETAKER_EVIDENCE_FILE is unset.
# Capture the collector's output explicitly so we can lint it.
if [[ ! -s "$FILE" ]]; then
    # Re-run the collector with a tempfile to capture output.
    TMP=$(mktemp)
    trap 'rm -f "$TMP"' EXIT
    ./benchmarks/collect_evidence.sh > "$TMP"
    if [[ ! -s "$TMP" ]]; then
        echo "FAIL: collector produced no JSONL output" >&2
        exit 2
    fi
    FILE="$TMP"
fi

# Each line MUST be valid JSON AND carry the canonical rank0_gate
# schema. We accept any of the ten kind values; the auditor's
# §10.5 query (`select(.kind=="rank0_gate")`) is what we care about.
HAS_RANK0_GATE=0
LINE_NO=0
while IFS= read -r line; do
    LINE_NO=$((LINE_NO+1))
    [[ -z "$line" ]] && continue
    if ! echo "$line" | jq -e . >/dev/null 2>&1; then
        echo "FAIL: line $LINE_NO is not valid JSON: $line" >&2
        exit 3
    fi
    KIND=$(echo "$line" | jq -r '.kind // empty')
    if [[ "$KIND" == "rank0_gate" ]]; then
        HAS_RANK0_GATE=1
        # Schema assertions for the §3.1 event shape.
        for k in ts commit gate result duration_ms runner; do
            if ! echo "$line" | jq -e ".${k} != null" >/dev/null; then
                echo "FAIL: line $LINE_NO missing required rank0_gate field '${k}': $line" >&2
                exit 4
            fi
        done
    fi
done <"$FILE"

if [[ "$HAS_RANK0_GATE" != "1" ]]; then
    echo "FAIL: collector emitted no rank0_gate events (auditor §10.5 finds nothing)" >&2
    exit 5
fi
echo "OK: $LINE_NO JSONL events; >=1 rank0_gate; all required fields present"
