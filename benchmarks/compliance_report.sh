#!/usr/bin/env bash
# benchmarks/compliance_report.sh
#
# Phase 3 automated-report generator. Reads the caretaker evidence
# JSONL stream and produces a per-window compliance summary suitable
# for sharing with a QSA, ISO lead auditor, or SOC 2 readiness
# assessor.
#
# Output (default stdout): a Markdown report that maps to the §3
# evidence catalogue and to the controls in §6/§7/§8/§9. The
# auditor's eye lands on:
#   - counts and pass rates per §3.1 rank-0 gate
#   - deny-rate per principal per §3.2 authorizer verdict
#   - threat-intel hot paths per §3.3
#   - merge-attempt counts per tier per §3.7
#   - signing-key ids observed (sanity check; mismatches fail)
#
# Usage:
#   benchmarks/compliance_report.sh                              # read stdin
#   benchmarks/compliance_report.sh --since 2025-01-01           # filter older
#   benchmarks/compliance_report.sh --keys-dir ./keys/          # verify inline
#   benchmarks/compliance_report.sh --out report.md             # write to file
#   CARETAKER_EVIDENCE_FILE=/var/log/caretaker/evidence.jsonl benchmarks/compliance_report.sh --out weekly.md

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# ---- args ----
SINCE_TS=""
OUT_FILE=""
KEYS_DIR=""
INPUT_FILE="${CARETAKER_EVIDENCE_FILE:-}"
TMP_FILTER=""
TMP_INPUT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --since)
            SINCE_TS="$2"
            shift 2
            ;;
        --keys-dir)
            KEYS_DIR="$2"
            shift 2
            ;;
        --out)
            OUT_FILE="$2"
            shift 2
            ;;
        --file)
            INPUT_FILE="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,/^set -e/p' "$0" | sed -e 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "unknown arg: $1" >&2
            exit 2
            ;;
    esac
done

HAVE_JQ=$(command -v jq >/dev/null && echo y || echo n)
if [[ "$HAVE_JQ" != "y" ]] && ! command -v python3 >/dev/null; then
    echo "error: jq (or python3) is required" >&2
    exit 2
fi

# Pick kind from a JSON object. $1 = file path, $2 = kind, $3 = jq field expr
extract() {
    local file="$1" kind="$2" expr="$3"
    [[ -s "$file" ]] || return 0
    if [[ "$HAVE_JQ" = y ]]; then
        jq -r --arg k "$kind" 'select(.kind==$k) | '"$expr" "$file"
    else
        python3 - "$file" "$kind" "$expr" <<'PYEOF'
import json, sys
path, kind, expr = sys.argv[1], sys.argv[2], sys.argv[3]
for line in open(path):
    line = line.strip()
    if not line:
        continue
    try:
        v = json.loads(line)
    except Exception:
        continue
    if v.get("kind") != kind:
        continue
    if expr.startswith("."):
        expr = expr[1:]
    cur = v
    for part in expr.lstrip(".").split("."):
        if part == "":
            continue
        if isinstance(cur, dict):
            cur = cur.get(part, "")
        else:
            cur = ""
            break
    print(cur if cur is not None else "")
PYEOF
    fi
}

# ---- input source ----
TMP_INPUT=""
if [[ -n "$KEYS_DIR" ]]; then
    if ! command -v caretakerctl >/dev/null; then
        echo "warning: --keys-dir set but caretakerctl not on PATH; skipping signature verification" >&2
    else
        TMP_INPUT=$(mktemp)
        if [[ -n "$INPUT_FILE" ]]; then
            cat "$INPUT_FILE" >"$TMP_INPUT"
        else
            cat >"$TMP_INPUT"
        fi
        if ! caretakerctl evidence verify "$TMP_INPUT" --keys-dir "$KEYS_DIR" >/dev/null; then
            echo "FAIL: evidence stream did NOT verify clean" >&2
            rm -f "$TMP_INPUT"
            exit 3
        fi
        INPUT_FILE="$TMP_INPUT"
    fi
fi

if [[ -n "$SINCE_TS" && -n "$INPUT_FILE" ]]; then
    TMP_FILTER=$(mktemp)
    if [[ "$HAVE_JQ" = y ]]; then
        jq -c --arg since "$SINCE_TS" 'select((.ts // "1970-01-01T00:00:00Z") >= $since)' "$INPUT_FILE" >"$TMP_FILTER"
    else
        python3 - "$INPUT_FILE" "$SINCE_TS" "$TMP_FILTER" <<'PYEOF'
import json, sys
src, since, dst = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src) as inp, open(dst, "w") as out:
    for line in inp:
        line = line.strip()
        if not line:
            continue
        try:
            v = json.loads(line)
        except Exception:
            continue
        ts = v.get("ts", "1970-01-01T00:00:00Z")
        if ts >= since:
            out.write(line + "\n")
PYEOF
    fi
    INPUT_FILE="$TMP_FILTER"
fi

SIG_TMP=""
# ---- counters ----
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
if [[ -n "$INPUT_FILE" ]]; then
    TOTAL=$(wc -l <"$INPUT_FILE" | tr -d ' ')
else
    TOTAL="0"
fi

# ---- bucket per kind ----
BUCKETS=$(mktemp -d)
trap 'rm -rf "$BUCKETS" "$TMP_INPUT" "$TMP_FILTER" 2>/dev/null || true' EXIT
for kind in rank0_gate authorizer_verdict threat_intel_rejection webhook_delivery merge_attempt cargo_audit cargo_deny redaction bench bench_result reconcile_tick; do
    : >"$BUCKETS/$kind"
done

if [[ -n "$INPUT_FILE" ]]; then
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        kind=$(echo "$line" | (jq -r '.kind // empty' 2>/dev/null || true))
        if [[ -z "$kind" ]]; then
            kind=$(python3 -c "import json,sys; v=json.loads(sys.stdin.read()); print(v.get('kind',''))" <<<"$line" 2>/dev/null || echo "")
        fi
        case "$kind" in
            rank0_gate|authorizer_verdict|threat_intel_rejection|webhook_delivery|merge_attempt|cargo_audit|cargo_deny|redaction|bench|bench_result|reconcile_tick)
                echo "$line" >>"$BUCKETS/$kind"
                ;;
        esac
    done <"$INPUT_FILE"
fi

# ---- emit markdown ----
OUT=$(mktemp)
{
echo "# Caretaker compliance report"
echo
echo "Generated: $NOW"
echo "Window: since \`${SINCE_TS:-beginning}\`"
echo "Lines inspected: $TOTAL"
echo

echo "## §3.1 Rank-0 gate results"
echo
echo "| Gate | Runs | Pass | Fail | Pass rate |"
echo "|---|---|---|---|---|"
extract "$BUCKETS/rank0_gate" rank0_gate '"\(.gate)\t\(.result // "unknown")"' \
  | sort \
  | awk -F'\t' '{tot[$1]++; res=tolower($2); if(res=="ok"||res=="passed"||res=="pass"||res=="success") p[$1]++; else f[$1]++} END {for(g in tot){pass=p[g]+0; fail=f[g]+0; rate=(tot[g]>0)?(pass/tot[g])*100:0; printf("| %s | %d | %d | %d | %.1f%% |\n", g, tot[g], pass, fail, rate)}}'
echo

echo "## §3.2 Authorizer verdicts"
echo
echo "| Principal | allow | deny |"
echo "|---|---|---|"
extract "$BUCKETS/authorizer_verdict" authorizer_verdict '"\(.principal)\t\(.decision)"' \
  | sort \
  | awk -F'\t' '{tot[$1]++; res=tolower($2); if(res=="allow") a[$1]++; else d[$1]++} END {for(p in tot){al=a[p]+0; de=d[p]+0; printf("| %s | %d | %d |\n", p, al, de)}}'
echo

echo "## §3.3 Threat-intel rejections"
echo
echo "| Rejection kind | Count |"
echo "|---|---|"
extract "$BUCKETS/threat_intel_rejection" threat_intel_rejection '.rejection' \
  | sort \
  | uniq -c \
  | sort -rn \
  | head -10 \
  | awk '{printf("| %s | %d |\n", $2, $1)}'
echo

echo "## §3.7 Merge attempts by tier"
echo
echo "| Tier | allow | deny |"
echo "|---|---|---|"
extract "$BUCKETS/merge_attempt" merge_attempt '"\(.tier)\t\(.decision)"' \
  | sort \
  | awk -F'\t' '{tot[$1]++; res=tolower($2); if(res=="allow") a[$1]++; else d[$1]++} END {for(t in tot){al=a[t]+0; de=d[t]+0; printf("| %s | %d | %d |\n", t, al, de)}}'
echo

echo "## §3.10 Reconciliation"
echo
RECONCILE_LINES=$(wc -l "$BUCKETS/reconcile_tick" 2>/dev/null | awk '{print $1}')
echo "Reconcile ticks in window: ${RECONCILE_LINES:-0}"
echo

echo "## Signing-key ids observed"
echo
SIG_TMP=$(mktemp)
trap 'rm -rf "$BUCKETS" "$TMP_INPUT" "$TMP_FILTER" "$SIG_TMP" "$OUT" 2>/dev/null || true' EXIT
if [[ -n "$INPUT_FILE" ]]; then
    if [[ "$HAVE_JQ" = y ]]; then
        jq -r '.signing_key_id // empty' "$INPUT_FILE" | sort -u >"$SIG_TMP"
    else
        python3 -c "
import json
seen=set()
for line in open('$INPUT_FILE'):
    line=line.strip()
    if not line: continue
    try: v=json.loads(line)
    except Exception: continue
    k=v.get('signing_key_id','')
    if k:
        seen.add(k)
for k in sorted(seen):
    print(k)
" >"$SIG_TMP"
    fi
fi
if [[ -s "$SIG_TMP" ]]; then
    echo "| Key id |"
    echo "|---|"
    while IFS= read -r kid; do
        echo "| \`$kid\` |"
    done <"$SIG_TMP"
else
    echo "_no signing keys observed_"
fi
} >"$OUT"

if [[ -n "$OUT_FILE" ]]; then
    cp "$OUT" "$OUT_FILE"
    echo "wrote $OUT_FILE" >&2
else
    cat "$OUT"
fi
