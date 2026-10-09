#!/usr/bin/env bash
# benchmarks/forgemark_evidence.sh
#
# Run the external forge-transport benchmark
# (https://github.com/entireio/forgemark) and/or project its result
# documents onto `forge_bench` evidence events — §3.13 of
# docs/COMPLIANCE.md.
#
# forgemark measures the forge underneath caretaker; caretaker-bench
# measures caretaker. A forge rated at 10k push/s and a daemon that
# saturates at 9k is a daemon problem; both numbers at 10k means the
# forge is the floor. Both land in the same stream so the auditor can
# see both.
#
# Two modes:
#
#   --run [args...]   invoke forgemark, then ingest the doc it writes.
#                     Needs the binary (FORGEMARK_BIN, or `forgemark` on
#                     PATH) and a credential in FORGEMARK_TOKEN_FILE /
#                     $ACCESS_TOKEN. Every knob below is an env var; see
#                     forgemark's README "Key flags".
#   --ingest DOC...   project existing result documents onto events.
#                     No network, no credential, no cargo.
#
# Usage:
#   benchmarks/forgemark_evidence.sh --ingest results/forgemark-*.json
#   FM_REMOTE=https://github.com FM_REPOS=org/target \
#   FM_TOKEN_FILE=~/.forge-token benchmarks/forgemark_evidence.sh --run
#   CARETAKER_EVIDENCE_FILE=/var/log/bench.jsonl benchmarks/forgemark_evidence.sh --ingest doc.json
#
# Env vars (mirroring forgemark's own flags):
#
#   FM_REMOTE          base URL of the forge            (required for --run)
#   FM_REPOS           comma-separated repo paths, appended verbatim
#   FM_STRATEGY        branch | repo | clone | session   (default branch)
#   FM_CONCURRENCY     e.g. 1,4                          (default 1,4)
#   FM_DURATION        per-level measured window         (default 30s)
#   FM_WARMUP          per-level warm-up                 (default 5s)
#   FM_BRANCH_PREFIX   namespaces the branches it leaves behind
#   FM_TOKEN_FILE      file holding the credential; "-" reads stdin.
#                      Never passed on argv — forgemark takes the secret
#                      from the file or $ACCESS_TOKEN, never a flag.
#   FM_OUT             result doc path (--run only; default under
#                      $CARETAKER_FORGEMARK_RESULTS_DIR)
#   CARETAKER_FORGEMARK_RESULTS_DIR
#                      where --run writes its doc (default
#                      $REPO_ROOT/results)
#
# Only run this against infrastructure you own or are explicitly
# authorised to load-test — forgemark's own README says a tight push
# loop is abusive traffic to a host that has not agreed to it, and
# github.com's abuse detection throttles high-concurrency pushes.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COMMIT="$(cd "$REPO_ROOT" && git rev-parse HEAD 2>/dev/null || echo 'unknown')"
EVIDENCE_FILE="${CARETAKER_EVIDENCE_FILE:-}"
RESULTS_DIR="${CARETAKER_FORGEMARK_RESULTS_DIR:-$REPO_ROOT/results}"

FM_REMOTE="${FM_REMOTE:-}"
FM_REPOS="${FM_REPOS:-}"
FM_STRATEGY="${FM_STRATEGY:-branch}"
FM_CONCURRENCY="${FM_CONCURRENCY:-1,4}"
FM_DURATION="${FM_DURATION:-30s}"
FM_WARMUP="${FM_WARMUP:-5s}"
FM_BRANCH_PREFIX="${FM_BRANCH_PREFIX:-}"
FM_TOKEN_FILE="${FM_TOKEN_FILE:-}"
FM_OUT="${FM_OUT:-}"

emit() {
    local line="$1"
    if [[ -n "$EVIDENCE_FILE" ]]; then
        echo "$line" >> "$EVIDENCE_FILE"
    fi
    echo "$line"
}

log() { echo "forgemark-evidence: $*" >&2; }

# Run the external benchmark. Credentials are passed by file, never on
# argv, so they stay out of `ps` and shell history (forgemark README,
# "Usage").
run_forgemark() {
    local bin="${FORGEMARK_BIN:-}"
    if [[ -z "$bin" ]]; then
        if command -v forgemark >/dev/null 2>&1; then
            bin="$(command -v forgemark)"
        else
            log "no forgemark binary (set FORGEMARK_BIN or install github.com/entireio/forgemark); nothing to run"
            return 1
        fi
    fi
    if [[ -z "$FM_REMOTE" || -z "$FM_REPOS" ]]; then
        log "FM_REMOTE and FM_REPOS are required for --run"
        return 1
    fi

    local out="$FM_OUT"
    if [[ -z "$out" ]]; then
        out="$RESULTS_DIR/forgemark-$(date -u +'%Y%m%dT%H%M%SZ')-$$.json"
    fi
    mkdir -p "$(dirname "$out")"

    local args=(
        -remote "$FM_REMOTE"
        -repos "$FM_REPOS"
        -strategy "$FM_STRATEGY"
        -concurrency "$FM_CONCURRENCY"
        -duration "$FM_DURATION"
        -warmup "$FM_WARMUP"
        -out "$out"
    )
    [[ -n "$FM_BRANCH_PREFIX" ]] && args+=(-branch-prefix "$FM_BRANCH_PREFIX")
    [[ -n "$FM_TOKEN_FILE" ]] && args+=(-token-file "$FM_TOKEN_FILE")

    log "running $bin ${args[*]}"
    "$bin" "${args[@]}"
    log "wrote $out"
    printf '%s\n' "$out"
}

# Project one forgemark result document onto `forge_bench` events.
#
# Two shapes are accepted, per forgemark's internal/results/results.go:
#   format 1 (CLI)   — top-level `target` + `levels`
#   format 2 (serve) — `targets[]`, each with its own `levels`
#
# The script's projection mirrors caretaker-evidence's `forgemark`
# module field-for-field; a drift between them fails the
# `forgemark_evidence.rs` integration test, which parses this
# script's output back into the Rust event.
ingest() {
    local doc="$1"
    if [[ ! -f "$doc" ]]; then
        log "no such result document: $doc"
        return 1
    fi

    local ts
    ts="$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')"

    # Fail closed on a target that is not a bare origin. forgemark
    # authenticates out of band, so credentials in `target` mean the
    # document is hand-edited or tampered with; emitting it would put
    # a secret into the append-only audit stream.
    local bad_target
    bad_target="$(jq -r '
        if (.targets // [] | length) > 0
        then .targets[]?.name
        else .target // ""
        end' "$doc" | grep -Ev '^https?://[^@/?#[:space:]]+$' || true)"
    if [[ -n "$bad_target" ]]; then
        log "refusing: target is not a bare http(s) origin"
        return 1
    fi

    local run_id
    run_id="$(jq -r '.run_id // ""' "$doc")"
    if [[ -z "$run_id" ]]; then
        log "refusing: document has no run_id"
        return 1
    fi

    # `levels[]` entries of {target,label,level}.
    jq -c --arg ts "$ts" --arg commit "$COMMIT" --arg run_id "$run_id" '
      def levelview($t; $l): {
        target: $t,
        label: (if (($l.label // "") | length) > 0 then $l.label else null end),
        level: $l
      };
      (if (.targets // [] | length) > 0
       then .targets[]
       else {name: (.target // ""), label: "", levels: (.levels // [])} end)
      | . as $t
      | ($t.levels // [])[]
      | levelview($t.name; .)
    ' "$doc" | while IFS= read -r view; do
        local line
        line="$(jq -c --arg ts "$ts" --arg commit "$COMMIT" --arg run_id "$run_id" '
          {
            kind: "forge_bench",
            ts: $ts,
            commit: $commit,
            run_id: $run_id,
            strategy: (.level.strategy // ""),
            target: .target,
            target_label: .label,
            concurrency: .level.concurrency,
            repos: (.level.repos // 0),
            window_sec: (.level.window_sec // 0),
            ops_per_sec: (.level.ops_per_sec // 0),
            p50_ms: (.level.p50_ms // 0),
            p95_ms: (.level.p95_ms // 0),
            p99_ms: (.level.p99_ms // 0),
            max_ms: (.level.max_ms // 0),
            attempts: (.level.pushes // 0),
            ok: (.level.ok // 0),
            cas_failures: (.level.cas_failures // 0),
            errors: (.level.other_errors // 0),
            clone_ok: (.level.clone_ok // 0),
            clone_errors: (.level.clone_errors // 0),
            clone_p50_ms: (.level.clone_p50_ms // 0),
            clone_p95_ms: (.level.clone_p95_ms // 0),
            clone_p99_ms: (.level.clone_p99_ms // 0),
            commit_files: (.level.commit_files // ""),
            top_errors: [
              (.level.error_messages // [])
              | map(select((.message // "") | test("://[^@]*@") | not))
              | sort_by(-.count, .message)
              | .[0:5][]
              | {message: .message, count: .count}
            ]
          }' <<<"$view")"
        emit "$line"
    done
}

usage() {
    sed -n '2,60p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

main() {
    case "${1:---ingest}" in
        --run)
            shift
            local out
            if out="$(run_forgemark | tail -1)"; then
                ingest "$out"
            fi
            ;;
        --ingest)
            shift
            local n=0
            for doc in "$@"; do
                ingest "$doc"
                n=$((n + 1))
            done
            if [[ "$n" -eq 0 ]]; then
                # No explicit doc: project everything in the results dir.
                shopt -s nullglob
                local docs=("$RESULTS_DIR"/forgemark-*.json)
                shopt -u nullglob
                if [[ "${#docs[@]}" -eq 0 ]]; then
                    log "no forgemark-*.json in $RESULTS_DIR (run --run first)"
                    return 0
                fi
                ingest "${docs[@]}"
            fi
            ;;
        -h|--help|help)
            usage
            ;;
        *)
            log "unknown argument: $1"
            usage >&2
            return 2
            ;;
    esac
}

main "$@"