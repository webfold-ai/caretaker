#!/usr/bin/env bash
# regen.sh - regenerate the Aeneas Lean extractions from crates/fleet-lease/src
#
# Tool versions (pinned in $HOME/aeneas/charon-pin):
#   Charon 0.1.273 (4bd5a29f6e97ce2201ed35251afe5716e53b0a3a)
#   Aeneas 44601605
#
# This script produces two independent extractions of the real crate:
#   1. Extracted.lean    (namespace extract_fold): `fold::apply` and every
#      type and helper it touches.
#   2. ExtractedLog.lean (namespace extract_log): `frame::recover` and
#      `frame::encode_frame`, the pure framing / torn-tail recovery core of
#      the file log (and the iotadb-log frame format of fleet-lease-store).
# Two crate names keep the two Lean files from defining the same names; no
# Lean module imports both.
#
# Extraction choices for (1) (see proofs/README.md for the full table):
#   * `--start-from extract_fold::fold::apply` walks the apply function and
#     pulls in every type and helper it touches, but nothing else.
#   * `--exclude extract_fold::file_log` blocks the test-only file log
#     (std::fs I/O; its recovery decision is `frame::recover`, extracted in (2)).
#   * `--exclude extract_fold::model_check` blocks the bounded model check
#     (uses `fn` pointer types and `break`-to-outer-`while`; Aeneas chokes
#     on both).
#   * `--exclude extract_fold::fold::replay{,_with_effects}` blocks the
#     generic `IntoIterator` replay helpers (Aeneas chokes on the generic
#     type-parameter substitution in the loop body).
#
# The .llbc files are NOT checked in (gitignored). The .lean files ARE checked in.
# Use `--check` to verify (a) both freshly-generated files match the checked-in
# ones, AND (b) the Lean build (the gate from regen.sh --check) succeeds.
# The `--check` mode is byte-for-byte for the extractions and exit-code-0 for the
# lake build; any change in source path, Aeneas version, or Aeneas build state
# fails the gate.

set -euo pipefail

# Resolve worktree root: this script is at <root>/crates/fleet-lease/proofs/regen.sh
SCRIPT_DIR="$(cd -- "$(dirname -- "$(readlink -f "$0")")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd)"
OUT_DIR="$ROOT/crates/fleet-lease/proofs/lean"
TMP="$ROOT/.proof-tmp/regen"
export CARGO_TARGET_DIR="$ROOT/.proof-tmp/target"

# Tool paths (overridable via env)
CHARON="${FLEET_LEASE_CHARON:-$HOME/aeneas/charon/bin/charon}"
AENEAS="${FLEET_LEASE_AENEAS:-$HOME/aeneas/bin/aeneas}"

MODE="${1:-write}"
if [[ "$MODE" != "write" && "$MODE" != "--check" ]]; then
    echo "usage: $0 [write|--check]" >&2
    exit 2
fi

if [[ ! -x "$CHARON" ]]; then
    echo "FATAL: charon not found at $CHARON" >&2
    exit 3
fi
if [[ ! -x "$AENEAS" ]]; then
    echo "FATAL: aeneas not found at $AENEAS" >&2
    exit 3
fi

# extract <Name> <crate-name> <charon selection args...>
# Writes $TMP/<Name>/out/<Name>.lean; in write mode copies it into lean/,
# in --check mode diffs it against the checked-in file.
extract() {
    local name="$1" crate="$2"
    shift 2
    local dir="$TMP/$name"
    mkdir -p "$dir/out"
    echo "== Charon: crates/fleet-lease/src/lib.rs -> $name.llbc =="
    "$CHARON" rustc --sysroot default --preset aeneas "$@" \
        --dest-file "$dir/$name.llbc" \
        -- --crate-type lib --crate-name "$crate" "$ROOT/crates/fleet-lease/src/lib.rs"
    echo "== Aeneas: $name.llbc -> $name.lean =="
    "$AENEAS" -backend lean -dest "$dir/out" -no-progress-bar "$dir/$name.llbc"
    local generated="$dir/out/$name.lean"
    if [[ ! -f "$generated" ]]; then
        echo "FATAL: aeneas produced no file at $generated" >&2
        exit 4
    fi
    if [[ "$MODE" == "--check" ]]; then
        if ! diff -u "$OUT_DIR/$name.lean" "$generated" > /dev/null; then
            diff -u "$OUT_DIR/$name.lean" "$generated" | head -60
            echo "FATAL: freshly generated $name.lean does not match checked-in" >&2
            exit 5
        fi
        echo "PASS: Aeneas extraction matches the checked-in $name.lean."
    else
        cp "$generated" "$OUT_DIR/$name.lean"
        echo "Wrote $OUT_DIR/$name.lean ($(wc -l < "$OUT_DIR/$name.lean") lines)."
    fi
}

extract Extracted extract_fold \
    --start-from 'extract_fold::fold::apply' \
    --exclude 'extract_fold::file_log' \
    --exclude 'extract_fold::model_check' \
    --exclude 'extract_fold::fold::replay' \
    --exclude 'extract_fold::fold::replay_with_effects'

extract ExtractedLog extract_log \
    --start-from 'extract_log::frame::recover' \
    --start-from 'extract_log::frame::encode_frame'

if [[ "$MODE" == "--check" ]]; then
    # Gate: lake build of the full Lean project (both extractions, VecMap,
    # Theorems, LogTheorems) against the prebuilt Aeneas + Mathlib library.
    # This runs on the build box via box-run (the local host has no Lean
    # toolchain and no disk for Mathlib). box-run mirrors a directory under
    # its basename, so the default is the worktree root (unique per
    # worktree); override with FLEET_LEASE_BOXRUN_DIR. Override the box-run
    # binary or the lake binary via the environment. The gate cannot be
    # skipped.
    BOXRUN="${FLEET_LEASE_BOXRUN:-box-run}"
    LAKE="${FLEET_LEASE_LAKE:-$HOME/.elan/bin/lake}"
    BOXDIR="${FLEET_LEASE_BOXRUN_DIR:-$ROOT}"
    if [[ ! -x "$BOXRUN" ]]; then
        echo "FATAL: box-run not found at $BOXRUN" >&2
        exit 6
    fi
    LEAN_REL="$(realpath --relative-to="$BOXDIR" "$OUT_DIR")"
    echo "== Lake build gate (all Lean modules, via box-run $(basename "$BOXDIR")) =="
    "$BOXRUN" "$BOXDIR" -- cd "$LEAN_REL" '&&' "$LAKE" build
    echo "PASS: lake build of the full Lean project succeeded."
fi
