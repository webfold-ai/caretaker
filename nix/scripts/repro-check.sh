#!/usr/bin/env bash
# Reproducibility gate: build each installable, then build it AGAIN from scratch in a second
# sandbox and compare the result byte for byte with the first (`nix build --rebuild`).
# A mismatch is a hard failure: a non-reproducible artifact must never be signed, cached or
# published (docs/tas-nix-build.md, "Reproducibility gate").
#
#   scripts/repro-check.sh <installable> [<installable>...]
#
# Exit 0: every installable rebuilt to identical bytes. Exit 1: at least one differed (the
# store path of the second result is kept as <path>.check for diffoscope). Exit 2: usage/build error.
set -uo pipefail
[ "$#" -ge 1 ] || { echo "usage: repro-check.sh <installable>..." >&2; exit 2; }

rc=0
for target in "$@"; do
  if ! nix build --no-link "$target" 2>/dev/null; then
    echo "BUILD-FAILED  $target" >&2
    rc=2
    continue
  fi
  path="$(nix build --no-link --print-out-paths "$target" 2>/dev/null | head -n1)"
  if out="$(nix build --no-link --rebuild "$target" 2>&1)"; then
    echo "REPRODUCIBLE  $target  $path"
  else
    if grep -q "may not be deterministic" <<<"$out"; then
      echo "DIFFERS       $target  $path" >&2
      grep -E "differs|may not be deterministic" <<<"$out" >&2
      [ "$rc" -eq 2 ] || rc=1
    else
      echo "REBUILD-FAILED $target" >&2
      printf '%s\n' "$out" | tail -5 >&2
      rc=2
    fi
  fi
done
exit "$rc"
