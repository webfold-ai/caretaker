#!/bin/sh
# Make the vendor directory the flake needs, on a host that can reach every Cargo.lock source (private git included).
# usage: vendor.sh <repo-root> <output-dir>        (download only: do not build where you vendor)
# Writes <output-dir>/.cargo-lock.sha256 = sha256 of <repo-root>/Cargo.lock, which flake.nix checks against the checkout it builds.
set -eu
ROOT=${1:?repo root}; OUT=${2:?output dir}
[ ! -e "$OUT" ] || { echo "refusing: $OUT exists" >&2; exit 2; }
cd "$ROOT"
CARGO_NET_GIT_FETCH_WITH_CLI=true cargo vendor --locked "$OUT" > "$OUT.config.toml"
sha256sum Cargo.lock | cut -d' ' -f1 > "$OUT/.cargo-lock.sha256"
echo "vendor directory: $OUT  (the source-replacement config cargo printed is in $OUT.config.toml; the flake generates its own from Cargo.lock)"
echo "Cargo.lock sha256: $(cat "$OUT/.cargo-lock.sha256")"
