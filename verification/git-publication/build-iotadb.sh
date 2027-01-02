#!/usr/bin/env bash
# Build isolated local auth fixtures without changing upstream profiles.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
db=$(cd "${IOTADB_ROOT:-$root/../iotadb}" && pwd)
rev=$(awk -F'#' '/^source = "git\+https:\/\/github.com\/webfold-ai\/iotadb\?/ {gsub(/"/,"",$2); print $2}' "$root/Cargo.lock" | sort -u)
if [[ ! "$rev" =~ ^[a-f0-9]{40}$ || $(git -C "$db" rev-parse HEAD) != "$rev" ]]; then
    echo "Set IOTADB_ROOT to the iotaDB checkout pinned by Caretaker." >&2
    exit 1
fi
git -C "$db" diff --quiet HEAD -- || { echo "iotaDB has tracked edits" >&2; exit 1; }
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
export RAYON_NUM_THREADS=1 MALLOC_ARENA_MAX=1 MALLOC_TRIM_THRESHOLD_=131072
cargo build --manifest-path "$db/Cargo.toml" --locked --offline -j 1 \
    --config 'profile.dev.package.iotadb.codegen-units=512' \
    --config 'profile.dev.package.iotadb-server.codegen-units=256' \
    -p iotadb-server --bin iotadb-server --bin iotadb-mint-key
