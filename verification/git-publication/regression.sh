#!/usr/bin/env bash
# Reproducible host-side regression, using only local Git, test processes and fixtures.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export RUST_TEST_THREADS=1 MALLOC_ARENA_MAX=1 MALLOC_TRIM_THRESHOLD_=131072 RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
if [[ "$CARGO_TARGET_DIR" != /* ]]; then
    export CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR"
fi
bash verification/git-publication/build-iotadb.sh
export IOTADB_SERVER_BIN="$CARGO_TARGET_DIR/debug/iotadb-server"
export IOTADB_MINT_KEY_BIN="$CARGO_TARGET_DIR/debug/iotadb-mint-key"
test -x "$IOTADB_SERVER_BIN"
test -x "$IOTADB_MINT_KEY_BIN"
cargo test --locked -p caretaker-evidence -p caretaker-fleetsec -p caretaker-runner -p caretaker-forge-github
cargo test --locked -p caretaker-fleetsec --test auth -- --ignored
cargo test --locked -p caretaker-runner --test iotadb_auth -- --ignored
bash scripts/test-fleet-update-job.sh
bash scripts/test-fleet-release.sh
bash verification/git-publication/test.sh
