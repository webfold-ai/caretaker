#!/usr/bin/env bash
# Run with an adjacent Telos checkout or set TELOS_ROOT to its path.
set -euo pipefail
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
root=$(cd "$(dirname "$0")/../.." && pwd)
telos=$(cd "${TELOS_ROOT:-$root/../telos}" && pwd)
export NEXUS_ROOT
NEXUS_ROOT=$(cd "${NEXUS_ROOT:-$root/../nexus}" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/Cargo.toml" <<EOF
[package]
name="publication-contract"
version="0.1.0"
edition="2021"
[dependencies]
anyhow="1"
serde={version="1",features=["derive"]}
serde_json="1"
blake3="1.5"
caretaker-evidence={path="$root/caretaker-evidence"}
telos-receipt={path="$telos/telos-receipt"}
[[test]]
name="guard"
path="$root/caretaker-fleetsec/src/bin/fleet-commit-guard.rs"
[[test]]
name="profile"
path="$root/verification/git-publication/profile.rs"
EOF
cp "$root/Cargo.lock" "$tmp/Cargo.lock"
cargo test --manifest-path "$tmp/Cargo.toml" --test profile --test guard
