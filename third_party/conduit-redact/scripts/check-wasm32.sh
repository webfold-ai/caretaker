#!/bin/sh
# The wasm32 gate for conduit-redact. Run it on a build host with the target and
# node - never on a workstation:
#
#   rustup target add wasm32-unknown-unknown   # once
#   conduit/redact/scripts/check-wasm32.sh
#
# CARGO_TARGET_DIR is honoured (one target dir per seat); the binding and its
# probe build under it too.
#
# Why a gate and not just a build: `SystemTime::now()` COMPILES on
# wasm32-unknown-unknown and panics at run time ("time not implemented on this
# platform"), so `cargo check` alone cannot see a clock read creep back into the
# wasm path. The gate therefore
#   1. checks the crate for the target (--locked) and builds the rlib a binding
#      links,
#   2. builds the reference binding (`../wasm`, the contract README.md states)
#      with the binding's own release profile, and
#   3. runs caretaker's whole fixture - bare and prefixed - and the credential
#      controls through that binding in node: no trap, 400 of 400 ids kept,
#      every credential redacted.
# Step 3 is what was red before the clock became a parameter (Orca item 635
# follow-up): the binding trapped with `unreachable` on the first bare ULID and,
# independently, on the first prefixed one. It exits non-zero on a trap; it
# never skips silently - no node is a failure too, with the reason.
#
# The crate ships no Cargo.lock (the repo ignores dependency lockfiles), and
# `--locked` refuses to create one, so the gate generates the lockfile where it
# is missing and holds every step to it; see step 1.
set -eu

cd "$(dirname "$0")/.."
target=wasm32-unknown-unknown
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"

if ! rustup target list --installed | grep -qx "$target"; then
  echo "check-wasm32: the $target target is not installed (rustup target add $target)" >&2
  exit 2
fi
if ! command -v node >/dev/null 2>&1; then
  echo "check-wasm32: node is required - a clock read compiles on $target and only traps at run time, which is the regression this gate exists to catch" >&2
  exit 2
fi

echo "== check-wasm32 1/3: cargo check --locked --target $target, then the rlib a binding links"
# This crate ships no Cargo.lock - the repo ignores dependency lockfiles - and
# `--locked` refuses to create one ("cannot create the lock file ... because
# --locked was passed"). So the gate generates it where it is missing, prints
# that it did, and holds every step below to it. The file stays untracked.
for manifest in Cargo.toml wasm/Cargo.toml; do
  if [ ! -f "$(dirname "$manifest")/Cargo.lock" ]; then
    echo "check-wasm32: no lockfile beside $manifest - generating it; every step below runs --locked against it"
    cargo generate-lockfile --manifest-path "$manifest"
  fi
done
cargo check --locked --target "$target"
cargo build --locked --target "$target"

echo "== check-wasm32 2/3: the reference binding (wasm/), release, for $target"
cargo build --locked --target "$target" --release --manifest-path wasm/Cargo.toml

echo "== check-wasm32 3/3: the fixture and the credential controls through the binding, in node"
node scripts/wasm32-probe.js \
  "$CARGO_TARGET_DIR/$target/release/conduit_redact_wasm.wasm" \
  tests/fixtures/caretaker-ulids.txt
