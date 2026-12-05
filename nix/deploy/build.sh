#!/bin/sh
# Build a package from this flake and print a build receipt.
# usage: FREIGHTER_VENDOR_DIR=<dir made by vendor.sh> [FREIGHTER_NIX_WRAPPER=nix] [FREIGHTER_RECEIPT=<file>] [FLAKE_REF=<ref>] build.sh [freighter|freighter-proof]
# FREIGHTER_NIX_WRAPPER is the command that takes the arguments of `nix` (default `nix`; a queueing wrapper on a shared build host).
# FLAKE_REF overrides the flake reference (default: this checkout via git+file with ?dir=nix/deploy; e.g. tarball+file://...?dir=nix/deploy
# on a host without git).
set -eu
: "${FREIGHTER_VENDOR_DIR:?set FREIGHTER_VENDOR_DIR to the directory made by vendor.sh}"
NIX=${FREIGHTER_NIX_WRAPPER:-nix}
PKG=${1:-freighter}
HERE=$(cd "$(dirname "$0")" && pwd)
REF=${FLAKE_REF:-"git+file://$(git -C "$HERE" rev-parse --show-toplevel)?dir=nix/deploy"}
RECEIPT=${FREIGHTER_RECEIPT:-/dev/stdout}
VENDOR_NAR=$($NIX hash path "$FREIGHTER_VENDOR_DIR")
OUT=$($NIX build --impure --no-link --print-out-paths -L "$REF#$PKG" | tail -n 1)
LOCKSHA=$($NIX eval --impure --raw "$REF#lib.cargoLockSha")
{
  echo "build-receipt package=$PKG"
  echo "flake_ref=$REF"
  echo "store_path=$OUT"
  echo "binary_sha256=$(sha256sum "$OUT/bin/freighter" | cut -d' ' -f1)"
  echo "cargo_lock_sha256=$LOCKSHA"
  echo "vendor_dir_nar_hash=$VENDOR_NAR"
  echo "nix=$($NIX --version | head -n 1)"
} > "$RECEIPT"
[ "$RECEIPT" = /dev/stdout ] || cat "$RECEIPT"
