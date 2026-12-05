#!/bin/sh
# Build the module package (and optionally the self-minted proof package) from this flake.
# usage: FREIGHTER_VENDOR_DIR=/abs/path/to/vendor [NIX=/usr/local/bin/m1-nix] build.sh [freighter|freighter-proof]
# Prints the store path. FLAKE_REF overrides the flake reference (default: this checkout via git+file, ?dir=nix/deploy; e.g. a tarball+file:// ref on a host without git).
set -eu
: "${FREIGHTER_VENDOR_DIR:?set FREIGHTER_VENDOR_DIR to the output of cargo vendor --locked}"
NIX=${NIX:-nix}
HERE=$(cd "$(dirname "$0")" && pwd)
# the flake sits in nix/deploy of the repo, so reference it by its git root plus ?dir=
FLAKE_REF=${FLAKE_REF:-"git+file://$(git -C "$HERE" rev-parse --show-toplevel)?dir=nix/deploy"}
exec $NIX build --impure --no-link --print-out-paths -L "$FLAKE_REF#${1:-freighter}"
