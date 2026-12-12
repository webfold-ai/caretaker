#!/bin/sh
# Copy a package's runtime closure into a host that has NO Nix, as a tar pipe into /nix/store.
# The result is a plain directory tree, not a registered Nix store: files keep the modes the store paths carry (0444/0555), so they are
# read-only by mode, but root can still write them and nothing records or verifies them. The vendored-sources path is excluded: the
# binary only references it through debug-info strings.
# usage: copy-closure.sh <store-path> <command that extracts a tar stream under />
#   e.g. copy-closure.sh /nix/store/<hash>-freighter-2.0.1 ssh root@<host> tar -C / -x
# Run on the host that built the package (uses `nix path-info`; FREIGHTER_NIX_WRAPPER overrides `nix`).
set -eu
PKG=$1; shift
NIX=${FREIGHTER_NIX_WRAPPER:-nix}
LIST=$($NIX path-info -r "$PKG" | grep -v -- '-freighter-vendor' | sed 's#^/##')
cd /
# shellcheck disable=SC2086
tar -c $LIST | "$@"
