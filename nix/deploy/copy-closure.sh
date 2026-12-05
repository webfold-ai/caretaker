#!/bin/sh
# Copy a package's runtime closure into a container that has NO Nix, as a read-only /nix/store tar-pipe.
# The vendored sources path is excluded: the binary only references it through debug-info strings.
# usage: copy-closure.sh <store-path> <ssh-target-for-the-container-extract-command...>
#   e.g. copy-closure.sh /nix/store/xxxx-freighter-2.0.1 ssh root@mini1 pct exec 595 -- tar -C / -x
# Run on the host that built the package (it uses `nix path-info`).
set -eu
PKG=$1; shift
NIX=${NIX:-nix}
LIST=$($NIX path-info -r "$PKG" | grep -v -- '-freighter-vendor' | grep -v -- '-vendor$' | sed 's#^/##')
cd /
# shellcheck disable=SC2086
tar -c $LIST | "$@"
