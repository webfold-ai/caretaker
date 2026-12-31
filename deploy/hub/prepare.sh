#!/bin/sh
set -eu
cd "$(dirname "$0")"
source_file="${1:?pass the absolute path to iotadb/edge/lorelake-r2}/gateway.mjs"
tmp=$(mktemp ./gateway.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cp "$source_file" "$tmp"
echo "7c78f7a58c5ff90d92c15d8493888e0eba4398b2027a715dc4ca9e5bca951fd0  $tmp" | sha256sum -c -
mv "$tmp" gateway.mjs
