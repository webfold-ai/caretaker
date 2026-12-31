#!/bin/sh
set -eu
cd "$(dirname "$0")"
source_file="${1:?pass the absolute path to iotadb/edge/lorelake-r2}/gateway.mjs"
tmp=$(mktemp ./gateway.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cp "$source_file" "$tmp"
echo "26421a00b3b67ba26d7c2009ae0c67d2aeba3057ab79ebc2e0343d2f43577ada  $tmp" | sha256sum -c -
mv "$tmp" gateway.mjs
