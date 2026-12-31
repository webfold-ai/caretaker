#!/bin/sh
set -eu
cd "$(dirname "$0")"
source_file="${1:?pass the absolute path to iotadb/edge/lorelake-r2}/gateway.mjs"
tmp=$(mktemp ./gateway.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cp "$source_file" "$tmp"
echo "99d3d4ad6e0fa08a61d5df7bc0e2c0caf09a336ccbc2d3364757dade96eef88b  $tmp" | sha256sum -c -
mv "$tmp" gateway.mjs
