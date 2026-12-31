#!/bin/sh
set -eu
cd "$(dirname "$0")"
source_file="${1:?pass the absolute path to iotadb/edge/lorelake-r2}/gateway.mjs"
tmp=$(mktemp ./gateway.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cp "$source_file" "$tmp"
echo "879fbde2753a643fad03912fe0a76173c96b90c3b09a37c67a0fbc431d4af621  $tmp" | sha256sum -c -
mv "$tmp" gateway.mjs
