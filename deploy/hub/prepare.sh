#!/bin/sh
set -eu
cd "$(dirname "$0")"
source_file="${1:?pass the absolute path to iotadb/edge/lorelake-r2}/gateway.mjs"
tmp=$(mktemp ./gateway.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cp "$source_file" "$tmp"
echo "b6e4ac0c222c76732dfb145bac88593287b76c02880f4e7195667060f91f81b4  $tmp" | sha256sum -c -
mv "$tmp" gateway.mjs
