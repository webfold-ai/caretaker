#!/bin/sh
# Native, opt-in Nydus 3.x packaging. Preserve the original OCI layer.
set -eu
[ "$#" -eq 2 ] || { echo "usage: build-nydus.sh SOURCE-DIRECTORY NEW-BLOB" >&2; exit 2; }
src=$1
out=$2
[ -d "$src" ] && [ ! -e "$out" ] || exit 2
nydus=${NYDUS:-nydus}
tmp=$(mktemp "${out}.tmp.XXXXXXXX")
trap 'rm -f -- "$tmp" "$tmp.blob.meta"' EXIT HUP INT TERM
"$nydus" build --compressor zstd --digester blake3 --threads 2 --chunk-size 64kib --chunk-group-minimum-size 256kib --blob "$tmp" "$src" >&2
"$nydus" check --blob "$tmp" >&2
ln -- "$tmp" "$out"
sha256sum -- "$out"
