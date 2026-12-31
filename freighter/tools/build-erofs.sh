#!/bin/sh
# Native, opt-in OCI artifact preparation; not a Workers filesystem driver.
set -eu
[ "$#" -eq 2 ] || { echo "usage: build-erofs.sh SOURCE-DIRECTORY NEW-IMAGE" >&2; exit 2; }
src=$1
out=$2
[ -d "$src" ] && [ ! -e "$out" ] || exit 2
mkfs=${MKFS_EROFS:-mkfs.erofs}
fsck=${FSCK_EROFS:-fsck.erofs}
# Use the upstream encoder; its on-disk format is EROFS, not a new wire format.
tmp=$(mktemp "${out}.tmp.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
"$mkfs" --chunksize=4096 -T0 "$tmp" "$src" >&2
"$fsck" "$tmp" >&2
# Never overwrite an existing publication (same-filesystem hard link).
ln -- "$tmp" "$out"
sha256sum -- "$out"
