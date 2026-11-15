#!/bin/sh
# Wire mozilla/sccache (Apache-2.0) as the cargo RUSTC_WRAPPER on a build box.
#
# Idempotent and reversible. Runs as the user that runs the builds (on the fleet build box that is
# ctown-admin, driven by `box-run`, which pins CARGO_HOME to factory/.cargo-home). It
#   1. installs a pinned sccache release into $TOOLS/bin, checking the pinned sha256;
#   2. writes a managed block into $CARGO_HOME/config.toml:  [build] rustc-wrapper = <sccache>;
#   3. writes the sccache config with a local disk cache directory and a size cap.
# It never touches Cargo.lock, a manifest, `--locked` or a git pin. `caretaker-gate build-box` is the
# check that this stayed true; `--remove` takes the wiring out again.
#
# Environment (all optional):
#   SCCACHE_VERSION  default 0.19.0   (the sha256 below is for this version; changing one needs the other)
#   TOOLS            default $BOXRUN_TOOLS or /home/ctown-admin/factory/.tools
#   CARGO_HOME       default /home/ctown-admin/factory/.cargo-home
#   SCCACHE_DIR      default /home/ctown-admin/factory/.sccache
#   SCCACHE_SIZE_BYTES default 10737418240 (10 GiB)
set -eu

SCCACHE_VERSION="${SCCACHE_VERSION:-0.19.0}"
# sha256 of sccache-v0.19.0-x86_64-unknown-linux-musl.tar.gz as published with the release.
SCCACHE_SHA256_0_19_0="aa73c7270c997894038c0d8f0d297865f57569e1687883322bc431713d4bb9dd"
TOOLS="${TOOLS:-${BOXRUN_TOOLS:-/home/ctown-admin/factory/.tools}}"
CARGO_HOME="${CARGO_HOME:-/home/ctown-admin/factory/.cargo-home}"
CACHE_DIR="${SCCACHE_DIR:-/home/ctown-admin/factory/.sccache}"
SIZE_BYTES="${SCCACHE_SIZE_BYTES:-10737418240}"
CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/sccache"
BEGIN="# BEGIN caretaker build-box sccache (managed by scripts/provision-build-box-sccache.sh)"
END="# END caretaker build-box sccache"
BIN="$TOOLS/bin/sccache"

strip_block() {
  # print $1 without the managed block
  awk -v b="$BEGIN" -v e="$END" '$0==b{skip=1;next} $0==e{skip=0;next} !skip{print}' "$1"
}

if [ "${1:-}" = "--remove" ]; then
  if [ -f "$CARGO_HOME/config.toml" ]; then
    strip_block "$CARGO_HOME/config.toml" > "$CARGO_HOME/config.toml.new"
    mv "$CARGO_HOME/config.toml.new" "$CARGO_HOME/config.toml"
  fi
  rm -f "$CONF_DIR/config"
  echo "removed the sccache wiring from $CARGO_HOME/config.toml (binary and cache left in place)"
  exit 0
fi

if [ "$SCCACHE_VERSION" != "0.19.0" ]; then
  echo "refusing: no pinned sha256 for sccache $SCCACHE_VERSION in this script" >&2
  exit 2
fi

mkdir -p "$TOOLS/bin" "$CARGO_HOME" "$CACHE_DIR" "$CONF_DIR"

if [ -x "$BIN" ] && "$BIN" --version | grep -q "sccache $SCCACHE_VERSION"; then
  echo "sccache $SCCACHE_VERSION already installed at $BIN"
else
  ARCHIVE="sccache-v$SCCACHE_VERSION-x86_64-unknown-linux-musl"
  WORK="$(mktemp -d "$TOOLS/.sccache-install.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
  curl -fsSL -o "$WORK/$ARCHIVE.tar.gz" \
    "https://github.com/mozilla/sccache/releases/download/v$SCCACHE_VERSION/$ARCHIVE.tar.gz"
  echo "$SCCACHE_SHA256_0_19_0  $WORK/$ARCHIVE.tar.gz" | sha256sum -c -
  tar -xzf "$WORK/$ARCHIVE.tar.gz" -C "$WORK"
  install -m 0755 "$WORK/$ARCHIVE/sccache" "$BIN.new"
  mv "$BIN.new" "$BIN"
  echo "installed $("$BIN" --version) at $BIN"
fi

# sccache config: local disk first, explicit size cap.
cat > "$CONF_DIR/config" <<EOF
[cache.disk]
dir = "$CACHE_DIR"
size = $SIZE_BYTES
EOF

# cargo config: keep everything outside the managed block, replace the block.
CFG="$CARGO_HOME/config.toml"
TMP="$CFG.new"
: > "$TMP"
if [ -f "$CFG" ]; then
  strip_block "$CFG" >> "$TMP"
  if grep -q '^\[build\]' "$TMP"; then
    echo "refusing: $CFG already has its own [build] table; merge rustc-wrapper = \"$BIN\" by hand" >&2
    rm -f "$TMP"
    exit 3
  fi
fi
{
  echo "$BEGIN"
  echo "[build]"
  echo "rustc-wrapper = \"$BIN\""
  echo "$END"
} >> "$TMP"
mv "$TMP" "$CFG"

echo "wired: rustc-wrapper = $BIN, cache dir $CACHE_DIR, cap $SIZE_BYTES bytes"
"$BIN" --version
