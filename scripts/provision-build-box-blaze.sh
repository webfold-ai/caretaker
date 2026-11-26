#!/bin/sh
# Install blaze (MIT OR Apache-2.0, indexable-inc/blaze) on a machine that builds Rust for the fleet.
#
# Idempotent and reversible. It installs the four programs of a *pinned* release into $TOOLS/bin,
# checking the pinned sha256, and does nothing else: no manifest, no Cargo.lock, no `--locked`, no git
# pin, and nothing in the gates. `--remove` takes it out again.
#
# The pinned release is `v0.20261030.1`, a canary-era build, and that is deliberate. The newer stable,
# `v0.20261122.0`, cannot build anything on a fresh install: the release ships no toolchain asset and
# its `toolchain` subcommand is a stub that writes nothing, so `blaze` starts and then refuses every
# build with "the pinned toolchain: … not there" (indexable-inc/blaze#2432, open). This script pins the
# last release that can still build. Change the version and the sha256 together, and re-measure.
#
# Measured 2026-11-25 (16 cores, Linux x86-64): a warm edit of webfold's library 16.55 s under cargo,
# 0.94 s under blaze (17.6x); apeiron 1.53 s → 0.45 s (3.4x); cargo faster cold on the small crate
# (7.23 s → 9.80 s). See docs/practices/build-box-blaze.md for the limits, which are real: blaze
# ignores `rust-toolchain.toml`, so it must never be the tool a gate builds with.
#
# Environment (all optional):
#   BLAZE_VERSION  default 0.20261030.1 (the sha256 below is for this version; changing one needs the other)
#   TOOLS          default $BOXRUN_TOOLS or /home/ctown-admin/factory/.tools
#   BLAZE_HOME     default ~/.blaze  (the store and the daemon's state; the toolchain is fetched there
#                 on first use, 150–500 MB, and is *not* installed by this script)
set -eu

BLAZE_VERSION="${BLAZE_VERSION:-0.20261030.1}"
# sha256 of blaze-v0.20261030.1-x86_64-unknown-linux-gnu.tar.gz, as published with the release.
BLAZE_SHA256_0_20261030_1="4121feea06809eb5d4d6f4fb5bfe42fdd49281ed73adcfdfaa3a5d6c661c6ce4"
TOOLS="${TOOLS:-${BOXRUN_TOOLS:-/home/ctown-admin/factory/.tools}}"
BIN="$TOOLS/bin/blaze"
PROGRAMS="blaze blaze-engine blaze-proc-macro-srv blaze-rustc"

if [ "${1:-}" = "--remove" ]; then
  # Stop the daemon first: it holds the store, not the binaries.
  [ -x "$BIN" ] && "$BIN" stop >/dev/null 2>&1 || true
  for p in $PROGRAMS; do rm -f "$TOOLS/bin/$p"; done
  echo "removed blaze from $TOOLS/bin (the store and toolchain under ${BLAZE_HOME:-$HOME/.blaze} are left in place)"
  exit 0
fi

case "$BLAZE_VERSION" in
  0.20261030.1) want="$BLAZE_SHA256_0_20261030_1" ;;
  *)
    echo "refusing: no pinned sha256 for blaze $BLAZE_VERSION in this script." >&2
    echo "Add it (and the measurement that justifies the bump) before using another version." >&2
    exit 2
    ;;
esac

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target="x86_64-unknown-linux-gnu" ;;
  Darwin-arm64) target="aarch64-apple-darwin" ;;
  *)
    echo "refusing: no pinned sha256 for $(uname -s)-$(uname -m) in this script" >&2
    exit 2
    ;;
esac

mkdir -p "$TOOLS/bin"

installed=""
if [ -x "$BIN" ]; then
  installed="$("$BIN" --version 2>/dev/null | awk '{print $2}')" || installed=""
fi
if [ "$installed" = "$BLAZE_VERSION" ]; then
  echo "blaze $BLAZE_VERSION is already installed at $BIN"
else
  archive="blaze-v$BLAZE_VERSION-$target.tar.gz"
  url="https://github.com/indexable-inc/blaze/releases/download/v$BLAZE_VERSION/$archive"
  work="$(mktemp -d "$TOOLS/.blaze-install.XXXXXX")"
  trap 'rm -rf "$work"' EXIT
  echo "downloading $archive"
  curl -fsSL --retry 3 -o "$work/$archive" "$url" || { echo "download failed: $url" >&2; exit 1; }

  got="$(sha256sum "$work/$archive" | cut -d' ' -f1)"
  if [ "$got" != "$want" ]; then
    echo "refusing: sha256 of $archive is $got, expected $want" >&2
    exit 1
  fi
  echo "sha256 verified: $got"

  tar -xzf "$work/$archive" -C "$work"
  src="$work/blaze-v$BLAZE_VERSION-$target"
  [ -d "$src" ] || { echo "unexpected archive layout: no $src" >&2; exit 1; }
  # Each program is copied beside its place and renamed into it, so a running daemon is not replaced
  # under itself.
  for p in $PROGRAMS; do
    [ -f "$src/$p" ] || { echo "release does not hold $p" >&2; exit 1; }
    cp "$src/$p" "$TOOLS/bin/.$p.blaze-new"
    chmod 755 "$TOOLS/bin/.$p.blaze-new"
    mv -f "$TOOLS/bin/.$p.blaze-new" "$TOOLS/bin/$p"
  done
  "$BIN" --version | grep -q "blaze $BLAZE_VERSION" || { echo "installed blaze does not report $BLAZE_VERSION" >&2; exit 1; }
  echo "installed blaze $BLAZE_VERSION in $TOOLS/bin"
fi

# The toolchain is blaze's own and is fetched on first build; say so rather than let it surprise anyone.
home="${BLAZE_HOME:-$HOME/.blaze}"
if [ -d "$home/toolchains" ]; then
  echo "toolchain: present under $home/toolchains"
else
  echo "toolchain: not yet fetched — the first build downloads blaze's own nightly (150–500 MB) into $home"
fi

cat <<'NOTE'

This is a developer-loop tool, not a gate:
  * it builds with its own pinned Rust nightly and ignores rust-toolchain.toml, so a build it makes is
    not a build with the compiler the fleet pins;
  * it is not on crates.io, and the stable release cannot bootstrap (indexable-inc/blaze#2432);
  * the gates are Nix/crane and stay that way.
Use it where a repository's graph is consistent at or above wirefold 76b7a985 (the derive fix); the
practice page lists what was measured and what still fails.
NOTE
