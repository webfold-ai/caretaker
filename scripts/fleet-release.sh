#!/usr/bin/env bash
# Tag the release that the default branch already declares.
#
# `fleet-update.sh` proposes a version bump on a review branch and never writes a default branch.
# Once that pull request is merged, the default branch carries a version nobody has tagged — and
# `caretakers-bump plan` counts from the last tag, so with no tag it never plans the release the
# branch already names. That is how every repository in the fleet ends up at 0.1.0 forever, with
# every dependent pinning a `rev` because `caretaker-pins --prefer-tags` has no tag to prefer.
#
# This script is that last step. For each repository it reads the package version **at
# `origin/<default>`** and, when `v<version>` is not on the remote yet, creates the tag on that
# commit and pushes it. It writes no branch and makes no commit, so it is safe to run on a default
# branch: the only thing it adds is the tag the branch asked for.
#
#   scripts/fleet-release.sh [--dry-run] [--sign] REPO...
#
# Binaries come from PATH, or CARETAKERS_BUMP. Exit status is non-zero if any repository failed.
#
# A workspace that inherits its version (`version.workspace = true`) is read from
# `[workspace.package]`; the package name comes from `[package] name`, and can be overridden with
# CARETAKERS_BUMP_PACKAGE when a repository holds more than one release package.
set -uo pipefail

BUMP="${CARETAKERS_BUMP:-caretakers-bump}"
# A release runner holds no signing key. Signing stays available, but it is asked for.
signflag=""
dry=0
repos=()
for arg in "$@"; do
  case "$arg" in
    --dry-run) dry=1 ;;
    --sign) signflag="" ;;
    --no-sign) echo "Unsigned release refused" >&2; exit 64 ;;
    -*) echo "unknown option: $arg" >&2; exit 64 ;;
    *) repos+=("$arg") ;;
  esac
done
[ "${#repos[@]}" -gt 0 ] || { echo "usage: $0 [--dry-run] [--sign] REPO..." >&2; exit 64; }

failed=0
fail() { echo "   $*"; failed=1; }

# One `key = "value"` out of a section of the manifest at a ref, without a TOML parser: the field
# this needs is a plain string, and a dependency's `version` is never a bare `version = "` line in
# `[package]` or `[workspace.package]`.
manifest_field() { # <repo> <ref> <section> <key>
  git -C "$1" show "$2:Cargo.toml" 2>/dev/null | awk -v want="$3" -v key="$4" '
    /^[[:space:]]*\[/ { s = $0; gsub(/[][[:space:]]/, "", s); next }
    s == want && $0 ~ ("^" key "[[:space:]]*=[[:space:]]*\"") {
      v = $0; sub(/^[^\"]*\"/, "", v); sub(/\"[[:space:]]*$/, "", v); print v; exit
    }'
}

for repo in "${repos[@]}"; do
  repo="$(cd "$repo" 2>/dev/null && pwd)" || { echo "== $repo: not a directory"; failed=1; continue; }
  echo "== $repo"
  git -C "$repo" rev-parse --git-dir >/dev/null 2>&1 || { fail "not a git checkout"; continue; }

  remote=$(git -C "$repo" remote get-url --push --all origin) || { fail "origin unavailable"; continue; }
  if [[ -e /etc/fleetsec || "${remote,,}" == *webfold-ai/* || "${remote,,}" == *tasmanian-cloud/* ]]; then
    echo "   managed release: proposal only, human hardware tag required"
    continue
  fi
  def="$(git -C "$repo" symbolic-ref --quiet --short refs/remotes/origin/HEAD 2>/dev/null | sed 's|^origin/||')"
  if [ -z "$def" ]; then
    for cand in main master; do
      git -C "$repo" show-ref --verify --quiet "refs/remotes/origin/$cand" && { def="$cand"; break; }
    done
  fi
  [ -n "$def" ] || { fail "no default branch on origin (no origin/HEAD, origin/main or origin/master)"; continue; }

  git -C "$repo" fetch --quiet origin "+refs/heads/$def:refs/remotes/origin/$def" \
    || { fail "fetch of origin/$def failed"; continue; }

  version="$(manifest_field "$repo" "origin/$def" package version)"
  [ -n "$version" ] || version="$(manifest_field "$repo" "origin/$def" workspace.package version)"
  package="${CARETAKERS_BUMP_PACKAGE:-$(manifest_field "$repo" "origin/$def" package name)}"
  [ -n "$version" ] || { fail "no version in Cargo.toml at origin/$def"; continue; }
  [ -n "$package" ] || { fail "no [package] name in Cargo.toml at origin/$def"; continue; }

  tag="v$version"
  if git -C "$repo" ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null 2>&1; then
    echo "   $tag is already on the remote"
    continue
  fi

  sha="$(git -C "$repo" rev-parse "origin/$def")" || { fail "cannot resolve origin/$def"; continue; }
  if [ "$dry" = 1 ]; then
    echo "   would tag ${sha:0:12} as $tag ($package $version)"
    continue
  fi

  # `caretakers-bump tag` tags the commit it is run on and pushes the tag; put it on the commit the
  # default branch names, never on the review branch this clone may be sitting on.
  git -C "$repo" checkout --quiet --detach "$sha" || { fail "checkout of $sha failed"; continue; }
  if "$BUMP" --repo "$repo" --package "$package" $signflag tag --version "$version" --push; then
    echo "   tagged ${sha:0:12} as $tag"
  else
    fail "tagging $tag failed"
  fi
done

exit "$failed"
