#!/usr/bin/env bash
# Keep a Rust repository current and versioned, with no hand-editing:
#
#   1. caretaker-pins    moves every stale `git` dependency pin to what its remote offers now
#                        and commits it as `fix(deps): ...`
#      then `caretaker-pins sync` refreshes the locked commit of branch-tracking git dependencies and
#      makes flake.nix's `rev=` inputs name the commits Cargo.lock builds (`build(deps): ...`)
#   2. caretaker-toolchain  makes every compiler pin (rust-toolchain.toml, Dockerfile, flake.nix,
#                        workflows) agree and never lower than the dependency graph needs
#                        (rust-version of the locked crates), `chore(toolchain): ...`. It runs after
#                        the pins step, since a pin update is what raises the need. Set
#                        CARETAKER_RUST_CHANNEL to X.Y.Z, or `latest`, to move the fleet forward.
#   3. caretakers-bump   reads the conventional commits since the last tag and, if there is a
#                        releasable one, bumps the version, writes the changelog and tags it
#
# So a dependency change is always a new version, and a dependent repository's next run sees that
# version. Run it from a scheduler (cron, CI, caretakerd), one repository per argument:
#
#   scripts/fleet-update.sh [--push] [--prefer-tags] REPO...
#
# A repository with uncommitted changes is skipped, never modified. Binaries come from PATH, or
# CARETAKER_PINS / CARETAKERS_BUMP. Exit status is non-zero if any repository failed.
set -uo pipefail

PINS="${CARETAKER_PINS:-caretaker-pins}"
BUMP="${CARETAKERS_BUMP:-caretakers-bump}"
TOOLCHAIN="${CARETAKER_TOOLCHAIN:-caretaker-toolchain}"
case "${CARETAKER_RUST_CHANNEL:-}" in
  "") tcflag="" ;;
  latest) tcflag="--latest" ;;
  *) tcflag="--channel ${CARETAKER_RUST_CHANNEL}" ;;
esac
push=""
prefer=""
repos=()
for arg in "$@"; do
  case "$arg" in
    --push) push="--auto-push" ;;
    --prefer-tags) prefer="--prefer-tags" ;;
    *) repos+=("$arg") ;;
  esac
done
[ "${#repos[@]}" -gt 0 ] || { echo "usage: $0 [--push] [--prefer-tags] REPO..." >&2; exit 64; }

failed=0
for repo in "${repos[@]}"; do
  # Absolute: everything below runs commands in other directories.
  repo="$(cd "$repo" 2>/dev/null && pwd)" || { echo "== $repo: not a directory"; failed=1; continue; }
  echo "== $repo"
  if [ ! -f "$repo/Cargo.toml" ] || ! git -C "$repo" rev-parse --git-dir >/dev/null 2>&1; then
    echo "   not a cargo git repository; skipped"; continue
  fi
  if [ -n "$(git -C "$repo" status --porcelain)" ]; then
    echo "   uncommitted changes; skipped"; continue
  fi

  # `check` exits 8 when the first-party basis is unreleased (a first-party rev/branch pin, or a
  # retired-org URL), 1 when something is stale, 2 when only unreachable, 0 when current.
  checkout="$("$PINS" check --root "$repo" $prefer 2>&1)"; status=$?
  if [ "$status" -eq 2 ]; then
    # Nothing stale that we could read, but a remote could not be read: a failed run, not a clean one.
    echo "   a git dependency is unreachable (auth, deleted repo or network); not checked:"
    printf '%s\n' "$checkout" | sed 's/^/     /'
    failed=1
    continue
  elif [ "$status" -eq 8 ]; then
    # A release this pass cannot make: the dependency must be released by its own lane first (or
    # repointed off a retired org). Nothing here may hand-edit the pin; there is no override.
    echo "   a first-party git dependency is not pinned by a release tag (item 772); release the dependency repository and re-pin, or repoint it off the retired org:"
    printf '%s\n' "$checkout" | sed 's/^/     /'
    failed=1
    continue
  elif [ "$status" -eq 1 ]; then
    "$PINS" apply --root "$repo" $prefer --update-lock --commit || { echo "   pin update failed"; failed=1; continue; }
  elif [ "$status" -ge 3 ]; then
    echo "   could not read the manifests"; failed=1; continue
  fi

  # Floating git dependencies' locked commits, and flake.nix inputs, follow the graph. Exit 1 only
  # means "out of sync" for the report mode, so apply directly.
  "$PINS" sync --root "$repo" --commit || { echo "   lock/flake sync failed"; failed=1; continue; }

  # Compiler pins: consistent, and never below what the (possibly just updated) graph needs.
  # Exit 1 means "would change" for `check`; `apply` is idempotent, so just apply.
  # shellcheck disable=SC2086
  "$TOOLCHAIN" apply --root "$repo" $tcflag --commit || { echo "   toolchain update failed"; failed=1; continue; }

  # The package name is read by a TOML parser: a virtual workspace root has none (its pins were
  # still updated above, but there is nothing to version at the root).
  pkg="$("$PINS" package --root "$repo" 2>/dev/null)" || pkg=""
  if [ -z "$pkg" ]; then echo "   no [package] in the root manifest; pins updated, no release made"; continue; fi

  errf="$(mktemp)"
  plan="$("$BUMP" --repo "$repo" --package "$pkg" plan --json 2>"$errf")" || { echo "   could not plan a version:"; sed 's/^/     /' "$errf"; rm -f "$errf"; failed=1; continue; }
  rm -f "$errf"
  bump="$(printf '%s' "$plan" | sed -n 's/.*"bump": *"\([a-z]*\)".*/\1/p' | head -1)"
  if [ -n "$bump" ] && [ "$bump" != "none" ]; then
    "$BUMP" --repo "$repo" --package "$pkg" apply $push || { echo "   version bump failed"; failed=1; continue; }
  else
    echo "   nothing releasable since the last tag"
  fi
done
exit "$failed"
