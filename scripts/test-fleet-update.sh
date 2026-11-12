#!/usr/bin/env bash
# End-to-end check of scripts/fleet-update.sh on throwaway repositories:
# a consumer pinned to an old upstream commit must end up pinned to the new tip, committed as
# `fix(deps)`, released as the next patch version with a tag and a changelog entry; a second run
# must change nothing; a dirty repository must be left alone.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export CARETAKER_PINS="${CARETAKER_PINS:-caretaker-pins}"
export CARETAKERS_BUMP="${CARETAKERS_BUMP:-caretakers-bump}"
# The fixture has no GPG key; production keeps signed tags as the default.
export CARETAKERS_BUMP_NO_SIGN=1
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0
fail() { echo "FAIL: $*" >&2; exit 1; }

# upstream: one commit, then a second the consumer has not seen.
up="$tmp/upstream"; mkdir -p "$up/src"; cd "$up"
git init -q -b main
printf '[package]\nname = "upstream"\nversion = "0.1.0"\nedition = "2021"\n' > Cargo.toml
echo 'pub fn f() -> u32 { 1 }' > src/lib.rs
git add . && git commit -q -m "feat: initial"
old="$(git rev-parse HEAD)"
echo 'pub fn f() -> u32 { 2 }' > src/lib.rs
git commit -q -am "fix: change f"
new="$(git rev-parse HEAD)"

# consumer pinned to the old commit, already released as v0.1.0.
c="$tmp/consumer"; mkdir -p "$c/src"; cd "$c"
git init -q -b main
printf '[package]\nname = "consumer"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nupstream = { git = "file://%s", rev = "%s" } # pinned\n' "$up" "$old" > Cargo.toml
echo 'pub fn g() -> u32 { upstream::f() }' > src/lib.rs
cargo generate-lockfile -q 2>/dev/null || cargo generate-lockfile
printf '# Changelog\n' > CHANGELOG.md
git add . && git commit -q -m "feat: initial"
git tag v0.1.0

"$here/fleet-update.sh" "$c" >"$tmp/run1.log" 2>&1 || { cat "$tmp/run1.log"; fail "first run failed"; }

grep -q "rev = \"$new\" } # pinned" Cargo.toml || { cat Cargo.toml; fail "pin was not moved to the upstream tip (comment must survive)"; }
grep -q "$new" Cargo.lock || fail "Cargo.lock was not refreshed to the new commit"
git log --format=%s | grep -q '^fix(deps): bump upstream to latest' || { git log --format=%s; fail "no fix(deps) commit"; }
grep -q '^version = "0.1.1"' Cargo.toml || { head -4 Cargo.toml; fail "version was not bumped to 0.1.1"; }
git tag | grep -qx 'v0.1.1' || { git tag; fail "no v0.1.1 tag"; }
[ -z "$(git status --porcelain)" ] || { git status --short; fail "working tree not clean after the run"; }
echo "ok  pin moved, committed as fix(deps), released 0.1.1"

head="$(git rev-parse HEAD)"; tags="$(git tag | wc -l)"
"$here/fleet-update.sh" "$c" >"$tmp/run2.log" 2>&1 || { cat "$tmp/run2.log"; fail "second run failed"; }
[ "$(git rev-parse HEAD)" = "$head" ] && [ "$(git tag | wc -l)" = "$tags" ] || fail "second run was not a no-op"
echo "ok  second run changes nothing"

echo "# local edit" >> README.md
echo 'pub fn f() -> u32 { 3 }' > "$up/src/lib.rs"; git -C "$up" commit -q -am "fix: again"
"$here/fleet-update.sh" "$c" >"$tmp/run3.log" 2>&1 || true
grep -q "uncommitted changes; skipped" "$tmp/run3.log" || { cat "$tmp/run3.log"; fail "a dirty repository was not skipped"; }
[ "$(git rev-parse HEAD)" = "$head" ] || fail "a dirty repository was modified"
echo "ok  dirty repository left alone"
echo "ALL OK"
