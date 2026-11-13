#!/usr/bin/env bash
# End-to-end check of scripts/fleet-update.sh on throwaway repositories:
# a consumer pinned to an old upstream commit must end up pinned to the new tip, committed as
# `fix(deps)`, released as the next patch version with a tag and a changelog entry; a second run
# must change nothing; a dirty repository must be left alone.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
export CARETAKER_PINS="${CARETAKER_PINS:-caretaker-pins}"
export CARETAKERS_BUMP="${CARETAKERS_BUMP:-caretakers-bump}"
export CARETAKER_TOOLCHAIN="${CARETAKER_TOOLCHAIN:-caretaker-toolchain}"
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
cat > Cargo.toml <<MANIFEST
[package]
name = 'consumer' # "display name"
version = "0.1.0"
edition = "2021"

[dependencies]
upstream = { git = "file://$up", rev = "$old" } # pinned
MANIFEST
echo 'pub fn g() -> u32 { upstream::f() }' > src/lib.rs
cargo generate-lockfile -q 2>/dev/null || cargo generate-lockfile
printf '# Changelog\n' > CHANGELOG.md
git add . && git commit -q -m "feat: initial"
git tag v0.1.0

(cd "$tmp" && "$here/fleet-update.sh" consumer) >"$tmp/run1.log" 2>&1 || { cat "$tmp/run1.log"; fail "first run failed (relative path, single-quoted name with a comment)"; }

grep -q "rev = \"$new\" } # pinned" Cargo.toml || { cat Cargo.toml; fail "pin was not moved to the upstream tip (comment must survive)"; }
grep -q "$new" Cargo.lock || fail "Cargo.lock was not refreshed to the new commit"
git log --format=%s | grep -q '^fix(deps): bump upstream to latest' || { git log --format=%s; fail "no fix(deps) commit"; }
grep -q '^version = "0.1.1"' Cargo.toml || { head -4 Cargo.toml; fail "version was not bumped to 0.1.1"; }
git tag | grep -qx 'v0.1.1' || { git tag; fail "no v0.1.1 tag"; }
[ -z "$(git status --porcelain)" ] || { git status --short; fail "working tree not clean after the run"; }
echo "ok  pin moved, committed as fix(deps), released 0.1.1 (relative path; single-quoted name with a comment)"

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
# --- a workspace member: the lockfile at the workspace root must be refreshed AND committed
ws="$tmp/ws"; mkdir -p "$ws/app/src"; cd "$ws"
git init -q -b main
printf '[workspace]\nmembers = ["app"]\nresolver = "2"\n' > Cargo.toml
printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nupstream = { git = "file://%s", rev = "%s" }\n' "$up" "$old" > app/Cargo.toml
echo 'pub fn g() -> u32 { upstream::f() }' > app/src/lib.rs
cargo generate-lockfile -q 2>/dev/null || cargo generate-lockfile
git add . && git commit -q -m "feat: initial"
newest="$(git -C "$up" rev-parse HEAD)"
"$here/fleet-update.sh" "$ws" >"$tmp/ws.log" 2>&1 || { cat "$tmp/ws.log"; fail "workspace run failed"; }
grep -q "rev = \"$newest\"" app/Cargo.toml || { cat app/Cargo.toml; fail "workspace member pin not moved"; }
grep -q "$newest" Cargo.lock || fail "workspace Cargo.lock not refreshed"
[ -z "$(git status --porcelain)" ] || { git status --short; fail "workspace lockfile change was left uncommitted"; }
git show --stat --format= HEAD | grep -q "Cargo.lock" || fail "the fix(deps) commit does not include the workspace Cargo.lock"
grep -q "no release made" "$tmp/ws.log" || { cat "$tmp/ws.log"; fail "a virtual workspace must not be versioned at the root"; }
echo "ok  workspace member: lockfile refreshed and committed, no root release"

# --- someone's staged work must never be swept into the fix(deps) commit
st="$tmp/staged"; mkdir -p "$st/src"; cd "$st"
git init -q -b main
printf '[package]\nname = "staged"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nupstream = { git = "file://%s", rev = "%s" }\n' "$up" "$old" > Cargo.toml
echo 'pub fn g() {}' > src/lib.rs
git add . && git commit -q -m "feat: initial"
echo "unfinished" > wip.txt && git add wip.txt
before="$(cat Cargo.toml)"
if "$CARETAKER_PINS" apply --root . --commit >"$tmp/staged.log" 2>&1; then cat "$tmp/staged.log"; fail "apply --commit must refuse with staged changes"; fi
grep -q "staged changes" "$tmp/staged.log" || { cat "$tmp/staged.log"; fail "no explanation for the refusal"; }
[ "$(cat Cargo.toml)" = "$before" ] || fail "the manifest was modified despite the refusal"
git diff --cached --name-only | grep -qx wip.txt || fail "the staged file was disturbed"
[ "$(git log --oneline | wc -l)" = "1" ] || fail "a commit was made"
echo "ok  staged work is refused, nothing modified"
# --- one copy of every git source: a middle crate pins `upstream` at the OLD commit, the consumer
# pins it directly at the NEW one, so the lockfile holds two copies. The tool must report that and
# align the consumer's pin with the middle crate's, not bump anything on its own.
mid="$tmp/mid"; mkdir -p "$mid/src"; cd "$mid"
git init -q -b main
printf '[package]\nname = "mid"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nupstream = { git = "file://%s", rev = "%s" }\n' "$up" "$old" > Cargo.toml
echo 'pub fn m() -> u32 { upstream::f() }' > src/lib.rs
git add . && git commit -q -m "feat: initial"; midhead="$(git rev-parse HEAD)"
dup="$tmp/dup"; mkdir -p "$dup/src"; cd "$dup"
git init -q -b main
printf '[package]\nname = "dup"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nmid = { git = "file://%s", rev = "%s" }\nupstream = { git = "file://%s", rev = "%s" }\n' "$mid" "$midhead" "$up" "$newest" > Cargo.toml
echo 'pub fn d() {}' > src/lib.rs
cargo generate-lockfile -q 2>/dev/null || cargo generate-lockfile
[ "$(grep -c '^name = "upstream"' Cargo.lock)" = "2" ] || fail "the fixture should start with two copies of upstream"
git add . && git commit -q -m "feat: initial"
set +e; "$CARETAKER_PINS" check --root . >"$tmp/dup.log" 2>&1; rc=$?; set -e
grep -q "DUPLICATE" "$tmp/dup.log" || { cat "$tmp/dup.log"; fail "the duplicate source was not reported"; }
grep -q "aligned with mid" "$tmp/dup.log" || { cat "$tmp/dup.log"; fail "the pin was not proposed for alignment with mid's"; }
[ "$rc" = "1" ] || fail "check should exit 1 (stale), got $rc"
"$CARETAKER_PINS" apply --root . --commit >"$tmp/dup2.log" 2>&1 || { cat "$tmp/dup2.log"; fail "aligning failed"; }
grep -q "rev = \"$old\"" Cargo.toml || { cat Cargo.toml; fail "upstream was not aligned to mid's commit"; }
[ "$(grep -c '^name = "upstream"' Cargo.lock)" = "1" ] || fail "the lockfile still holds two copies of upstream"
[ -z "$(git status --porcelain)" ] || { git status --short; fail "the alignment left the tree dirty"; }
set +e; "$CARETAKER_PINS" check --root . >"$tmp/dup3.log" 2>&1; rc=$?; set -e
[ "$rc" = "0" ] || { cat "$tmp/dup3.log"; fail "after aligning, check should be clean (exit 0), got $rc"; }
grep -q "held" "$tmp/dup3.log" || fail "the shared pin should now be held, not bumped on its own"
echo "ok  duplicate source reported, pin aligned (not bumped), lockfile has one copy, then held"
# --- toolchain: disagreeing pins converge on one compiler; a dependency's MSRV raises them.
tcr="$tmp/tc"; mkdir -p "$tcr/src"; cd "$tcr"
git init -q -b main
printf '[package]\nname = "tc"\nversion = "0.1.0"\nedition = "2021"\nrust-version = "1.70"\n' > Cargo.toml
echo 'pub fn t() {}' > src/lib.rs
printf '[toolchain]\nchannel = "1.88.0"\n' > rust-toolchain.toml
printf 'ARG RUST_VERSION=1.85.0\nFROM rust:${RUST_VERSION}\n' > Dockerfile
git add . && git commit -q -m "feat: initial"
set +e; "$CARETAKER_TOOLCHAIN" check --no-graph --root . >"$tmp/tc1.log" 2>&1; rc=$?; set -e
[ "$rc" = "1" ] || { cat "$tmp/tc1.log"; fail "disagreeing pins: check should exit 1, got $rc"; }
"$CARETAKER_TOOLCHAIN" apply --no-graph --root . --commit >"$tmp/tc2.log" 2>&1 || { cat "$tmp/tc2.log"; fail "toolchain apply failed"; }
grep -q 'ARG RUST_VERSION=1.88.0' Dockerfile || { cat Dockerfile; fail "the Dockerfile was not brought up to the toolchain file's compiler"; }
[ "$(git log -1 --format=%s)" = "chore(toolchain): pin Rust 1.88.0" ] || fail "expected a chore(toolchain) commit"
[ -z "$(git status --porcelain)" ] || fail "toolchain apply left the tree dirty"
"$CARETAKER_TOOLCHAIN" check --no-graph --root . >/dev/null 2>&1 || fail "a second check should be clean"
echo "# edit" >> Dockerfile
printf '[toolchain]\nchannel = "1.90.0"\n' > rust-toolchain.toml
if "$CARETAKER_TOOLCHAIN" apply --no-graph --root . --commit >"$tmp/tc3.log" 2>&1; then fail "apply --commit must refuse uncommitted edits in files it rewrites"; fi
grep -q "uncommitted edits" "$tmp/tc3.log" || { cat "$tmp/tc3.log"; fail "the refusal should say why"; }
echo "ok  compiler pins converge, committed as chore(toolchain), idempotent, dirty files refused"
echo "ALL OK"
