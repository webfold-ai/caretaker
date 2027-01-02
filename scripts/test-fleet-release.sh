#!/usr/bin/env bash
# Check of scripts/fleet-release.sh on throwaway repositories, with a stub `caretakers-bump` that
# records its arguments and pushes the tag the way the real one does:
#   - a repository whose default branch declares an untagged version gets that tag, on the
#     default branch's commit and not on the branch this clone happens to be sitting on;
#   - a second run finds the tag on the remote and changes nothing;
#   - a repository whose version is already tagged is left alone;
#   - a workspace that inherits `version.workspace = true` is read from `[workspace.package]`;
#   - `--dry-run` creates nothing.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$tmp/bin"
# The stub does what `caretakers-bump tag --version V --push` does: annotated tag on HEAD, pushed.
cat > "$tmp/bin/caretakers-bump" <<'STUB'
#!/usr/bin/env bash
# args: --repo DIR --package NAME [--no-sign] tag --version V --push
printf '%s\n' "$*" >> "$STUB_LOG"
dir=""; ver=""; push=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) dir="$2"; shift 2 ;;
    --version) ver="$2"; shift 2 ;;
    --push) push=1; shift ;;
    *) shift ;;
  esac
done
[ -n "$dir" ] && [ -n "$ver" ] || { echo "stub: missing --repo or --version" >&2; exit 1; }
git -C "$dir" tag -a "v$ver" -m "v$ver"
[ -n "$push" ] && git -C "$dir" push --quiet origin "refs/tags/v$ver"
exit 0
STUB
chmod +x "$tmp/bin/caretakers-bump"
export PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/bump.log" CARETAKERS_BUMP=caretakers-bump
: > "$STUB_LOG"

# make_repo <name> <version-line-style> <version> : a bare remote plus a clone whose default branch
# declares <version>, with no tag.
make_repo() {
  local name="$1" style="$2" ver="$3"
  local up="$tmp/$name/up.git" work="$tmp/$name/work"
  mkdir -p "$up" "$work/src"
  git init -q --bare "$up"
  cd "$work"; git init -q -b main
  if [ "$style" = workspace ]; then
    cat > Cargo.toml <<MANIFEST
[workspace]
members = ["."]

[workspace.package]
name = "$name"
version = "$ver"
edition = "2021"

[package]
name = "$name"
version.workspace = true
edition.workspace = true
MANIFEST
  else
    printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\n' "$name" "$ver" > Cargo.toml
  fi
  echo 'pub fn f() -> u32 { 1 }' > src/lib.rs
  printf '# Changelog\n' > CHANGELOG.md
  git add . && git commit -q -m "feat: initial"
  git remote add origin "file://$up"
  git push -q -u origin main 2>/dev/null
  # The clone the script runs in sits on a review branch, as the job's clone does.
  git checkout -q -b caretaker/fleet-update
  git push -q -u origin caretaker/fleet-update 2>/dev/null || true
}

# 1. an untagged version on main is tagged, on main's commit.
make_repo plain package 0.1.1
main_sha="$(git -C "$tmp/plain/work" rev-parse origin/main)"
out="$("$here/fleet-release.sh" "$tmp/plain/work" 2>&1)" || fail "plain: exit non-zero: $out"
case "$out" in *"tagged"*) ;; *) fail "plain: expected a tag, got: $out" ;; esac
[ "$(git -C "$tmp/plain/up.git" rev-parse --verify --quiet "refs/tags/v0.1.1^{commit}")" = "$main_sha" ] \
  || fail "plain: v0.1.1 is not on main's commit"
case "$(cat "$STUB_LOG")" in *"--no-sign"*) fail "unsigned fallback" ;; esac
case "$(cat "$STUB_LOG")" in *"tag --version 0.1.1 --push"*) ;; *) fail "plain: wrong stub args: $(cat "$STUB_LOG")" ;; esac
echo "ok: an untagged version is tagged on the default branch's commit"

# 2. a second run is a no-op.
before="$(wc -l < "$STUB_LOG")"
out="$("$here/fleet-release.sh" "$tmp/plain/work" 2>&1)" || fail "rerun: exit non-zero: $out"
case "$out" in *"already on the remote"*) ;; *) fail "rerun: expected a skip, got: $out" ;; esac
[ "$(wc -l < "$STUB_LOG")" = "$before" ] || fail "rerun: the bumper was called again"
echo "ok: a second run changes nothing"

# 3. an already-tagged version is left alone.
make_repo tagged package 0.2.0
git -C "$tmp/tagged/work" tag -a v0.2.0 -m v0.2.0 && git -C "$tmp/tagged/work" push -q origin refs/tags/v0.2.0
before="$(wc -l < "$STUB_LOG")"
out="$("$here/fleet-release.sh" "$tmp/tagged/work" 2>&1)" || fail "tagged: exit non-zero: $out"
case "$out" in *"already on the remote"*) ;; *) fail "tagged: expected a skip, got: $out" ;; esac
[ "$(wc -l < "$STUB_LOG")" = "$before" ] || fail "tagged: the bumper was called"
echo "ok: an already-tagged version is skipped"

# 4. an inherited version is read from [workspace.package].
make_repo inherited workspace 0.3.4
out="$("$here/fleet-release.sh" "$tmp/inherited/work" 2>&1)" || fail "inherited: exit non-zero: $out"
git -C "$tmp/inherited/up.git" rev-parse --verify --quiet "refs/tags/v0.3.4^{commit}" >/dev/null \
  || fail "inherited: v0.3.4 was not created (version.workspace not read)"
echo "ok: version.workspace = true is read from [workspace.package]"

# 5. --dry-run creates nothing.
make_repo dry package 0.4.0
before="$(wc -l < "$STUB_LOG")"
out="$("$here/fleet-release.sh" --dry-run "$tmp/dry/work" 2>&1)" || fail "dry: exit non-zero: $out"
case "$out" in *"would tag"*) ;; *) fail "dry: expected 'would tag', got: $out" ;; esac
git -C "$tmp/dry/up.git" rev-parse --verify --quiet "refs/tags/v0.4.0" >/dev/null && fail "dry: a tag was created"
[ "$(wc -l < "$STUB_LOG")" = "$before" ] || fail "dry: the bumper was called"
echo "ok: --dry-run creates nothing"

echo "PASS: fleet-release.sh"

if "$here/fleet-release.sh" --no-sign "$tmp/plain/work"; then fail "unsigned tag allowed"; fi
git -C "$tmp/plain/work" remote set-url --push origin https://github.com/webfold-ai/apeiron.git
before=$(wc -l < "$STUB_LOG")
"$here/fleet-release.sh" "$tmp/plain/work" | grep -q 'proposal only' || fail "Apeiron must be proposal-only"
[ "$before" = "$(wc -l < "$STUB_LOG")" ] || fail "managed tag writer invoked"
echo "ok: unsigned option and managed release blocked"
