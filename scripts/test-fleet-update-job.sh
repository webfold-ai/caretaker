#!/usr/bin/env bash
# Check of scripts/fleet-update-job.sh on a throwaway bare repository, with a stub `fleet-update.sh` that
# commits one change and a stub `curl` that records the pull-request API calls:
#   - the branch is pushed, never the default branch
#   - a pull request is opened once; a second run (nothing new to push) opens nothing
#   - the token is read from GIT_TOKEN_FILE and is not on any command line
#   - a failing update makes the job exit non-zero
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home"; mkdir -p "$HOME"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$tmp/git/fx" "$tmp/bin" "$tmp/seed"
git init -q --bare -b main "$tmp/git/fx/app.git"
(cd "$tmp/seed" && git init -q -b main && echo 1 > f && git add f && git commit -q -m "feat: initial" \
  && git remote add origin "$tmp/git/fx/app.git" && git push -q origin main)

# stub fleet-update.sh: one commit on the working branch (or fail when STUB_FAIL=1)
cat > "$tmp/bin/fleet-update.sh" <<'STUB'
#!/usr/bin/env bash
[ "${STUB_FAIL:-0}" = 1 ] && exit 1
d="$1"; [ -e "$d/stamp" ] && exit 0
echo bump > "$d/stamp"; git -C "$d" add stamp; git -C "$d" commit -q -m "fix(deps): bump x"
STUB
# stub curl: record the call (arguments and stdin kept apart), answer like the GitHub API
cat > "$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
cfg="$(cat)"
echo "ARGS: $*" >> "$STUB_LOG"
case "$cfg" in *"Bearer "*) echo "AUTH: yes" >> "$STUB_LOG" ;; esac
case "$*" in
  *"-X POST"*) echo "POST" >> "$STUB_LOG"; echo '{"number": 7}' ;;
  *) echo "LIST" >> "$STUB_LOG"; if [ -e "$STUB_OPEN" ]; then echo '[{"number": 7}]'; else echo '[]'; fi ;;
esac
STUB
chmod +x "$tmp/bin/fleet-update.sh" "$tmp/bin/curl"
# stub fleet-release.sh: record that the release pass ran, and on which clone. It is the step that turns
# a merged bump into a tag, so the job must call it on every run, including a run that pushed nothing.
cat > "$tmp/bin/fleet-release.sh" <<'STUB'
#!/usr/bin/env bash
echo "RELEASE: $1" >> "$STUB_LOG"
STUB
chmod +x "$tmp/bin/fleet-release.sh"
export PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/curl.log" STUB_OPEN="$tmp/pr-open"
printf 'tok-secret-123' > "$tmp/token"; chmod 600 "$tmp/token"
export FLEET_REPOS="fx/app" FLEET_GIT_BASE="file://$tmp/git" GIT_TOKEN_FILE="$tmp/token" FLEET_API_BASE="http://api.invalid"

"$here/fleet-update-job.sh" > "$tmp/run1.log" 2>&1 || { cat "$tmp/run1.log"; fail "first run failed"; }
git -C "$tmp/git/fx/app.git" rev-parse --verify -q caretaker/fleet-update >/dev/null || fail "branch was not pushed"
[ "$(git -C "$tmp/git/fx/app.git" rev-parse main)" = "$(git -C "$tmp/seed" rev-parse HEAD)" ] || fail "default branch moved"
grep -q "^POST$" "$tmp/curl.log" || { cat "$tmp/curl.log"; fail "no pull request was opened"; }
grep -q "api.invalid/repos/fx/app/pulls" "$tmp/curl.log" || fail "wrong API path"
grep -q "tok-secret-123" "$tmp/curl.log" && fail "token appeared in a curl argument"
grep -q "AUTH: yes" "$tmp/curl.log" || fail "token not sent through curl's config"
grep -q "^RELEASE: " "$tmp/curl.log" || { cat "$tmp/curl.log"; fail "fleet-release.sh was not run"; }
echo "ok  branch pushed, default untouched, PR opened, token only on stdin"

touch "$tmp/pr-open"; : > "$tmp/curl.log"
"$here/fleet-update-job.sh" > "$tmp/run2.log" 2>&1 || { cat "$tmp/run2.log"; fail "second run failed"; }
grep -q "^POST$" "$tmp/curl.log" && fail "second run opened another pull request"
echo "ok  second run opens nothing"

if STUB_FAIL=1 "$here/fleet-update-job.sh" > "$tmp/run3.log" 2>&1; then fail "a failing update exited 0"; fi
echo "ok  a failing update exits non-zero"
