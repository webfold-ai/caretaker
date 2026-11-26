#!/usr/bin/env bash
# The container entrypoint: clone each repository in FLEET_REPOS, run scripts/fleet-update.sh on a
# working branch, push that branch, and open a pull request for it (or leave the one that is already
# open). It never pushes the default branch; a person (or a policy) merges the PR, and then
# scripts/fleet-release.sh tags the commit the default branch now declares, so the next plan has a tag
# to count from. Without that last step the bump is merged and never released, `caretakers-bump plan`
# keeps planning from a tag that does not exist, and every dependent is left pinning a `rev`.
#
#   FLEET_REPOS    space-separated `owner/name` (or full clone URLs)
#   FLEET_RELEASE_REPOS  optional, same form: repositories the *release* pass covers without the update
#                  pass proposing changes for. Tagging is safe — it only names a version the default
#                  branch already declares — so this can list the whole fleet, while FLEET_REPOS stays the
#                  set the bot proposes pull requests against.
#   FLEET_BRANCH   branch to push (default caretaker/fleet-update)
#   GIT_TOKEN      token for https clone/push and the pull-request API (mounted from a Secret); used via
#                  a credential helper
#   GIT_TOKEN_FILE path of a file holding the token (a mounted Secret file). Preferred over GIT_TOKEN: the
#                  token then never sits in the process environment. Read on demand by the credential
#                  helper and by the API calls (through curl's config on stdin, never an argument).
#   FLEET_API_BASE REST API root for the pull request (default https://api.github.com)
#   FLEET_OPEN_PR  `0` pushes the branch without opening a pull request (default 1)
#   CARETAKER_RUST_CHANNEL   optional: X.Y.Z or `latest`
set -uo pipefail
: "${FLEET_REPOS:?FLEET_REPOS is empty}"
branch="${FLEET_BRANCH:-caretaker/fleet-update}"
base="${FLEET_GIT_BASE:-https://github.com}"
git config --global user.name "${GIT_AUTHOR_NAME:-caretaker}"
git config --global user.email "${GIT_AUTHOR_EMAIL:-caretaker@users.noreply.github.com}"
api="${FLEET_API_BASE:-https://api.github.com}"
if [ -n "${GIT_TOKEN_FILE:-}" ]; then
  export GIT_TOKEN_FILE
  # The helper reads the file each time git asks; the token is never in an argument, a URL or the env.
  git config --global credential.helper '!f() { echo username=x-access-token; printf "password=%s\n" "$(cat "$GIT_TOKEN_FILE")"; }; f'
elif [ -n "${GIT_TOKEN:-}" ]; then
  # The token is read from the environment by the helper; it is never written to a file or a URL.
  git config --global credential.helper '!f() { echo username=x-access-token; echo "password=$GIT_TOKEN"; }; f'
fi

# The token for the API, as a curl config line on stdin (not on the command line, so not in `ps`).
api_auth() {
  if [ -n "${GIT_TOKEN_FILE:-}" ]; then tok="$(cat "$GIT_TOKEN_FILE")"; else tok="${GIT_TOKEN:-}"; fi
  printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/vnd.github+json"\n' "$tok"
}

# `owner/name` of a FLEET_REPOS entry: itself, or the last two path segments of a clone URL.
slug_of() {
  case "$1" in
    *://*) printf '%s' "${1%.git}" | awk -F/ '{print $(NF-1) "/" $NF}' ;;
    *) printf '%s' "$1" ;;
  esac
}

# Open a pull request from $branch into $default unless one is already open. 0 when a PR exists after the call.
open_pr() {
  local slug="$1" default="$2" owner existing resp
  owner="${slug%%/*}"
  existing="$(api_auth | curl -sS -K - "$api/repos/$slug/pulls?state=open&head=$owner:$branch")" \
    || { echo "   could not list pull requests"; return 1; }
  if printf '%s' "$existing" | grep -q '"number"'; then echo "   pull request already open"; return 0; fi
  resp="$(api_auth | curl -sS -K - -X POST "$api/repos/$slug/pulls" \
    -d "{\"title\":\"chore(fleet): caretaker fleet update\",\"head\":\"$branch\",\"base\":\"$default\",\"body\":\"Opened by caretaker fleet-update: refreshed git pins, compiler pins and, where releasable, the version. Review and merge; the next run tags the merged commit.\"}")" \
    || { echo "   could not open the pull request"; return 1; }
  if printf '%s' "$resp" | grep -q '"number"'; then echo "   opened pull request"; return 0; fi
  echo "   pull request not opened: $(printf '%s' "$resp" | head -c 300)"; return 1
}
work="$(mktemp -d)"
failed=0
for repo in $FLEET_REPOS; do
  case "$repo" in *://*) url="$repo" ;; *) url="$base/$repo.git" ;; esac
  dir="$work/$(basename "${repo%.git}")"
  echo "== $repo"
  git clone --quiet "$url" "$dir" || { echo "   clone failed"; failed=1; continue; }
  default="$(git -C "$dir" rev-parse --abbrev-ref HEAD)"
  git -C "$dir" checkout --quiet -B "$branch"
  fleet-update.sh "$dir" || failed=1
  if [ "$(git -C "$dir" rev-list --count "$default..$branch")" -gt 0 ]; then
    # The bot's own branch is rebuilt from the default branch each run; the lease names the tip we saw.
    seen="$(git -C "$dir" ls-remote --heads origin "$branch" | cut -f1)"
    git -C "$dir" push --quiet --force-with-lease="$branch:$seen" origin "$branch" \
      && echo "   pushed $branch ($(git -C "$dir" rev-list --count "$default..$branch") commit(s))" \
      || { echo "   push failed"; failed=1; continue; }
    if [ "${FLEET_OPEN_PR:-1}" != "0" ]; then open_pr "$(slug_of "$repo")" "$default" || failed=1; fi
  else
    echo "   nothing to push"
  fi
  # The pull request only proposes the bump. The release itself is the tag the default branch now
  # declares: made on the merged commit, pushed, and visible to the next plan as the last release.
  fleet-release.sh "$dir" || failed=1
done

# Repositories the update pass does not propose changes for still get their release tag: the tag names a
# version their default branch already declares, so this writes nothing but the tag.
for repo in ${FLEET_RELEASE_REPOS:-}; do
  case "$repo" in *://*) url="$repo" ;; *) url="$base/$repo.git" ;; esac
  dir="$work/$(basename "${repo%.git}")-release"
  echo "== $repo (release)"
  git clone --quiet "$url" "$dir" || { echo "   clone failed"; failed=1; continue; }
  fleet-release.sh "$dir" || failed=1
done
exit "$failed"
