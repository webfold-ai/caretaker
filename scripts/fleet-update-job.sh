#!/usr/bin/env bash
# The container entrypoint: clone each repository in FLEET_REPOS, run scripts/fleet-update.sh on a
# working branch, and push that branch. It never pushes the default branch; a person (or a policy)
# merges the branch, and the release tag is made by the next run on the merged commit.
#
#   FLEET_REPOS    space-separated `owner/name` (or full clone URLs)
#   FLEET_BRANCH   branch to push (default caretaker/fleet-update)
#   GIT_TOKEN      token for https clone/push (mounted from a Secret); used via a credential helper
#   CARETAKER_RUST_CHANNEL   optional: X.Y.Z or `latest`
set -uo pipefail
: "${FLEET_REPOS:?FLEET_REPOS is empty}"
branch="${FLEET_BRANCH:-caretaker/fleet-update}"
base="${FLEET_GIT_BASE:-https://github.com}"
git config --global user.name "${GIT_AUTHOR_NAME:-caretaker}"
git config --global user.email "${GIT_AUTHOR_EMAIL:-caretaker@users.noreply.github.com}"
if [ -n "${GIT_TOKEN:-}" ]; then
  # The token is read from the environment by the helper; it is never written to a file or a URL.
  git config --global credential.helper '!f() { echo username=x-access-token; echo "password=$GIT_TOKEN"; }; f'
fi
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
      || { echo "   push failed"; failed=1; }
  else
    echo "   nothing to push"
  fi
done
exit "$failed"
