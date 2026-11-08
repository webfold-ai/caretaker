#!/usr/bin/env bash
# Lock a flake input that this machine cannot fetch from its URL (a private repository) from a
# trusted local checkout of the SAME revision, then restore the real URL in flake.lock.
#
#   scripts/pin-input.sh <input-name> <path-to-checkout>
#   FLAKE_DIR=<dir with flake.nix> scripts/pin-input.sh <input-name> <checkout>   (another repository's flake,
#                                                                                 e.g. to pin `tas-nix` itself)
#
# Why this is safe: flake.lock stores the narHash of the source tree, and Nix refuses any tree
# whose hash differs. The checkout only has to produce the right tree; every builder re-verifies
# the hash, so a wrong or tampered checkout fails closed on first use. No credential is read,
# written or passed on a command line by this script. The credentialed step (cloning the private
# repository) happens before it, in the prefetch job, with a read-only deploy credential that is
# never stored in /nix/store (docs/tas-nix-build.md, "Private dependencies").
set -euo pipefail

name="${1:?usage: pin-input.sh <input-name> <checkout>}"
checkout="$(readlink -f "${2:?usage: pin-input.sh <input-name> <checkout>}")"
here="$(cd "${FLAKE_DIR:-$(dirname "$0")/..}" && pwd)"
cd "$here"

# The URL and rev the flake declares for this input.
# Both spellings: `name = { url = "..."; ... };` and `name.url = "...";`.
decl="$( { grep -A3 -E "^\s*${name} = \{" flake.nix | grep -m1 'url = ';
          grep -m1 -E "^\s*${name}\.url = " flake.nix; } | head -n1 | sed -E 's/.*url = "([^"]+)".*/\1/')"
[ -n "$decl" ] || { echo "input ${name} not found in flake.nix" >&2; exit 2; }
rev="$(sed -E 's/.*[?&]rev=([0-9a-f]{40}).*/\1/' <<<"$decl")"
real_url="$(sed -E 's#^git\+##; s/\?.*$//' <<<"$decl")"
# A flake that lives in a subdirectory of the repository (`?dir=nix`): keep it in the override.
subdir="$(sed -nE 's/.*[?&]dir=([^&"]+).*/\1/p' <<<"$decl")"
[[ "$rev" =~ ^[0-9a-f]{40}$ ]] || { echo "input ${name} must be pinned by rev= in flake.nix" >&2; exit 2; }

actual="$(git -C "$checkout" rev-parse HEAD)"
if [ "$actual" != "$rev" ]; then
  echo "checkout is at ${actual}, flake.nix pins ${rev}: refusing" >&2
  exit 3
fi
if [ -n "$(git -C "$checkout" status --porcelain --untracked-files=no)" ]; then
  echo "checkout has uncommitted changes: refusing (the narHash would not match the rev)" >&2
  exit 3
fi

# Lock with the local checkout standing in for the URL...
nix flake lock --override-input "$name" "git+file://${checkout}?rev=${rev}&shallow=1${subdir:+&dir=${subdir}}" >/dev/null
# ...then put the real URL back, keeping the narHash computed from the checkout.
tmp="$(mktemp)"
jq --arg n "$name" --arg u "$real_url" '
  .nodes[$n].locked.url = $u | .nodes[$n].original.url = $u' flake.lock >"$tmp"
mv "$tmp" flake.lock
echo "pinned ${name} @ ${rev}"
echo "narHash: $(jq -r --arg n "$name" '.nodes[$n].locked.narHash' flake.lock)"
