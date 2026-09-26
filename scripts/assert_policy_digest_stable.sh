#!/usr/bin/env bash
# scripts/assert_policy_digest_stable.sh
#
# Rank-0 helper: assert the embedded policy bundle digest in this
# commit matches the digest recorded in `docs/COMPLIANCE.md`
# §11.3. A change to the policy bundle MUST be deliberate — the
# auditor expects §3.2 authorizer verdicts to carry a `policy_digest`
# that they can cross-check against the docs.

set -euo pipefail

INPUT="${1:-/dev/stdin}"
DIGEST=$(jq -r '.digest // empty' <"$INPUT")
if [[ -z "$DIGEST" ]]; then
    echo "FAIL: no digest field in $INPUT" >&2
    exit 1
fi

# Locate the documented expected digest. The compliance spec pins the
# digest immediately after the policy-bundle definition (§6.1 in
# `docs/COMPLIANCE.md`). We extract the first `policy_digest = ...`
# line and trust only an exact-match for now; a future audit-trail
# improvement would diff-on-PR-with-policy-change.
EXPECTED=$(grep -oE 'policy[_ ]digest[^=]*= ?[a-z0-9]+' docs/COMPLIANCE.md \
    | head -1 \
    | grep -oE '[a-z0-9]{40,}' \
    | tail -1)

if [[ -z "$EXPECTED" ]]; then
    # First-run / doc-not-yet-pinned case. Warn but don't fail; this
    # branch is for the bootstrapping of the policy itself.
    echo "WARN: docs/COMPLIANCE.md has no pinned policy digest; skipping assertion"
    echo "OK: $DIGEST"
    exit 0
fi

if [[ "$DIGEST" != "$EXPECTED" ]]; then
    echo "FAIL: embedded policy digest $DIGEST != documented $EXPECTED" >&2
    echo "      Either the policy bundle changed (update docs first) or" >&2
    echo "      docs was updated (rerun caretakerctl policy digest)." >&2
    exit 2
fi
echo "OK: policy digest matches documentation: $DIGEST"
