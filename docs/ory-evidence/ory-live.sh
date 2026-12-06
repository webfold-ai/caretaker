#!/bin/bash
# Live check of the Ory auth backend on CT595 (run as root on the guest: `bash docs/p5-evidence/ct595.sh < docs/ory-evidence/ory-live.sh`).
# The transcript is the receipt. NOTHING here prints a token or a key: tokens live in 0600 files and reach curl through `-H @file`.
#
# What it touches on the guest (and nothing else; no existing unit, drop-in, config or port is changed):
#   /opt/freighter/releases/ory-auth/{freighter,ory_stub_issuer}   the two binaries (uploaded by the operator beforehand)
#   /var/lib/freighter-ory-live/                                    scratch: configs (0600), token header files (0600), logs, OCI data; removed at the end
#   two throw-away processes on loopback: port 3200 (issuer = the REAL https://auth.webfold.ai) and port 3210 (issuer = the local stub on :3300)
#
# Instance A proves the real issuer's JWKS is fetched and used. A REAL token is NOT used (minting one needs the client secret, an owner-held
# value this script must not read); instead a token signed by a stub key must be refused as `unknown_signing_key`, which can only happen AFTER a
# successful JWKS fetch from auth.webfold.ai (an unreachable issuer would be a 500). Instance B runs the full matrix against a local issuer stub.
set -u
umask 077
BIN=/opt/freighter/releases/ory-auth/freighter
STUB=/opt/freighter/releases/ory-auth/ory_stub_issuer
W=/var/lib/freighter-ory-live
. /root/deploy/lib.sh   # the guest's sanctioned renderer: it reads the store credentials itself and never prints them
fail=0
ok() { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
cleanup() { pkill -f "$W/" 2>/dev/null; pkill -f "$STUB" 2>/dev/null; sleep 1; rm -rf "$W"; }
trap cleanup EXIT
rm -rf "$W"; mkdir -p "$W/oci-a" "$W/oci-b" "$W/tok" "$W/idx-a" "$W/idx-b"; chmod 700 "$W"
echo "== binaries"; sha256sum "$BIN" "$STUB" | awk '{print $1"  "$2}'
echo "uname: $(uname -r)   date: $(date -u +%FT%TZ)"

# a config: the renderer for the store section (secrets stay inside), then swap the auth keys for ours
cfg() { # file port metrics idxdir ocidir issuer audience subjects
  printf 'dummy-not-a-secret\n' > "$W/pepper"
  FREIGHTER_SERVICE_EXTRA_PRODUCTION="  oci:
    enabled: true
    data_dir: $5" render_proof_cfg "$1" "$2" "$3" "$4" "$W/pepper" freighter-production production false
  sed -i -e '/^# SELF-MINTED/d' -e '/^auth_path:/d' -e '/^auth_tokens_pepper:/d' "$1"
  printf 'auth_issuer: "%s"\nauth_audience: "%s"\nauth_publish_subjects: [%s]\n' "$6" "$7" "$8" >> "$1"
}
code() { curl -s -o "$W/body" -w '%{http_code}' "$@"; }
show() { head -c 140 "$W/body" | tr '\n' ' '; }

# ---------------- stub issuer (writes the header files) ----------------
"$STUB" 3300 freighter-live-check "$W/tok" > "$W/stub.log" 2>&1 &
sleep 2
echo "stub issuer: $(tr '\n' ' ' < "$W/stub.log" | cut -c1-200)"
ls -l "$W/tok" | awk '{print $1, $NF}' | tail -n +2

# ---------------- instance A: the REAL issuer ----------------
cfg "$W/a.yaml" 3200 3201 "$W/idx-a" "$W/oci-a" "https://auth.webfold.ai" freighter-live-check ""
nohup "$BIN" -c "$W/a.yaml" > "$W/a.log" 2>&1 &
sleep 5
A=http://127.0.0.1:3200
echo; echo "== A: issuer = https://auth.webfold.ai (real), audience = freighter-live-check"
printf 'Authorization: Bearer not-a-jwt\n' > "$W/tok/garbage"
for pair in "none:" "garbage:@$W/tok/garbage" "stub-signed(wrong key):@$W/tok/wrong-key"; do
  name=${pair%%:*}; h=${pair#*:}; args=(); [ -n "$h" ] && args=(-H "$h")
  c1=$(code "${args[@]}" "$A/index/cr/at/crate"); b1=$(show)
  c2=$(code "${args[@]}" "$A/v2/"); b2=$(show)
  echo "  [$name] cargo -> $c1 $b1"; echo "  [$name] oci   -> $c2 $b2"
done
c=$(code "$A/healthcheck"); echo "  /healthcheck -> $c $(show)"
# discriminator: a stub-signed token is `unknown_signing_key` only if the real JWKS was fetched (a failed fetch with no keys is a 500)
c=$(code -H "@$W/tok/wrong-key" "$A/index/cr/at/crate")
if [ "$c" = 401 ] && grep -q unknown_signing_key "$W/body"; then ok "A: real JWKS fetched from auth.webfold.ai; a token not signed by its keys is refused as unknown_signing_key (cargo)"; else bad "A: expected 401 unknown_signing_key, got $c $(show)"; fi
c=$(code -H "@$W/tok/wrong-key" "$A/v2/")
if [ "$c" = 401 ] && grep -q unknown_signing_key "$W/body"; then ok "A: same on the OCI surface"; else bad "A oci: $c $(show)"; fi
c=$(code "$A/index/cr/at/crate"); grep -q token_absent "$W/body" && [ "$c" = 401 ] && ok "A: no token -> 401 token_absent (cargo)" || bad "A none cargo: $c"
c=$(code "$A/v2/"); grep -q token_absent "$W/body" && [ "$c" = 401 ] && ok "A: no token -> 401 token_absent (oci)" || bad "A none oci: $c"
echo "  NOT DONE: a token minted by auth.webfold.ai (needs the client secret, an owner-held value). Acceptance of a REAL token is unproven here."
pkill -f "$W/a.yaml"

# ---------------- instance B: local issuer stub, full matrix ----------------
cfg "$W/b.yaml" 3210 3211 "$W/idx-b" "$W/oci-b" "http://127.0.0.1:3300" freighter-live-check '"stub-publisher"'
nohup "$BIN" -c "$W/b.yaml" > "$W/b.log" 2>&1 &
sleep 5
B=http://127.0.0.1:3210
echo; echo "== B: issuer = local stub http://127.0.0.1:3300, audience = freighter-live-check, publish subjects = [stub-publisher]"
tok=$(sed 's/^Authorization: Bearer //' "$W/tok/good"); printf 'Authorization: Basic %s\n' "$(printf 'ci:%s' "$tok" | base64 -w0)" > "$W/tok/good-basic"; unset tok
row() { # name header-file expected-cargo expected-oci expected-name
  local args=(); [ -n "$2" ] && args=(-H "@$W/tok/$2")
  c1=$(code "${args[@]}" "$B/index/cr/at/crate"); n1=$(tr -d '\n' < "$W/body" | head -c 100)
  c2=$(code "${args[@]}" "$B/v2/"); n2=$(tr -d '\n' < "$W/body" | head -c 100)
  if [ "$c1" = "$3" ] && [ "$c2" = "$4" ] && { [ -z "$5" ] || { echo "$n1" | grep -q "$5" && echo "$n2" | grep -q "$5"; }; }; then ok "B: $1: cargo $c1, oci $c2 ${5:+(both name $5)}"; else bad "B: $1: cargo $c1 [$n1], oci $c2 [$n2]"; fi
}
row "token minted by the issuer"       good            404 200 ""
c=$(code -H "@$W/tok/good-basic" "$B/v2/"); [ "$c" = 200 ] && ok "B: the same token as the Basic password: oci 200 (Cargo never sends Basic; its credential is the bare or Bearer token, covered by the rows above)" || bad "B: basic -> $c"
row "signed by the wrong key"          wrong-key       401 401 bad_signature
row "wrong issuer"                     wrong-issuer    401 401 wrong_issuer
row "wrong audience"                   wrong-audience  401 401 wrong_audience
row "expired"                          expired         401 401 token_expired
row "no token"                         ""              401 401 token_absent
echo "  (cargo 404 = authenticated, crate not in the empty index; oci 200 = /v2/ ping authenticated)"
# publish needs the allow-listed subject: a reader may pull but not push; the publisher may start an upload
c=$(code -X POST -H "@$W/tok/good" "$B/v2/live/check/blobs/uploads/"); [ "$c" = 403 ] && ok "B: reader token, OCI push -> 403" || bad "B: reader push -> $c $(show)"
c=$(code -X POST -H "@$W/tok/good-publisher" "$B/v2/live/check/blobs/uploads/"); [ "$c" = 202 ] && ok "B: allow-listed publisher token, OCI push -> 202" || bad "B: publisher push -> $c $(show)"
# the token never appears in logs
leak=0; for f in good good-publisher wrong-key expired; do t=$(sed 's/^Authorization: Bearer //' "$W/tok/$f"); grep -qF "$t" "$W/a.log" "$W/b.log" "$W/stub.log" && leak=1; journalctl --since '-10min' --no-pager 2>/dev/null | grep -qF "$t" && leak=1; done
[ $leak = 0 ] && ok "no token appears in the instance logs, the stub log or the last 10 min of the journal" || bad "a token leaked into a log"
ps -eo args | grep -F -- "$W" | grep -v grep | grep -qiE 'bearer|eyJ' && bad "token on a command line" || ok "no token on any command line"
echo; [ $fail = 0 ] && echo "ORY LIVE CHECK PASSED (A: real issuer JWKS, refusals only; B: local stub issuer, full matrix)" || echo "ORY LIVE CHECK FAILED"
exit $fail
