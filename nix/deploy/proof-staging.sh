#!/bin/bash
# STAGING PROOF with SELF-MINTED AUTH (filesystem-auth-backend). This is NOT the production Cloudflare Access path and
# proves nothing about it. It refuses to run against a production-promoted configuration.
#
# Runs as root on the container that hosts the registry (Debian + systemd, no Nix needed), where:
#   - webfold-freighter.service (from unit-from-module.sh) and freighter-credential.service are installed,
#   - /etc/freighter/ holds, per environment E in {staging,production}: s3-E.key (S3 access key file), pepper-E (24 url-safe base64 chars),
#   - an S3-compatible backend answers on 127.0.0.1:18080/s3/ with buckets freighter-staging and freighter-production,
#   - cargo is at /opt/rust/cargo/bin, and the S3 backend is the systemd unit freighter-s3.
# usage: FREIGHTER_PROOF_SELF_MINTED_AUTH=yes PROOF_BIN=/nix/store/...-freighter-2.0.1/bin/freighter PLAIN_BIN=/path/to/previous/freighter proof-staging.sh
# PROOF_BIN must be built with filesystem-auth-backend (the `freighter-proof` package). Secrets are written to 0600 files and never printed.
set -u
export PATH=/opt/rust/cargo/bin:/usr/sbin:/sbin:/usr/bin:/bin
umask 077
[ "${FREIGHTER_PROOF_SELF_MINTED_AUTH:-}" = yes ] || { echo "refusing: set FREIGHTER_PROOF_SELF_MINTED_AUTH=yes (self-minted auth, not the Cloudflare Access path)"; exit 2; }
: "${PROOF_BIN:?}" "${PLAIN_BIN:?}"
[ ! -e /etc/freighter/PRODUCTION-PROMOTED ] || { echo "refusing: /etc/freighter/PRODUCTION-PROMOTED exists"; exit 2; }
for f in /etc/freighter/nix-staging.yaml /etc/freighter/production.yaml; do
  if [ -e "$f" ] && grep -q '^auth_team_base_url:' "$f" && ! grep -q '^auth_team_base_url: "https://placeholder-' "$f"; then
    echo "refusing: $f carries a non-placeholder Cloudflare Access team URL (a promoted configuration)"; exit 2
  fi
done
rb() { p=$(systemctl show -p MainPID --value "$1"); echo "[$2] $1 active=$(systemctl is-active "$1") pid=$p exe=$(readlink /proc/$p/exe) listeners=$(ss -ltnp | grep -E "pid=$p," | awk '{print $4}' | tr '\n' ' ')"; }
dropin() { d=/etc/systemd/system/$1.service.d; mkdir -p "$d"; printf '[Service]\nExecStart=\nExecStart=%s --private-registry --config %%d/config.yaml\n' "$2" > "$d/proof.conf"; }
fscfg() { # file port metrics statedir pepperfile bucket keyenv registration
  { cat <<Y
# SELF-MINTED AUTH PROOF config (filesystem-auth-backend), not the Cloudflare Access production config
service:
  address: "127.0.0.1:$2"
  metrics_address: "127.0.0.1:$3"
  download_endpoint: "http://127.0.0.1:$2/downloads/{crate}/{version}"
  api_endpoint: "http://127.0.0.1:$2"
  auth_required: true
  allow_registration: $8
index_path: $4/index
auth_path: $4/auth
Y
  printf 'auth_tokens_pepper: "%s"\n' "$(cat "$5")"
  printf 'store:\n  name: "%s"\n  endpoint_url: "http://127.0.0.1:18080/s3/"\n  region: "auto"\n  access_key_id: "%s"\n  access_key_secret: "%s"\n' "$6" "$(cat /etc/freighter/s3-$7.key)" "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"; } > "$1"
  chmod 600 "$1"
}
[ -s /etc/freighter/pepper-nix ] || { head -c 18 /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n' > /etc/freighter/pepper-nix; }
systemctl stop webfold-freighter
# nix staging unit: proof package, registration open only to mint one token
fscfg /etc/freighter/nix-staging.yaml 3000 3001 /var/lib/webfold-freighter /etc/freighter/pepper-nix freighter-staging staging true
dropin webfold-freighter "$PROOF_BIN"
# production-config instance: same nix proof package, its own state/bucket/key/pepper (stopped again at the end)
fscfg /etc/freighter/production.yaml 3100 3101 /var/lib/freighter-production /etc/freighter/pepper-production freighter-production production false
dropin freighter-production "$PROOF_BIN"
systemctl daemon-reload
systemctl restart freighter-credential; systemctl start webfold-freighter freighter-production; sleep 5
rb webfold-freighter "nix proof package"; rb freighter-production "nix proof package, production-config instance"
echo "healthcheck staging $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/healthcheck) production $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/healthcheck)"
code=$(curl -s -o /etc/freighter/self/tok-nix -w '%{http_code}' --data username=ci-nix http://127.0.0.1:3000/api/v1/crates/account); chmod 600 /etc/freighter/self/tok-nix
echo "mint nix-staging token http=$code bytes=$(wc -c < /etc/freighter/self/tok-nix)"
fscfg /etc/freighter/nix-staging.yaml 3000 3001 /var/lib/webfold-freighter /etc/freighter/pepper-nix freighter-staging staging false
systemctl restart freighter-credential; systemctl restart webfold-freighter; sleep 4
echo "register after close: $(curl -s -o /dev/null -w '%{http_code}' --data username=x http://127.0.0.1:3000/api/v1/crates/account)"
W=/var/lib/freighter-client; export CARGO_HOME=$W/cargo RUSTUP_HOME=/opt/rust/rustup
export CARGO_REGISTRIES_FREIGHTER_STAGING_INDEX=sparse+http://127.0.0.1:3000/index/
T=$(cat /etc/freighter/self/tok-nix); PT=$(cat /etc/freighter/self/tok-production)
dl() { curl -s -o /dev/null -w '%{http_code} %{size_download}B' -H "Authorization: $T" http://127.0.0.1:3000/downloads/synthetic-fixture-crate/0.3.0; }
cd $W/pub && sed -i 's/^version = .*/version = "0.3.0"/' Cargo.toml
echo "== publish 0.3.0 (nix-staging token)"; CARGO_REGISTRIES_FREIGHTER_STAGING_TOKEN="$T" cargo publish --registry freighter-staging --allow-dirty --no-verify 2>&1 | grep -E "Published|error" | cut -c1-140
echo "== publish 0.3.1 with PRODUCTION token"; sed -i 's/^version = .*/version = "0.3.1"/' Cargo.toml; CARGO_REGISTRIES_FREIGHTER_STAGING_TOKEN="$PT" cargo publish --registry freighter-staging --allow-dirty --no-verify 2>&1 | grep -E "Published|got 40" | cut -c1-120
cd $W/consumer; rm -rf Cargo.lock $CARGO_HOME/registry; sed -i 's/version = "=0.2.0", registry/version = "=0.3.0", registry/' Cargo.toml
echo "== resolve+download"; CARGO_REGISTRIES_FREIGHTER_STAGING_TOKEN="$T" cargo fetch 2>&1 | grep -E "Downloaded|error" | cut -c1-120; grep -A1 'name = "synthetic-fixture-crate"' Cargo.lock | tail -1
echo "direct download: $(dl)"
echo "== cross-env: nix-staging tok->prod index $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: $T" http://127.0.0.1:3100/index/config.json); prod tok->nix-staging index $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: $PT" http://127.0.0.1:3000/index/config.json); prod tok->staging download $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: $PT" http://127.0.0.1:3000/downloads/synthetic-fixture-crate/0.3.0); no token $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/downloads/synthetic-fixture-crate/0.3.0)"
echo "== restart registry"; a=$(systemctl show -p MainPID --value webfold-freighter); systemctl restart webfold-freighter; sleep 4; rb webfold-freighter "after restart (was pid $a)"; echo "download: $(dl)"
echo "== restart S3 + registry"; a=$(systemctl show -p MainPID --value freighter-s3); systemctl restart freighter-s3; sleep 6; systemctl restart webfold-freighter; sleep 4; echo "s3 pid $a -> $(systemctl show -p MainPID --value freighter-s3)"; rb webfold-freighter "after s3+registry restart"; echo "download: $(dl)"
echo "== ROLLBACK to the previous plain build (e1b9383 fs-auth, /opt/freighter/releases/e1b9383-fsauth)"
dropin webfold-freighter "$PLAIN_BIN"; systemctl daemon-reload; systemctl restart webfold-freighter; sleep 4; rb webfold-freighter "rolled back to plain build"; echo "download on plain build: $(dl)"
echo "== FORWARD again to the nix proof package"
dropin webfold-freighter "$PROOF_BIN"; systemctl daemon-reload; systemctl restart webfold-freighter; sleep 4; rb webfold-freighter "forward to nix store build"; echo "download on nix build: $(dl)"
systemctl stop freighter-production
echo "production stopped: $(systemctl is-active freighter-production)"
# restore the module configuration (Cloudflare Access values are placeholders) and drop the proof drop-ins
rm -rf /etc/systemd/system/webfold-freighter.service.d /etc/systemd/system/freighter-production.service.d
echo "proof finished: remove the proof drop-ins done; re-render the Cloudflare Access (placeholder or real) /etc/freighter/nix-staging.yaml and production.yaml, then: systemctl daemon-reload && systemctl restart freighter-credential webfold-freighter"
