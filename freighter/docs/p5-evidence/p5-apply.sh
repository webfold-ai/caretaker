#!/bin/bash
# P5 apply (the staging guest, as root): serve the OCI surface on freighter-production (port 3100). Idempotent; RECORD OF WHAT RAN on this host's layout
# (/root/deploy/lib.sh helpers, /etc/freighter, systemd units), not a reusable tool. It never touches webfold-freighter (port 3000), its config,
# or freighter-credential, and it never creates the PRODUCTION-PROMOTED marker.
#
# What it changes:
#   1. /etc/freighter/production.yaml : re-rendered by lib.sh render_proof_cfg (the sanctioned renderer) with the extra service.oci block
#      (keys: service.oci.enabled, service.oci.data_dir, service.oci.admission_file) and the filesystem-auth keys (auth_path, auth_tokens_pepper).
#      The previous file is kept once as production.yaml.pre-p5 (mode 0600, never read by this script).
#   2. /etc/freighter/p5/admission.yaml : the pull allow-list (no proxy_file: the proxy cache is NOT configured on this unit).
#   3. /etc/systemd/system/freighter-production.service.d/p5-oci.conf : ExecStart of the clean P4-head oci build.
#   4. systemctl enable freighter-production (it was DISABLED on this guest; the script fails if it is not enabled afterwards).
#   5. /etc/freighter/self/tok-production-oci : a credential for the proofs, minted once through the registration window (0600; never printed).
set -u
umask 077
. /root/deploy/lib.sh
die() { echo "refusing/aborting: $*" >&2; exit 2; }
BIN=/opt/freighter/releases/p4-proxy/freighter
BIN_SHA=009e562769fc619c5fd3bebbf5eb811f48872948cb777e6d1d0791630e086560
UNIT=freighter-production
CFG_P=$CONF/production.yaml; PROD_STATE=/var/lib/freighter-production; PEPPER_P=$CONF/pepper-production
TOKF=$CONF/self/tok-production-oci
OCI_DIR=$PROD_STATE/oci-p5
code() { curl -s -o /dev/null -w '%{http_code}' "$@" || true; }

promoted "$CONF/PRODUCTION-PROMOTED" && die "$CONF/PRODUCTION-PROMOTED exists"
require_classified "$CFG_P" production || exit 2
[ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$BIN_SHA" ] || die "binary sha256 is not the clean P4-head build"
[ "$(strings "$BIN" | grep -c 'with NO admission policy')" -ge 1 ] || die "binary lacks the P4 marker"
[ -s "$PEPPER_P" ] || die "missing pepper"

render() { # registration true|false
  FREIGHTER_SERVICE_EXTRA_PRODUCTION="  oci:
    enabled: true
    data_dir: $OCI_DIR
    admission_file: $CONF/p5/admission.yaml" \
  render_proof_cfg "$CFG_P" 3100 3101 "$PROD_STATE" "$PEPPER_P" freighter-production production "$1"
}
restart() { systemctl daemon-reload; systemctl restart "$UNIT"; sleep 6; systemctl is-active --quiet "$UNIT" || { journalctl -u "$UNIT" -n 8 --no-pager | cut -c1-240; die "$UNIT did not start"; }; }

install -d -m 0755 "$CONF/p5"
install -m 0644 /root/deploy/p5-admission.yaml "$CONF/p5/admission.yaml"
[ -e "$CFG_P.pre-p5" ] || { [ "$(classify_cfg "$CFG_P" production)" = placeholder ] && install -m 0600 "$CFG_P" "$CFG_P.pre-p5" && echo "kept the previous production.yaml as production.yaml.pre-p5 (0600)"; }
d=/etc/systemd/system/$UNIT.service.d; install -d -m 0755 "$d"
install -m 0644 /root/deploy/p5-oci.conf "$d/p5-oci.conf"

# do we already hold a working credential for this state?
need_mint=1
if [ -s "$TOKF" ] && head -c 4 "$TOKF" | grep -q '^fr1_' && systemctl is-active --quiet "$UNIT"; then
  [ "$(printf 'header = "Authorization: Basic %s"\n' "$(printf 'ci:%s' "$(cat "$TOKF")" | base64 -w0)" | curl -s -K - -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/v2/)" = 200 ] && need_mint=0
fi
if [ $need_mint = 1 ]; then
  render true; restart
  c=$(curl -s -o "$TOKF" -w '%{http_code}' --data "username=p5-oci-$(date +%s)" http://127.0.0.1:3100/api/v1/crates/account); chmod 600 "$TOKF"
  echo "mint http=$c token-file-mode=$(stat -c %a "$TOKF") prefix-ok=$(head -c 4 "$TOKF" | grep -c '^fr1_') (token never printed)"
fi
render false; restart
echo "registration closed: $(code --data username=x http://127.0.0.1:3100/api/v1/crates/account) (expect 401)"
p=$(systemctl show -p MainPID --value "$UNIT")
echo "pid=$p exe=$(readlink /proc/$p/exe) running-image sha256=$(sha256sum /proc/$p/exe | cut -d' ' -f1) (expect $BIN_SHA)"
# a service that is running but not enabled works today and silently disappears at the next reboot: enable it and FAIL if it is not enabled
systemctl enable "$UNIT" 2>&1 | sed 's/^/enable: /'
[ "$(systemctl is-enabled "$UNIT" 2>&1)" = enabled ] || die "$UNIT is not enabled after systemctl enable ($(systemctl is-enabled "$UNIT" 2>&1)): it would not come back after a reboot"
echo "is-enabled: $(systemctl is-enabled "$UNIT")"
[ "$(sha256sum /proc/$p/exe | cut -d' ' -f1)" = "$BIN_SHA" ] || die "the running process is not the expected binary"
echo "journal: $(journalctl -u "$UNIT" --since "$(systemctl show -p ActiveEnterTimestamp --value "$UNIT")" --no-pager | grep -o 'oci_enabled=[a-z]*' | tail -1)"
echo "config class: $(classify_cfg "$CFG_P" production)"
echo "config keys present (names only): $(grep -oE '^(  oci:|    enabled|    data_dir|    admission_file|    proxy_file|auth_path|auth_tokens_pepper)' "$CFG_P" | tr -d ' ' | tr '\n' ' ')"
