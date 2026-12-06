#!/bin/bash
# IotaDbBlobBackend acceptance driver (item 202, P2 acceptance), runs on the staging host as root.
# RECORD OF WHAT RAN, not a reusable tool: it names this host's layout. Self-minted auth only (not the Cloudflare Access path). No production step.
# Three columns, same host, same 1 GiB layer file, run order SUMM FS IOTADB IOTADB FS SUMM after a discarded warm-up, so order cannot explain a difference:
#   summ     = unmodified upstream summ 1b1604b9 (private mode, defaults), the P1c baseline
#   fs       = Freighter built from this branch, service.oci.blob_backend: fs   (every receipt line says oci=on storage=fs)
#   iotadb   = the same Freighter binary, blob_backend: iotadb over the REAL iotadb-server of the commit named below (every line oci=on storage=iotadb)
# The iotadb-server and iotadb-mint-key binaries are the ones built in my own target dir from iotadb main; their sha256 are checked against the values
# the caller passes in IOTADB_SERVER_SHA / IOTADB_MINT_SHA before anything runs. The face key is minted into a 0600 file and reaches Freighter as a systemd
# credential file; it is never on a command line or in an environment, and the sampler counts it among its patterns.
export PATH=/opt/rust/cargo/bin:/usr/sbin:/sbin:/usr/bin:/bin RUSTUP_HOME=/opt/rust/rustup
export FREIGHTER_PROOF_SELF_MINTED_AUTH=yes FREIGHTER_PEPPER_STAGING=/etc/freighter/pepper-nix FREIGHTER_TOKEN_STAGING=/etc/freighter/self/tok-nix FREIGHTER_S3_UNIT=freighter-s3 FREIGHTER_CLIENT_DIR=/var/lib/freighter-client
D=/root/deploy
. $D/lib.sh
FRT=/opt/freighter/releases/p5-iotadb/freighter
SUMM=/opt/freighter/releases/summ-upstream/summ
FACE=/opt/iotadb-accept/iotadb-server
MINT=/opt/iotadb-accept/iotadb-mint-key
GC=/opt/iotadb-accept/iotadb-blob-gc
UNIT=webfold-freighter; PROD_UNIT=freighter-production; CRED_UNIT=freighter-credential
CFG_S=$CONF/nix-staging.yaml; CFG_P=$CONF/production.yaml
STATE=/var/lib/webfold-freighter; PEPPER_S=$FREIGHTER_PEPPER_STAGING
C=/root/conf; R=/root/iota-run; W=/var/lib/freighter-bench
FACE_DATA=/var/lib/iotadb-accept; FACE_KLEIS=/var/lib/iotadb-accept-kleis
HP=28181; RP=26479; PP=25533; BP=29100
mkdir -p $C $R $W; chmod 700 $C $R $W
snap() { echo "    [df -m /: $(df -m / | tail -1 | awk '{print $4}') MB free]"; }
echo "=== host $(hostname): freighter(branch) $(sha256sum $FRT | cut -c1-16)...; summ $(sha256sum $SUMM | cut -c1-16)...; iotadb-server $(sha256sum $FACE | cut -d' ' -f1); mint $(sha256sum $MINT | cut -d' ' -f1); gc $(sha256sum $GC | cut -d' ' -f1)"; snap
[ "$(sha256sum $FACE | cut -d' ' -f1)" = "${IOTADB_SERVER_SHA:?}" ] || { echo "refusing: iotadb-server is not the binary that was built (sha256 differs)"; exit 2; }
[ "$(sha256sum $MINT | cut -d' ' -f1)" = "${IOTADB_MINT_SHA:?}" ] || { echo "refusing: iotadb-mint-key is not the binary that was built"; exit 2; }
echo "    iotadb commit named by the caller: ${IOTADB_COMMIT:?}; build: ${IOTADB_BUILD_NOTE:?}"
promoted "$CONF/PRODUCTION-PROMOTED" && { echo "refusing: promoted marker"; exit 2; }
require_classified "$CFG_S" staging || exit 2; require_classified "$CFG_P" production || exit 2

# ---------------- the face ----------------
face_mint() {
  rm -rf $FACE_KLEIS $FACE_DATA; rm -f $C/face.key; mkdir -p $FACE_KLEIS $FACE_DATA
  $MINT $FACE_KLEIS accept-tenant freighter $C/face.key > $R/mint.out 2>&1; echo "    mint rc=$? (output $(wc -c < $R/mint.out) bytes, not shown)"; chmod 600 $C/face.key
  chown -R nobody $FACE_KLEIS $FACE_DATA
}
face_start() {
  systemd-run --quiet --unit=iotadb-accept --property=User=nobody --property=WorkingDirectory=$FACE_DATA \
    --setenv=IOTADB_DATA_DIR=$FACE_DATA --setenv=IOTADB_KLEIS_DIR=$FACE_KLEIS --setenv=IOTADB_AUTH_TENANT=accept-tenant --setenv=IOTADB_BLOB_PORT=$BP \
    $FACE $HP $RP $PP
  for i in $(seq 1 60); do (exec 3<>/dev/tcp/127.0.0.1/$BP) 2>/dev/null && break; sleep 0.5; done
  echo "    face up: $(systemctl is-active iotadb-accept) pid=$(systemctl show -p MainPID --value iotadb-accept) exe=$(readlink /proc/$(systemctl show -p MainPID --value iotadb-accept)/exe) listeners=$(ss -ltnp | grep "pid=$(systemctl show -p MainPID --value iotadb-accept)," | awk '{print $4}' | tr '\n' ' ')"
}
face_kill() { systemctl kill --signal=SIGKILL iotadb-accept; sleep 1; systemctl reset-failed iotadb-accept 2>/dev/null; echo "    face SIGKILLed: $(systemctl is-active iotadb-accept 2>&1 | head -1)"; }
face_stop() { systemctl stop iotadb-accept 2>/dev/null; systemctl reset-failed iotadb-accept 2>/dev/null; }

# ---------------- Freighter, blob_backend fs|iotadb ----------------
ours_up() { # label backend
  systemctl stop $UNIT $PROD_UNIT 2>/dev/null; rm -rf /var/lib/private/webfold-freighter/oci-p5
  if [ "$2" = iotadb ]; then
    EXTRA="  oci:
    enabled: true
    data_dir: $STATE/oci-p5
    blob_backend: iotadb
    iotadb_blob_url: http://127.0.0.1:$BP
    iotadb_blob_key_file: /var/lib/$UNIT/iotadb-blob.key"
    # systemd hands the credential over as a root-owned 0440 file with an ACL for the service user: the backend (rightly) refuses a key file with group
    # or other permission bits, so the unit copies it, as its own user, into a 0600 file in its state directory before it starts.
    CRED="LoadCredential=iotadb-blob-key:$C/face.key
ExecStartPre=/bin/sh -c 'umask 077; cat \$CREDENTIALS_DIRECTORY/iotadb-blob-key > %S/$UNIT/iotadb-blob.key'"
  else
    EXTRA="  oci:
    enabled: true
    data_dir: $STATE/oci-p5"
    CRED=""
  fi
  FREIGHTER_SERVICE_EXTRA_STAGING="$EXTRA" render_proof_cfg $CFG_S 3000 3001 $STATE $PEPPER_S freighter-staging staging true
  d=/etc/systemd/system/$UNIT.service.d; mkdir -p $d
  printf '[Service]\nExecStart=\nExecStart=%s --private-registry --config %%d/config.yaml\n%s\n' "$FRT" "$CRED" > $d/p5.conf
  systemctl daemon-reload; systemctl restart $CRED_UNIT; systemctl start $UNIT; sleep 6
  c=$(curl -s -o $C/tok-p5 -w '%{http_code}' --data username=p5-$(date +%s)-$RANDOM http://127.0.0.1:3000/api/v1/crates/account); chmod 600 $C/tok-p5
  FREIGHTER_SERVICE_EXTRA_STAGING="$EXTRA" render_proof_cfg $CFG_S 3000 3001 $STATE $PEPPER_S freighter-staging staging false
  systemctl restart $CRED_UNIT; systemctl restart $UNIT; sleep 5
  echo "    up [$1 oci=on storage=$2]: mint http=$c pid=$(systemctl show -p MainPID --value $UNIT) exe=$(readlink /proc/$(systemctl show -p MainPID --value $UNIT)/exe) $(journalctl -u $UNIT -n 60 --no-pager | grep -o 'oci_enabled=[a-z]* oci_blob_backend=[A-Za-z]*' | tail -1)"
}
ours_down() {
  systemctl stop $UNIT; rm -rf /etc/systemd/system/$UNIT.service.d
  render_placeholder_cfg $CFG_S 3000 3001 $STATE freighter-staging staging
  systemctl daemon-reload; systemctl restart $CRED_UNIT; systemctl restart $UNIT; systemctl start $PROD_UNIT; sleep 3
  rm -rf /var/lib/private/webfold-freighter/oci-p5; rm -f $C/tok-p5
}
auth_get() { printf 'header = "Authorization: Basic %s"\n' "$(printf 'ci:%s' "$(cat $C/tok-p5)" | base64 -w0)" | curl -s -K - "$@"; }

face_mint; face_start
echo "=== 3. deleting and the offline collector [oci=on storage=iotadb]: a registry DELETE keeps the bytes (it drops the repository's membership; the lifted purge that would delete unreferenced blobs is not mounted); only a delete AT THE FACE plus the offline collector gives the disk back"
rm -f $W/layer.bin
ours_up gc iotadb
pid=$(systemctl show -p MainPID --value $UNIT)
KEEP_LAYER=1 $D/oci-bench.sh "gc oci=on storage=iotadb" http://127.0.0.1:3000 $C/tok-p5 $pid 256 $W 2>&1 | cut -c1-200 | tee $R/gc-bench.out
DIG=$(grep -o 'sha256:[0-9a-f]\{64\}' $R/gc-bench.out | head -1)
echo "    face data dir after the push: $(du -sm $FACE_DATA | cut -f1) MB"
dc=$(printf 'header = "Authorization: Basic %s"\n' "$(printf 'ci:%s' "$(cat $C/tok-p5)" | base64 -w0)" | curl -s -K - -o /dev/null -w '%{http_code}' -X DELETE "http://127.0.0.1:3000/v2/bench/layer/blobs/$DIG")
echo "    DELETE through the registry: http=$dc; then HEAD at the registry: $(printf 'header = "Authorization: Basic %s"\n' "$(printf 'ci:%s' "$(cat $C/tok-p5)" | base64 -w0)" | curl -s -K - -o /dev/null -w '%{http_code}' -I "http://127.0.0.1:3000/v2/bench/layer/blobs/$DIG"); HEAD at the FACE: $(printf 'header = "Authorization: Bearer %s"\n' "$(cat $C/face.key)" | curl -s -K - -o /dev/null -w '%{http_code}' -I "http://127.0.0.1:$BP/blob/oci/blobs/sha256-${DIG#sha256:}") (200 = the face still holds the blob); face data dir: $(du -sm $FACE_DATA | cut -f1) MB"
echo "--- a second blob (8 MiB) is pushed and KEPT, so the face still has live names when the collector runs (it refuses a store whose journal names no blob at all)"
rm -f $W/layer.bin
$D/oci-bench.sh "keeper oci=on storage=iotadb" http://127.0.0.1:3000 $C/tok-p5 $pid 8 $W 2>&1 | cut -c1-200 | grep -E "push:|assertions"
ours_down; face_stop; sleep 1
$GC $FACE_DATA --dry-run 2>&1 | grep -E "live_blobs|would_remove|files_seen" | sed 's/^/    gc dry-run after the registry DELETE: /'
echo "--- now an operator deletes the name AT THE FACE (key from a 0600 file, on curl's stdin), then the collector runs with the server stopped"
face_start
echo "    DELETE at the face: http=$(printf 'header = "Authorization: Bearer %s"\n' "$(cat $C/face.key)" | curl -s -K - -o /dev/null -w '%{http_code}' -X DELETE "http://127.0.0.1:$BP/blob/oci/blobs/sha256-${DIG#sha256:}"); HEAD at the face afterwards: $(printf 'header = "Authorization: Bearer %s"\n' "$(cat $C/face.key)" | curl -s -K - -o /dev/null -w '%{http_code}' -I "http://127.0.0.1:$BP/blob/oci/blobs/sha256-${DIG#sha256:}"); face data dir: $(du -sm $FACE_DATA | cut -f1) MB (no space freed yet)"
face_stop; sleep 1
$GC $FACE_DATA --dry-run 2>&1 | grep -E "live_blobs|would_remove|files_seen|foreign_files" | sed 's/^/    gc dry-run: /'
N=$($GC $FACE_DATA --dry-run 2>&1 | awk -F= '/^would_remove=/{print $2}')
echo "    would_remove=$N; running the collector with --expect-removed $N (server stopped)"
$GC $FACE_DATA --expect-removed "${N:-0}" 2>&1 | grep -E "removed|live_blobs|foreign" | sed 's/^/    gc: /'
echo "    face data dir after the collector: $(du -sm $FACE_DATA | cut -f1) MB"
rm -f $W/layer.bin; face_stop; rm -rf $FACE_DATA $FACE_KLEIS $C/face.key $R/*
echo IOTA-GC-DONE
