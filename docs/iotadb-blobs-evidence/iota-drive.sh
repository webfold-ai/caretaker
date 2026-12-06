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
SECRETS="/etc/freighter/self/tok-nix /etc/freighter/self/tok-production /etc/freighter/s3-staging.key /etc/freighter/s3-production.key /etc/freighter/pepper-nix /etc/freighter/pepper-production $C/face.key"
echo "decoy-cmd-$$-value" > $C/decoy-cmd.secret; echo "decoy-env-$$-value" > $C/decoy-env.secret
(bash -c "sleep 8; :" "decoy-cmd-$$-value" &); (DECOY_ENV_VAR="decoy-env-$$-value" bash -c "sleep 8; :" &); sleep 0.3
$D/leak-sample.sh $C/leak-control.out $C/decoy-cmd.secret $C/decoy-env.secret & CP=$!; sleep 4; kill -TERM $CP; wait $CP 2>/dev/null; sleep 0.5
echo "=== sampler positive control (expect hits well above 0): $(cat $C/leak-control.out)"; rm -f $C/decoy-cmd.secret $C/decoy-env.secret $C/leak-control.out
$D/leak-sample.sh $C/leak-p5.out $SECRETS & LP=$!

summ_up() {
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > $C/key-baseline; chmod 600 $C/key-baseline
  printf 'SUMM_WRITE_APIKEY=%s\n' "$(cat $C/key-baseline)" > $C/baseline.env; chmod 600 $C/baseline.env
  systemd-run --quiet --unit=summ-baseline --property=DynamicUser=yes --property=StateDirectory=summ-baseline --property=EnvironmentFile=$C/baseline.env \
    $SUMM serve --listen 127.0.0.1:3500 --data-dir /var/lib/summ-baseline --auth-mode private
  sleep 5
  BP2=$(systemctl show -p MainPID --value summ-baseline)
  echo "    summ up: $(systemctl is-active summ-baseline) pid=$BP2 exe=$(readlink /proc/$BP2/exe)"
}
summ_down() { systemctl stop summ-baseline; rm -rf /var/lib/private/summ-baseline $C/baseline.env $C/key-baseline; }

echo "=== 1. conformance (P1c profile, as-is credential) and 1 GiB push/pull; order WARM-UP(fs) SUMM FS IOTADB IOTADB FS SUMM"
rm -f $W/layer.bin
for run in "warmup:fs" "summ-1:summ" "fs-1:fs" "iotadb-1:iotadb" "iotadb-2:iotadb" "fs-2:fs" "summ-2:summ"; do
  n=${run%%:*}; k=${run#*:}
  if [ $k = summ ]; then
    summ_up
    $D/oci-bench.sh "$n summ-unmodified" http://127.0.0.1:3500 $C/key-baseline $BP2 1024 $W 2>&1 | cut -c1-200
    summ_down
    continue
  fi
  ours_up $n $k
  pid=$(systemctl show -p MainPID --value $UNIT)
  if [ $n != warmup ]; then
    $D/oci-conformance.sh "$n oci=on storage=$k" http://127.0.0.1:3000 $C/tok-p5 $R/report-$n as-is 2>&1 | grep -v '^\[profile\]' | grep -E "runner exit|Ran |SUCCESS|FAIL|junit" | cut -c1-220
  fi
  export KEEP_LAYER=1; [ $n = summ-2 ] && unset KEEP_LAYER
  sync; sleep 2
  $D/oci-bench.sh "$n oci=on storage=$k${n/warmup/ (warm-up, discarded)}" http://127.0.0.1:3000 $C/tok-p5 $pid 1024 $W 2>&1 | cut -c1-200
  if [ $k = iotadb ]; then echo "    [$n] iotadb-server RSS now $(awk '/VmRSS/{print $2}' /proc/$(systemctl show -p MainPID --value iotadb-accept)/status) KB; face data $(du -sm $FACE_DATA | cut -f1) MB; staging dir $(du -sm /var/lib/private/webfold-freighter/oci-p5/blob-staging 2>/dev/null | cut -f1) MB"; fi
  ours_down
done
rm -f $W/layer.bin; unset KEEP_LAYER
echo "    layer.bin after the last run (must be absent): $(ls $W/layer.bin 2>&1 | tail -1)"

echo "=== 2. restart durability against the real face [oci=on storage=iotadb]: push 8 MiB, SIGKILL the face, restart on the same data directory, pull"
ours_up dur iotadb
pid=$(systemctl show -p MainPID --value $UNIT)
KEEP_LAYER=1 $D/oci-bench.sh "dur oci=on storage=iotadb" http://127.0.0.1:3000 $C/tok-p5 $pid 8 $W 2>&1 | cut -c1-200 | tee $R/dur-bench.out
DIG=$(grep -o 'sha256:[0-9a-f]\{64\}' $R/dur-bench.out | head -1)
pull_check() { # label
  got=$(auth_get -o /dev/null -w '%{http_code}' "http://127.0.0.1:3000/v2/bench/layer/blobs/$DIG"); sum=sha256:$(auth_get "http://127.0.0.1:3000/v2/bench/layer/blobs/$DIG" | sha256sum | cut -d' ' -f1)
  echo "    [$1 oci=on storage=iotadb] pull of $DIG: http=$got $([ "$sum" = "$DIG" ] && echo "digest EQUAL" || echo "digest NOT equal")"
}
pull_check "before the kill"
face_kill
pull_check "face down (SIGKILLed)"
face_start
pull_check "after SIGKILL and restart on the same data directory"
systemctl restart $UNIT; sleep 5
pull_check "after the registry restarted too"
echo "--- CONTROL: the face restarted on an EMPTY data directory (must NOT return the blob)"
face_kill; rm -rf $FACE_DATA; mkdir -p $FACE_DATA; chown nobody $FACE_DATA; face_start
pull_check "CONTROL, empty face data directory"
ours_down

echo "=== 3. what DELETE does at the face: removes the name, frees no disk; the offline collector does [oci=on storage=iotadb]"
face_kill; face_start
ours_up gc iotadb
pid=$(systemctl show -p MainPID --value $UNIT)
KEEP_LAYER=1 $D/oci-bench.sh "gc oci=on storage=iotadb" http://127.0.0.1:3000 $C/tok-p5 $pid 256 $W 2>&1 | cut -c1-200 | tee $R/gc-bench.out
DIG=$(grep -o 'sha256:[0-9a-f]\{64\}' $R/gc-bench.out | head -1)
echo "    face data dir after the push: $(du -sm $FACE_DATA | cut -f1) MB"
dc=$(printf 'header = "Authorization: Basic %s"\n' "$(printf 'ci:%s' "$(cat $C/tok-p5)" | base64 -w0)" | curl -s -K - -o /dev/null -w '%{http_code}' -X DELETE "http://127.0.0.1:3000/v2/bench/layer/blobs/$DIG")
echo "    DELETE through the registry: http=$dc; face data dir after the DELETE: $(du -sm $FACE_DATA | cut -f1) MB (no space is freed until the collector runs)"
ours_down; face_stop; sleep 1
$GC $FACE_DATA --dry-run 2>&1 | grep -E "live_blobs|would_remove|files_seen|foreign_files" | sed 's/^/    gc dry-run: /'
N=$($GC $FACE_DATA --dry-run 2>&1 | awk -F= '/^would_remove=/{print $2}')
echo "    would_remove=$N; running the collector with --expect-removed $N (server stopped)"
$GC $FACE_DATA --expect-removed "${N:-0}" 2>&1 | grep -E "removed|live_blobs|foreign" | sed 's/^/    gc: /'
echo "    face data dir after the collector: $(du -sm $FACE_DATA | cut -f1) MB"
rm -f $W/layer.bin

kill -TERM $LP; wait $LP 2>/dev/null; sleep 1
echo "=== secret sampling over the whole run (the face key among the 7 patterns): $(cat $C/leak-p5.out)"
journalctl --since "-3 hours" --no-pager 2>/dev/null | grep -c -F -f $C/face.key | sed 's/^/    face key occurrences in the journal of the last 3 hours: /'
tar -C $R -czf /root/p5-reports.tgz $(cd $R && ls -d report-*) 2>/dev/null; ls -l /root/p5-reports.tgz | awk '{print "reports: "$5" bytes"}'
face_stop; rm -rf $R/report-* $C/leak-p5.out $C/face.key $FACE_DATA $FACE_KLEIS
snap
echo "units: $UNIT $(systemctl is-active $UNIT), production $(systemctl is-active $PROD_UNIT), freighter-s3 $(systemctl is-active freighter-s3), iotadb-accept $(systemctl is-active iotadb-accept 2>&1 | head -1)"
echo IOTA-DONE
