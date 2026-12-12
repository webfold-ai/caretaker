#!/bin/bash
# P5 proof (the staging guest, as root): the OCI surface answers on freighter-production, port 3100. The transcript is the receipt.
# Auth is SELF-MINTED (filesystem auth backend), not the Cloudflare Access path. Client = curl (no skopeo/crane/docker on the guest).
# The credential is read from a 0600 file and sent through `curl -K -` (a config on stdin): it is never on a command line or in the environment.
# usage: p5-prove.sh <part>   part = before-restart | after-restart | admission
set -u
umask 077
UNIT=freighter-production; U=http://127.0.0.1:3100; TOKF=/etc/freighter/self/tok-production-oci
W=/var/lib/freighter-p5-work; mkdir -p $W; chmod 700 $W
B64=$(printf 'ci:%s' "$(cat $TOKF)" | base64 -w0)
rq() { printf 'header = "Authorization: Basic %s"\n' "$B64" | curl -s -K - "$@"; }
hdrs() { tr -d '\r' < "$1" | sed -n '1p;/^[Ww][Ww][Ww]-[Aa]uthenticate/p;/^[Dd]ocker-content-digest/p;/^[Cc]ontent-length/p;/^[Cc]ontent-type/p;/^[Ll]ocation/p;/^[Oo]ci-/p;/^[Aa]ccept-ranges/p'; }
# repo/name the image is pushed to
GOOD=p5/hello; DENIED=p5-denied/hello
M=$W/manifest.json; LAYER=$W/layer.tar.gz; CFG=$W/config.json

build() { # a small REAL image: one layer holding one file, an OCI config with the layer's diff_id, a manifest naming both
  mkdir -p $W/rootfs/etc; printf 'p5 staging hello %s\n' "marker" > $W/rootfs/etc/p5-hello.txt
  tar --sort=name --mtime='2026-01-01 00:00:00' --owner=0 --group=0 --numeric-owner -cf $W/layer.tar -C $W/rootfs etc
  gzip -n -c $W/layer.tar > $LAYER
  DIFF=sha256:$(sha256sum $W/layer.tar | cut -d' ' -f1); LD=sha256:$(sha256sum $LAYER | cut -d' ' -f1)
  printf '{"architecture":"amd64","os":"linux","config":{"Cmd":["/bin/true"]},"rootfs":{"type":"layers","diff_ids":["%s"]}}' "$DIFF" > $CFG
  CD=sha256:$(sha256sum $CFG | cut -d' ' -f1)
  printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%s},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"%s","size":%s}]}' "$CD" "$(wc -c < $CFG)" "$LD" "$(wc -c < $LAYER)" > $M
  MD=sha256:$(sha256sum $M | cut -d' ' -f1)
}
push_blob() { # repo file digest -> prints http status
  local loc; loc=$(rq -s -D - -o /dev/null -X POST "$U/v2/$1/blobs/uploads/" | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')
  rq -o /dev/null -w '%{http_code}' -X PUT -H 'Content-Type: application/octet-stream' -T "$2" "$U${loc}?digest=$3"
}
push_image() { # repo tag
  echo "    push config blob  -> $(push_blob $1 $CFG $CD)   ($CD)"
  echo "    push layer blob   -> $(push_blob $1 $LAYER $LD)   ($LD)"
  echo "    push manifest PUT $1:$2 -> $(rq -o /dev/null -w '%{http_code}' -X PUT -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' -T $M "$U/v2/$1/manifests/$2")   ($MD)"
}
pull_by_digest() { # repo label  -> verifies every object hashes to the digest it was requested by
  local repo=$1 label=$2 bad=0 st got d
  st=$(rq -o $W/pm.json -D $W/pm.h -w '%{http_code}' -H 'Accept: application/vnd.oci.image.manifest.v1+json' "$U/v2/$repo/manifests/$MD")
  got=sha256:$(sha256sum < $W/pm.json | cut -d' ' -f1)
  echo "    [$label] GET $repo/manifests/<digest> -> $st; Docker-Content-Digest: $(tr -d '\r' < $W/pm.h | awk 'tolower($1)=="docker-content-digest:"{print $2}'); body hashes to $got $( [ "$got" = "$MD" ] && echo '(EQUAL to the requested digest)' || { echo '(MISMATCH)'; bad=1; })"
  for d in $(grep -o 'sha256:[0-9a-f]\{64\}' $W/pm.json | sort -u); do
    st=$(rq -o $W/pb.bin -w '%{http_code}' "$U/v2/$repo/blobs/$d"); got=sha256:$(sha256sum < $W/pb.bin | cut -d' ' -f1)
    echo "    [$label] GET $repo/blobs/$d -> $st, $(wc -c < $W/pb.bin) bytes, $( [ "$got" = "$d" ] && echo EQUAL || { echo MISMATCH; bad=1; })"
  done
  # the layer is a real tar: extract it and show the file
  rq "$U/v2/$repo/blobs/$LD" | tar -xzOf - etc/p5-hello.txt 2>/dev/null | sed "s/^/    [$label] layer content: /"
  return $bad
}
build
case ${1:-} in
before-restart)
  echo "=== P5 proof A+B  $(date -u +%FT%TZ)  [oci=on storage=fs auth=self-minted; unit $UNIT pid=$(systemctl show -p MainPID --value $UNIT) exe=$(readlink /proc/$(systemctl show -p MainPID --value $UNIT)/exe)]"
  echo "=== a. GET /v2/ without a credential"
  curl -s -D $W/h -o $W/b $U/v2/; hdrs $W/h; echo "    body: $(head -c 200 $W/b)"
  echo "    wrong credential (a:b): $(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Basic YTpi' $U/v2/)"
  echo "    unauthenticated push (PUT manifest): $(curl -s -o /dev/null -w '%{http_code}' -X PUT $U/v2/p5/x/manifests/latest)"
  echo "    with the credential: GET /v2/ -> $(rq -o /dev/null -w '%{http_code}' $U/v2/)"
  echo "=== b. push a small real image to $GOOD and pull it BY DIGEST"
  echo "    image: 1 layer ($(wc -c < $LAYER) B tar+gzip, one file), config $(wc -c < $CFG) B, manifest $(wc -c < $M) B; manifest digest $MD"
  push_image $GOOD v1
  pull_by_digest $GOOD pull-1 && echo "    RESULT pull by digest: PASS" || echo "    RESULT pull by digest: FAIL"
  echo "    tags/list: $(rq $U/v2/$GOOD/tags/list)"
  echo "    manifest by tag v1 resolves to: $(rq -D - -o /dev/null -H 'Accept: application/vnd.oci.image.manifest.v1+json' $U/v2/$GOOD/manifests/v1 | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print $2}')"
  echo "$MD" > $W/md; echo "$CD" > $W/cd; echo "$LD" > $W/ld
  ;;
after-restart)
  MD=$(cat $W/md); CD=$(cat $W/cd); LD=$(cat $W/ld)
  echo "=== c. after restart  $(date -u +%FT%TZ)  [unit $UNIT pid=$(systemctl show -p MainPID --value $UNIT), up since $(systemctl show -p ActiveEnterTimestamp --value $UNIT)]"
  echo "    GET /v2/ unauthenticated: $(curl -s -o /dev/null -w '%{http_code}' $U/v2/)"
  pull_by_digest $GOOD post-restart && echo "    RESULT pull by digest after restart: PASS" || echo "    RESULT pull by digest after restart: FAIL"
  echo "    tag v1 -> $(rq -D - -o /dev/null -H 'Accept: application/vnd.oci.image.manifest.v1+json' $U/v2/$GOOD/manifests/v1 | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print $2}') (pushed digest $MD)"
  echo "    tags/list: $(rq $U/v2/$GOOD/tags/list)"
  ;;
admission)
  MD=$(cat $W/md); CD=$(cat $W/cd); LD=$(cat $W/ld)
  echo "=== e. admission control  $(date -u +%FT%TZ)"
  echo "    configured service.oci keys (names only): $(grep -oE '^    (proxy_file|admission_file)' /etc/freighter/production.yaml | tr -d ' ' | tr '\n' ' ')  [proxy_file present: $(grep -c '^    proxy_file' /etc/freighter/production.yaml)]"
  echo "    startup log: $(journalctl -u $UNIT --since "$(systemctl show -p ActiveEnterTimestamp --value $UNIT)" --no-pager | grep -io 'admission[^"]*' | head -2 | cut -c1-200 | tr '\n' '|')"
  echo "    policy file ($(stat -c %n /etc/freighter/p5/admission.yaml)):"; sed 's/^/        /' /etc/freighter/p5/admission.yaml
  echo "    push to a repository the allow-list does NOT cover ($DENIED) - pushes are authorised by the credential, not by the allow-list:"
  push_image $DENIED v1
  echo "--- pull of the unlisted repository (expect 403 DENIED):"
  rq -D - -o $W/den.b -H 'Accept: application/vnd.oci.image.manifest.v1+json' "$U/v2/$DENIED/manifests/$MD" | tr -d '\r' | head -1
  echo "    body: $(head -c 400 $W/den.b)"
  echo "    blob by digest from the unlisted repository: $(rq -o /dev/null -w '%{http_code}' "$U/v2/$DENIED/blobs/$LD") ; tags/list: $(rq -o /dev/null -w '%{http_code}' "$U/v2/$DENIED/tags/list")"
  echo "--- control: the allowed repository still serves the same digest: $(rq -o /dev/null -w '%{http_code}' -H 'Accept: application/vnd.oci.image.manifest.v1+json' "$U/v2/$GOOD/manifests/$MD")"
  echo "--- control: allowed-but-unknown repository (p5/nope): $(rq -o /dev/null -w '%{http_code}' "$U/v2/p5/nope/manifests/latest") (404 = allowed, absent; 403 = not allowed)"
  ;;
*) echo "usage: $0 before-restart|after-restart|admission"; exit 2 ;;
esac
