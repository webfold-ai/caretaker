set -u
P=/home/ctown-admin/factory/p0-freighter
cd $P/freighter
free() { df -m /home | tail -1 | awk '{print $4}'; }
stop_low() { [ "$(free)" -ge 6000 ] || { echo "STOP: box free is $(free) MB, below the 6000 MB floor"; exit 2; }; }
echo "df box: $(free) MB free"; stop_low
test -z "$(git status --porcelain --untracked-files=no)" || { echo "refusing: the working tree is not clean (restore points are commits)"; exit 2; }
export PATH=$HOME/.cargo/bin:$PATH CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$P/target-iotaf GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.git@github.com:.insteadOf GIT_CONFIG_VALUE_0=https://github.com/ CARGO_NET_GIT_FETCH_WITH_CLI=true CARGO_PROFILE_DEV_DEBUG=0
L=crates/freighter-oci-iotadb-blobs/src/lib.rs
S=crates/freighter-oci-summ-storage/src/store.rs
SL=crates/freighter-server/src/lib.rs
SO=crates/freighter-server/src/oci.rs
T_CRATE="cargo +1.99.0 test -p freighter-oci-iotadb-blobs -j2 -- --test-threads=1"
T_LIB="cargo +1.99.0 test -p freighter-server --features oci-test-engine --lib -j2 oci_blob_backend_config"
T_MATRIX="cargo +1.99.0 test -p freighter-server --features oci-test-engine --test oci_blob_backends -j2 -- --test-threads=1"
fails=0; n=0
echo "baseline (unmutated) must be GREEN:"
for t in "$T_CRATE" "$T_LIB" "$T_MATRIX"; do $t > $P/blobs-mut-base.log 2>&1 && echo "  green: $t" || { echo "  RED at baseline: $t"; fails=$((fails+1)); }; done
mutant() { # name file perl-expression test-command
  name=$1; file=$2; expr=$3; tcmd=$4; n=$((n+1))
  stop_low
  perl -0pi -e "$expr" "$file"
  if git diff --quiet -- "$file"; then echo "MUTANT $name: DID NOT APPLY -> the selftest FAILS"; fails=$((fails+1)); return; fi
  rc=0; timeout 1500 bash -c "$tcmd" > $P/blobs-mut-$name.log 2>&1 || rc=$?
  git checkout -q -- "$file"
  if [ "$rc" -ne 0 ]; then echo "MUTANT $name: RED as required (rc=$rc; $(grep -a -E '^test .* FAILED' $P/blobs-mut-$name.log | head -3 | sed 's/^test //; s/ \.\.\. FAILED//' | tr '\n' ',' ))"; else echo "MUTANT $name: GREEN -> the tests do NOT catch it"; fails=$((fails+1)); fi
}
mutant put-without-the-digest-header $L 's~\n            \.header\("x-content-sha256", hex\)~~' "$T_CRATE"
mutant put-without-content-length $L 's~\n            \.header\("content-length", size\)~~' "$T_CRATE"
mutant staged-bytes-discarded-on-failure $L 's~self\.put\(&name, &hex, sealed\.path\(\), size\)\.await\?;\n        sealed\.discard\(\)\.await\?;\n        Ok\(size\)~let sent = self.put(&name, &hex, sealed.path(), size).await;\n        sealed.discard().await?;\n        sent?;\n        Ok(size)~' "$T_CRATE"
mutant stat-404-becomes-an-error $L 's~            404 => Ok\(None\),\n(            _ => Err\(storage\("HEAD")~$1~' "$T_CRATE"
mutant open-without-a-stat-verdict $L 's~self\.stat\(digest\)\.await\?\.ok_or\(SummError::NotFound\)\?~self.stat(digest).await?.unwrap_or(0)~' "$T_CRATE"
mutant redirects-followed $L 's~redirect\(reqwest::redirect::Policy::none\(\)\)~redirect(reqwest::redirect::Policy::limited(5))~' "$T_CRATE"
mutant delete-of-an-absent-blob-is-an-error $L 's~            404 => Ok\(false\),~            404 => Err(storage("DELETE", "404")),~' "$T_CRATE"
mutant short-body-accepted $L 's~                if self\.seen == self\.expect \{~                if true {~' "$T_CRATE"
mutant key-printed-by-debug $L 's~f\.write_str\("Secret\(<redacted>\)"\)~f.write_str(\&self.0)~' "$T_CRATE"
mutant http-allowed-on-any-host $L 's~"http" if loopback => \{\}~"http" => {}~' "$T_CRATE"
mutant key-file-mode-unchecked $L 's~meta\.mode\(\) & 0o077 != 0~false~' "$T_CRATE"
mutant a-refused-key-is-reported-absent $L 's~            404 => Ok\(None\),~            404 \| 401 \| 403 => Ok(None),~' "$T_CRATE"
mutant face-422-becomes-a-client-error $L 's~(            201 => Ok\(\(\)\),\n)~$1            422 => Err(SummError::InvalidDigest("face".to_owned())),\n~' "$T_CRATE"
mutant range-header-dropped $L 's~            if !whole \{\n                request~            if false {\n                request~' "$T_CRATE"
mutant sha512-not-refused $L 's~let Some\(hex\) = hex_of\(expected\) else \{~let Some(hex) = hex_of(expected).or(Some(String::new())) else {~' "$T_CRATE"
mutant local-verify-skipped $S 's~(pub async fn seal_upload.*?)if actual != \*expected \{~${1}if false {~s' "$T_CRATE"
mutant config-check-removed $SL 's~\(BlobBackendKind::Fs, None, None\) \| \(BlobBackendKind::Iotadb, Some\(_\), Some\(_\)\) => \{\}~_ => {}~' "$T_LIB"
mutant storage-choice-without-enabled-ignored $SL 's~if !oci\.enabled && \(oci\.blob_backend != BlobBackendKind::Fs~if false \&\& (oci.blob_backend != BlobBackendKind::Fs~' "$T_LIB"
mutant open-registry-ignores-the-backend $SO 's~(crate::BlobBackendKind::Iotadb => \{\n)~$1            return open_registry(data_dir);\n~' "$T_MATRIX"
echo "mutants: $n, selftest failures: $fails"
git status --short | head -5
echo "df box: $(free) MB free; done $(date -u +%T)"
