# docs/p5-evidence: the OCI registry served on CT595, port 3100 (measured 2026-12-06)

P5 of `docs/REGISTRY-PLAN.md`, first step: the OCI surface is served by the existing `freighter-production` unit on the staging guest (CT 595 on mini1), next to the unchanged Cargo registry on port 3000. Every line below was produced by a command in this directory; `*.out` files are the raw transcripts.

**Labels.** Authentication is SELF-MINTED (filesystem auth backend), not the Cloudflare Access path. Storage is `fs` (host-local RocksDB + blob files), see "What this is not". Client is `curl`: the guest has no skopeo, crane or docker, so "pull by digest" is `GET /v2/<name>/manifests/<digest>` and `GET /v2/<name>/blobs/<digest>` with every body re-hashed. The image is a real 1-layer OCI image built on the spot (tar+gzip layer holding one file, config, manifest), not a synthetic stub; its size is tiny (163 B layer).

## Findings (read these first)

1. **The binary named in the task was not the P4 head.** `/opt/freighter/releases/main-1b20116/freighter` is main at `1b20116` (the P3 squash, BEFORE P4): sha256 `59427f13...`, no admission marker, `max_blob_bytes` count 0 (`binaries.out`), and `docs/p4-evidence/provenance-p4.txt` labels exactly this hash "main ON (base)". It has the OCI routes but not the proxy cache or admission control. The P4-head build is `/opt/freighter/releases/p4-proxy/freighter`; that is what runs. Neither is a debug build: both are the `release` profile with debuginfo (hence ~910 MB).
2. **The production unit used Cloudflare Access auth, and the OCI build has no Cloudflare backend.** The auth backend is chosen at compile time (`crates/freighter/src/main.rs`; the OCI builds carry `filesystem-auth-backend`, the module build carries `cloudflare-auth-backend`). `freighter-production` ran the module build with placeholder Cloudflare values (the real ones are owner-held). Serving OCI there therefore means the unit's auth becomes **self-minted filesystem auth** and the Cloudflare placeholder config is replaced by a `proof`-class config (the previous file is kept as `/etc/freighter/production.yaml.pre-p5`, 0600, not read). The OCI layer's behaviour with Cloudflare auth is untested (REGISTRY-PLAN, "Known, untested gaps") and cannot be exercised here without real Cloudflare credentials. **Decision for the owner: a real production promotion needs a build with both backends or the Cloudflare path tested for OCI; this PR does not promote.**
3. **`freighter-credential` does not render `production.yaml`.** On this guest it copies `nix-staging.yaml` for the unit on port 3000 only; `freighter-production` loads `/etc/freighter/production.yaml` directly (`LoadCredential`). The sanctioned renderer for that file is `/root/deploy/lib.sh` `render_proof_cfg` (with `FREIGHTER_SERVICE_EXTRA_PRODUCTION`), which is what `p5-apply.sh` uses. No file under `/run` was hand-edited; the credential unit was not touched.
4. **Admission governs PULLS only.** A push to a repository the allow-list does not cover succeeds (pushes are authorised by the credential); the pull is then `403 DENIED`. So an allow-list does not stop a credential from writing unlisted repositories into the store (stated in `docs/OCI-POLICY.md`; shown in `prove-c-e.out`).
5. **No conflict between the two surfaces.** 3100 serves Cargo and OCI from one process; 3000 was not reconfigured by the P5 change.

## The deployment

| | |
| --- | --- |
| binary | `/opt/freighter/releases/p4-proxy/freighter`, sha256 `009e562769fc619c5fd3bebbf5eb811f48872948cb777e6d1d0791630e086560`, 913,334,960 B, release+debuginfo, features `filesystem-index-backend,filesystem-auth-backend,oci`, built clean from `096497db` (squashed to main `154fd3f`); provenance in `docs/p4-evidence/provenance-p4.txt` (the same hash). `strings`: `with NO admission policy` 1, `max_blob_bytes` 4. I did not rebuild it on the box (a clean build is 20 min and the existing receipt already pins it), so this is the build of the merged P4 head `096497db` as recorded in the P4 receipts (that commit is not in this checkout, so I did not re-compare its tree with `154fd3f` here), not a build of `a894427` (which differs from `154fd3f` only in `docs/`: `git diff --stat 154fd3f a894427 -- . ':!docs'` is empty). |
| unit | `freighter-production.service`, port 3100 (metrics 3101), drop-in `p5-oci.conf` (committed here) overriding only `ExecStart` |
| config keys added (names only) | `service.oci.enabled`, `service.oci.data_dir` (`/var/lib/freighter-production/oci-p5`, inside the unit's `StateDirectory`), `service.oci.admission_file`; plus, from the filesystem auth backend: `auth_path`, `auth_tokens_pepper` (and `allow_registration: false`). **`service.oci.proxy_file` is NOT set.** The older `oci/` directory under the state directory (P1b data) is untouched. |
| policy file | `/etc/freighter/p5/admission.yaml` (committed as `p5-admission.yaml`): one rule, `p5/*`, default deny |
| renderer | `/root/deploy/lib.sh render_proof_cfg` via `p5-apply.sh` (idempotent, guards: no `PRODUCTION-PROMOTED` marker, config classified placeholder/proof, binary sha256 checked) |
| credential | minted once through the registration window (`allow_registration` true -> mint -> false, restart), written 0600 to `/etc/freighter/self/tok-production-oci`, sent via `curl -K -` (config on stdin); never on argv, never in the environment, never printed. Leak check: `leak-and-config.out` |

## Results (acceptance 2a-2e)

- **a. `GET /v2/` unauthenticated -> 401** with `www-authenticate: Basic realm="freighter"` and body `{"errors":[{"code":"UNAUTHORIZED",...}]}` (`prove-a-b.out`). Before: 404 "There is no such URL at the root of the server" (`baseline-before.out`). A wrong credential and an unauthenticated push are 401 too; with the credential `GET /v2/` is 200.
- **b. push and pull by digest.** Config blob and layer blob `201`, manifest `PUT p5/hello:v1` `201`; then manifest by digest `200` with `Docker-Content-Digest` equal to the digest requested and to the sha256 of the body, config and layer blobs by digest `200` and re-hashed equal, the layer extracted and its file read back (`prove-a-b.out`).
- **c. restart.** `systemctl restart freighter-production` (pid 343285 -> 343456): the manifest by digest, both blobs, the tag `v1` and `tags/list` are intact (`prove-c-e.out`). It was also re-checked after the unit was re-applied (see below): `reapply-and-state-after.out`.
- **d. the Cargo registry on 3000.** The item-182 proof (`item182.out`) was run with the P5 binary on both units: **15 PASS, 0 FAIL, "PROOF PASSED"** (publish, `cargo fetch` resolve+download, direct download 200, cross-environment 401s, restarts, rollback and roll-forward). `GET /` on 3000 answers the same before and after (`baseline-before.out` vs `reapply-and-state-after.out`: `200`, same body; `/index/config.json` 401, `/healthcheck` 500 "auth failed" as before under the Cloudflare placeholder config). What "unchanged" means here, exactly: the unit file hash (`cc54685c...`), the ExecStart (the nix store 2.0.1 binary), the absence of drop-ins and the `placeholder` classification are identical before and after; the proof restarts that unit (pid 342823 -> 344080) and re-renders its placeholder config, which re-rolls a dummy S3 secret, so the config file's hash differs (`dde3a38a...` -> `a5a72b6c...`) while its masked structure is identical (`leak-and-config.out`). That is what every prior proof run does; the P5 steps themselves (`p5-apply.sh`, `p5-prove.sh`) never touched 3000.
- **e. admission/proxy.** `admission_file` IS configured (`/etc/freighter/p5/admission.yaml`, allow `p5/*`); `proxy_file` is NOT configured (the proxy cache is off on this unit: no outbound connection is possible from this path). Refusal proved: after pushing the same image to `p5-denied/hello` (push `201`), `GET /v2/p5-denied/hello/manifests/<digest>` -> **403** `{"errors":[{"code":"DENIED","message":"admission: repository \"p5-denied/hello\" is not in the allow-list (no rule matches it)"}]}`; its blob and its tag list are 403 too; the allowed repository still serves the same digest (200); an allowed-but-absent repository is 404.

## Order of events (so the sequence is not hidden)

1. `p5-state.sh` baseline -> `apply.out` (`p5-apply.sh`) -> `prove-a-b.out` -> restart + `prove-c-e.out` (parts c and e).
2. `item182.out`: the item-182 proof, which at its end removes the unit drop-ins and re-renders placeholder configs for BOTH units; that undid the P5 configuration.
3. `reapply-and-state-after.out`: `p5-apply.sh` again (it minted a new credential, since its liveness check (`GET /v2/` with the old credential) answered 404 while the unit was back on the placeholder config), part c again (the pushed image and tag survived the proof's interim, because the data directory is separate and persistent), and the state snapshot. The stray `=== ...: command not found` line at the top of `prove-c-e.out` is an `echo` I sent to the shell by mistake; it did nothing.
4. `leak-and-config.out`: receipts and scripts grepped for the token and its Basic-auth form: 0 hits (positive control 1), journal 0, process command lines 0.

## What this is not

- **Not a production promotion.** The "production" unit on the staging guest is a placeholder-config production-shaped instance; no `PRODUCTION-PROMOTED` marker exists or was created. REGISTRY-PLAN (P1b status) keeps promotion owner-gated while blobs and metadata are host-local; that still holds.
- **Not multi-tenant** and not the Cloudflare Access path (see finding 2 and `docs/REGISTRY-PLAN.md`: any valid credential can pull any allowed repository).
- Not a measurement of large layers, throughput or a real client (docker/containerd); those are in `docs/p1c-evidence`.
- The proxy cache and its admission refusal against real upstreams are in `docs/p4-evidence`; they were not re-run here (proxy_file is unset).
- Not rolled back: the unit is left serving OCI. Rollback: `rm /etc/systemd/system/freighter-production.service.d/p5-oci.conf`, restore `/etc/freighter/production.yaml.pre-p5` over `production.yaml`, `systemctl daemon-reload && systemctl restart freighter-production` (or run `proof-staging.sh`, which restores the placeholder configs).

## Files

`p5-state.sh` (read-only snapshot), `p5-apply.sh` (the change), `p5-prove.sh` (parts `before-restart`, `after-restart`, `admission`), `p5-item182.sh` (the item-182 wrapper), `p5-oci.conf` and `p5-admission.yaml` (the files installed on the guest), `ct595.sh` and `put.sh` (the transport from the workstation), the `*.out` transcripts.

Commands, in order, from the workstation (`./ct595.sh` feeds stdin to `bash -s` in CT 595 via `pct exec`; `./put.sh <file> <guest path>` installs a file):
```
./put.sh p5-state.sh /root/deploy/p5-state.sh ; echo 'bash /root/deploy/p5-state.sh BASELINE-before-P5' | ./ct595.sh        # baseline-before.out
./put.sh p5-apply.sh /root/deploy/p5-apply.sh ; ./put.sh p5-admission.yaml ... ; ./put.sh p5-oci.conf ...                  # then: bash /root/deploy/p5-apply.sh   -> apply.out
./put.sh p5-prove.sh /root/deploy/p5-prove.sh ; bash /root/deploy/p5-prove.sh before-restart                                # prove-a-b.out
systemctl restart freighter-production ; bash p5-prove.sh after-restart ; bash p5-prove.sh admission                         # prove-c-e.out
bash /root/deploy/p5-item182.sh                                                                                              # item182.out
bash /root/deploy/p5-apply.sh ; bash p5-prove.sh after-restart ; bash p5-state.sh AFTER-P5                                   # reapply-and-state-after.out
(leak grep + masked config print + sha256/strings of the two binaries)                                                       # leak-and-config.out, binaries.out
```
