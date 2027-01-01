# Opt-in native EROFS / Nydus artifact preparation

Use the upstream encoders, not a replacement implementation or a new object format. This is a native operator-side preparation step for validated, immutable rootfs directories. Keep the existing OCI tar and its digest authoritative; treat the generated image as an independently SHA-256-addressed derivative. Verify the original OCI manifest and derivative receipt under the existing Freighter authorization and blob publication flow. Do not substitute image bytes for an existing OCI layer digest, and do not mount on Workers. The scripts do not install a snapshotter, publish a registry manifest or alter service defaults.

```sh
sh freighter/tools/build-erofs.sh ROOTFS unused-image.erofs
sh freighter/tools/build-nydus.sh ROOTFS unused-image.nydus
python freighter/tools/bench-erofs.py
python freighter/tools/bench-nydus.py
``

Use erofs-utils 1.8.6 and Nydus 3.0.2, or configure the executable paths with MKFS_EROFS, FSCK_EROFS and NYDUS. EROFS uses 4 KiB raw chunk dedup and upstream fsck before atomic no-clobber publication (mtime normalized). Nydus uses its own BLAKE3 checked chunk groups and static check before publishing the derivative. The operator must provide an immutable input and output outside the input tree. SHA-256 is emitted for the existing artifact layer. The benchmark regenerates synthetic input, verifies every extracted/exported file digest, and avoids root mounts. It does not validate OCI metadata identity or startup latency.

| Native synthetic 35.65 MB source | Output bytes | Build time |
| --- | ---: | ---: |
| gzip tar | 35,662,112 | 1,856.64 ms |
| EROFS lz4hc compressed (dedupe) | 35,655,680 | 22,957.05 ms including check |
| EROFS raw 4 KiB chunked | 3,153,920 | 248.45 ms including check |
| Nydus zstd chunk groups | 35,667,968 | 425.62 ms including check |

EROFS raw chunked extraction took 65.29 ms; Nydus exported an OCI tar in 553.28 ms. All file digests match. The synthetic fixture intentionally favors repeated exact blocks; neither the compressed EROFS nor Nydus default grouped compression yielded deduplication here. No assumption of universal improvement. See [machine evidence](filesystem-artifacts-results.json). Next: actual OCI registry publish/allowlist, runtime mount and workload-driven lazy reads on OpenCompute Linux nodes; use native kernel / snapshotter rather than a Worker. /dev/fuse was unavailable in the qualification environment.


## Real native storage adapter qualification

Generated upstream EROFS and Nydus images from eight duplicate-heavy synthetic files, published them via the actual `IotaDbBlobBackend` to a real isolated native iotaDB blob face, streamed and verified complete SHA-256, killed iotaDB, reopened durable data and verified both artifacts again. EROFS 1,576,960 B, staged upload+commit 105.491 ms, verified read 80.420 ms, restart read 104.925 ms; Nydus 8,925,184 B, upload+commit 394.187 ms, verified read 324.126 ms, restart read 459.988 ms (single native samples; no OCI mount or registry endpoint tested). No new dependencies. Build `cargo test -p freighter-oci-iotadb-blobs --test filesystem_artifacts_real --no-run`, then pass its executable and directory holding `iotadb-server` and `iotadb-mint-key` to `python3 freighter/tools/test-filesystem-artifacts-real.py --iotadb-bin-dir ... --backend-test ...`. Existing image scripts honor MKFS_EROFS, FSCK_EROFS and NYDUS.


## Host mount qualification (2027-01-01)

`freighter/tools/qualify-filesystem-mount.py` verifies the pinned image before attempting an actual Linux EROFS loop mount or upstream Nydus 3.x FUSE mount, checks a file against its expected SHA-256, and reports mount/read times and verified bytes. It does not extract as a fallback. Run in a disposable private mount namespace on a host with the required kernel facilities; it never escalates privileges or creates device nodes. Example:

```
unshare --mount --propagation private python freighter/tools/qualify-filesystem-mount.py erofs IMAGE IMAGE_SHA256 PATH FILE_SHA256
unshare --mount --propagation private python freighter/tools/qualify-filesystem-mount.py nydus IMAGE IMAGE_SHA256 PATH FILE_SHA256 --nydus /path/to/nydus
```

Actual disposable mount fixture generated with upstream mkfs.erofs 1.8.6 and Nydus 3.0.2; both image validators succeeded, both wrong image pins rejected. The actual EROFS attempt failed at loop-device setup (mount exit 32); actual Nydus FUSE attempt failed because /dev/fuse was unavailable (exit 1). No successful mount throughput claimed. OpenCompute workerd isolates cannot receive arbitrary host paths; the host's restricted container broker currently provisions owned volumes from frozen tar inputs, not raw EROFS/FUSE mounts. Do not broaden tenant bindings or enable privileged Workers to implement this. A successful integration requires the authorized host's native container/snapshotter boundary and actual device support. Native OCI artifact round-trip evidence above remains valid; no production mounts or deployment performed.
