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
