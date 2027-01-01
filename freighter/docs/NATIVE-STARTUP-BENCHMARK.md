# Native filesystem and real container startup qualification

Reuse the existing pinned EROFS/Nydus artifact and mount tools. A native
containerd snapshotter, not workerd or an extraction fallback, is required
for startup comparisons. Both upstream formats are derivatives of the
same approved logical rootfs, not interchangeable OCI layer digests.

## Host run

Use a disposable, operator-owned containerd daemon socket, with overlayfs
and the upstream Nydus snapshotter registered. Provide two independently
authorized manifest digests for the same logical rootfs (OCI and Nydus).
In both images install the same non-root probe executable: it hashes the
fixed startup working set, emits `READY <sha256>` and flushes stdout,
then reads and hashes the entire declared payload and emits
`FULL <sha256>` and exits successfully. Pins must be independently
derived from the canonical workload. No host paths, privileges, or
network inside the containers.

```sh
python freighter/tools/bench-container-startup.py \
  --socket /path/to/disposable/containerd.sock \
  --oci registry.example.test/bench/oci@sha256:OCI_DIGEST \
  --nydus registry.example.test/bench/nydus@sha256:NYDUS_DIGEST \
  --probe /usr/bin/benchmark-probe --ready-sha256 READY_HASH \
  --full-sha256 FULL_HASH --trials 10 --pull always --isolated-daemon-confirmed
```

The real runtime command uses explicit snapshotters and unique namespace
and container IDs. Reports first verified ready line, verified full-read
line, successful exit, failures and pairing/order. Exact named container
cleanup only. A first-ready event without the full digest/zero exit is
not counted as success. No forced cache drop on a host, no production
socket discovery. `--pull always` is not a cold-cache guarantee: for true
cold comparisons provision fresh independent daemon/content/snapshotter
stores per paired trial (and record cache/registry/peer state). For warm
comparisons pre-pull both images and use `--pull never`. A separate node
operator should capture actual origin/peer bytes, process CPU and RSS/PSS,
and snapshotter/cache disk amplification. No counters are inferred
from process wall time.

For native direct filesystem mount measurements use the existing
`qualify-filesystem-mount.py` on the same fixture with five or more
randomized paired trials, matching file pins and verified read counts.
Keep mount time distinct from the pre-verification/copy and full reads.
The current EROFS test requires a loop device; Nydus needs its native
FUSE/kernel backend. Talos uses its approved node extension/runtime
configuration rather than a privileged worker or a systemd installer.

## Executed here

- Kernel lists EROFS; effective and bounding privileges are zero in the
  executor. No /dev/fuse, /dev/loop-control or /dev/nbd0; no nerdctl,
  containerd, mkfs.erofs or nydus binary. A disposable user+mount namespace
  EROFS mount probe returned permission denied. No successful mount or
  actual runtime startup measurement from this executor.
- The real runner's subprocess readiness parser passed its local test:
  two matching receipts with a delay, reversed and missing receipt,
  nonzero exit, and timeout rejection. This is a test of measurement
  mechanics, not a native container measurement.
- Prior actual encoder and storage receipts are in FILESYSTEM-ARTIFACTS.md;
  neither tar export nor image read timings count as runtime startup.

No deployment or runtime configuration was changed.
