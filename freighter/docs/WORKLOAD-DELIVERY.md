# Digest-pinned workload placement and native filesystem delivery

Freighter remains the OCI registry. The [Nydus v3 runtime](https://github.com/dragonflyoss/nydus)
is the native EROFS data path; Dragonfly's Rust client is a candidate peer
transport. There is no advantage in duplicating their kernel or scheduler
implementations before measuring them.

The `oci` feature exposes two Rust commands:
- `freighter workload-patch --policy policy.json --pod pod.json --namespace tenant-a`
  returns an RFC 6902 patch for a Pod **before CREATE**, not a patch to apply to
  a running Pod.
- `freighter workload-admission --policy policy.json --review review.json`
  returns a Kubernetes v1 AdmissionReview response, including a base64 JSONPatch
  or an explicit denial. The admission **transport** (TLS, authentication,
  request limits, CA registration, service and webhook) is not included.

Operator-owned example policy (replace the digest with a verified release):
```json
{"namespace":"tenant-a","runtime_class":"nydus","allowed_images":["registry.example.test/team/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}
```

A Pod opts in with `metadata.annotations["webfold.ai/delivery"]="nydus"`.
All application, init and ephemeral images must exactly match the trusted
allowlist. Policy is not supplied by a Pod. The trusted admission request
namespace must match the policy. The patch adds only `runtimeClassName` and
the upstream `d7y.io/nydus-snapshotter=true` ready-node selector. Conflicts
and prebound nodes are rejected; no host paths, injected sockets, secrets,
proxy settings, sidecars, security-context changes or privileges are added.
Unannotated Pods are untouched. Repeat admission is idempotent.

This is the placement/admission core, not a running webhook or a new
authorization service. Configure the node runtime handler and snapshotter
together, publish the Nydus OCI artifact under a verified digest, validate
node readiness and use the existing release and tenant authorization gates.
For Talos, do not use a systemd installer DaemonSet intended for mutable Linux
hosts; use the approved node extension/runtime configuration process and
validate the actual kernel features on the target nodes. Cozystack's tenant
workloads should not receive docker/containerd/dfdaemon host sockets.

The existing `tools/build-erofs.sh`, `tools/build-nydus.sh` and
`tools/qualify-filesystem-mount.py` retain their packaging and read verification
roles. The latter needs an authorized private Linux mount namespace. Do not
claim a mount from archive-export validation.

## 2027-01-01 evidence and performance target

Four isolated Rust unit tests passed (serde 1.0.230 and serde_json 1.0.158
from the local cache; full Freighter binary/locked workspace not built).
Tests cover idempotence, namespace spoofing, tag/unlisted init image,
conflicting runtime/selector, prebound node, unannotated no-op and UID-bound
admission response. No cluster or admission service was deployed.

Use [Nydus's performance suite](https://github.com/dragonflyoss/nydus/blob/main/docs/guides/performance.md)
as a real comparison target, not a measured result for Caretaker. Upstream
reports 9.4 s PyTorch startup with Nydus v3 + Dragonfly + ondemand layer,
8.94 s Kata openclaw cold startup, ~3 TiB global cache out of 71.7 TiB raw
SWE-rebench-v2 data, and 130 MiB peak GitLab conversion memory. Test the
same digest, node, kernel and RTT for OCI, Nydus and our integrated path;
include p50/p95/p99 first-ready, full-read, bytes, actual origin/peer GETs,
CPU seconds, RSS/PSS, storage amplification and cache eviction/recovery.
Cache-hit or local extraction numbers do not establish lazy-mount parity.

Use [Dragonfly API](https://github.com/dragonflyoss/api) preheat/stat/peer
contracts rather than inventing a scheduler API. Direct source R2/DO reads
and native peer fan-out are different billing domains, measured separately.
