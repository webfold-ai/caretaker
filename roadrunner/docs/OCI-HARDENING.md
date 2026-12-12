# OCI executor hardening — item 33

Operately: `harden-roadrunner-oci-and-4fhex32cOjPczxSaehFZ3`.
Base: default `master`, `48f387a1e570b5356c2f13e2b4f1e40da17bb5ac`.
Source implementation only until the admitted compiler/test evidence below exists.

## Policy and compatibility

The existing rustwide-style Docker create/start/exec/remove lifecycle is retained.
The flags follow the existing Webfold-derived `pipeline-intake::DockerDeployer`
pattern; there is no second sandbox engine or deployment change.

Every OCI container gets:

- An image name with `@sha256:` followed by exactly 64 lowercase hex digits.
  Tags alone, flag-shaped inputs, malformed names/digests are refused. The parser
  deliberately accepts a conservative distribution-name subset (no IPv6 registry
  literals or repeated path-component separators). Tags alongside digests are fine.
- `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--user 65534:65534`.
- Read-only root and read-only checked-out source at `/workspace`.
- Explicit `/tmp` tmpfs: 64 MiB, mode 1777, nosuid/nodev. Executable build output
  is allowed in scratch. Jobs must direct HOME, caches and output there; source
  mutation and writes elsewhere fail instead of relaxing protection. This is a
  deliberate compatibility change from the old writable host checkout.
- `--pids-limit 256`, default 512 MiB memory and one CPU. Explicit memory is
  accepted only in [6 MiB, 4 GiB], CPU only in [0.01, 4], finite. Memory-swap equals
  memory (no additional swap). Reversed CPU-index ranges are refused. Omitted
  memory/CPU gets finite defaults, never an unbounded Docker default.
- Existing network-none default, existing trusted-only unrestricted opt-in and
  allowlisted internal-network/proxy handling unchanged.

`OciExecutor::prepare` validates before checkout/proxy setup. The only container
creation entrypoint, `docker_cli::create_and_start`, builds argv through the same
validated function. Source paths cannot smuggle mount options. Job fields cannot
set the UID, capabilities, scratch policy, PID ceiling or root writability.

Callsite audit: `OciExecutor::prepare` is the sole production caller of
`create_and_start`; `exec_streaming` runs only in its prepared container. The
BuildKit executor's image field is a **build output tag**, not a runtime base
image, so its existing safe-identifier validator is intentionally unchanged.
The deployment adapter is separate from executor jobs and already has the
Webfold hardening pattern. No runtime daemon/binary build is needed for this scope.

## Focused verification job (not admitted or executed yet)

`nix/oci-hardening.nix` is a parameterized house Crane check set, not a new launcher
or root-flake change. The admitted runner must supply immutable `src`, the pinned
house `craneLib` and the supported vendored `cargoVendorDir`; it must record their
exact revisions/hashes and compiler version. Root Cargo/flake manifests and locks
are unchanged. Do not invoke whole-workspace tests or build daemon dependencies.

The literal test commands represented by its three derivations are:

```sh
CARGO_BUILD_JOBS=2 cargo test --locked -p executor-oci -p runner-core --lib docker_ -- --nocapture --test-threads=1
CARGO_BUILD_JOBS=2 cargo test --locked -p executor-oci -p runner-core --lib rejected_before_touching_docker -- --nocapture --test-threads=1
CARGO_BUILD_JOBS=2 cargo test --locked -p executor-oci -p runner-core --lib negative_control_cap_drop_removal_must_fail -- --ignored --nocapture --test-threads=1
```

The first covers argv and reference modules only (one ignored intentional negative
control); the second covers prepare-time rejection without Docker. The normal
argv test mutates each of ten protection flags plus the digest pin in memory and
requires eleven rejections. The third deliberately removes cap-drop from an inert
argv and must produce the named assertion failure, cargo exit 101 and one failed
test. Arbitrary compilation, fetch, evaluation or admission failure is **not** a
successful negative control. Keep raw commands, outputs, exit codes and measured
test counts. Crane may add its standard profile flags; retain the actual expanded
commands from its log, not just the intended commands above.

Proposed whole-job envelope: 2 CPU, 4 GiB RAM, swap 0, 256 PIDs, 15 minutes wall,
8 GiB private disk/temp and 2 MiB output, with descendant cancellation/reaping.
This proposal is **not admission**. Home/current capacity owner must establish a
real supported remote/CI launcher, current serial capacity, enforceable bounds
(including Nix daemon/build descendants), private vendor/cache handling, output
retention and cancellation before any compiler/test invocation. No old box-run
observation, missing PATH entry, workflow-denial bypass or unqualified managed
install substitutes for that admission. GitHub currently reports no workflows;
adding or bypassing a denied `.github` workflow is not authorized.

Current evidence: source inspection and `git diff --check` only; compiler/tests
and negative execution unrun, counts unknown. Docker end-to-end tests are outside
this finite argv/reference job; no container or production deployment was run.
