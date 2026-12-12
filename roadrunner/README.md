# roadrunner

A build and test runner service in Rust. Clients submit jobs to a queue. Runner daemons pick them up, run them in containers and report the result.

## Status

Preview. The crates are version 0.1.0 (`publish = false`; not on crates.io). Since 2026-12-12 roadrunner lives in `webfold-ai/caretaker` under `roadrunner/`, as caretaker workspace members, merged with a redacted copy of its history. Left out of this copy, and kept only in the private `webfold-ai/roadrunner` archive: `deploy/proxmox/` (host setup and the microVM contract), `images/microvm/` (the guest image recipe and host scripts), `docs/PR-GATE.md` (the deployment runbook) and the agent session records. Code comments that name `deploy/proxmox/MICROVM-CONTRACT.md` refer to that archive. Its standalone Nix flake (`flake.nix`, `docs/NIX.md`) also stayed in the archive: it built roadrunner as its own workspace, which it no longer is; a caretaker-root Nix build for `lore-runner` is a follow-up. `nix/oci-hardening.nix` (the OCI hardening check set) is kept.

Per the crate descriptions in `crates/*/Cargo.toml`, these parts exist: the job wire format, the daemon core, the rootless-container executor, the BuildKit image-build executor, the deny-by-default egress proxy, the queue client for `iotadb` and the webhook intake service. `executor-microvm` is partly built (Firecracker lifecycle, admission, vsock agent client; no guest image here; the guest image recipe is in the private archive). These crates are placeholders only: `executor-agent`, `log-stream`, `attestation` and `artifact-client`.

## What it does

Roadrunner has a service side and a client side.

**Service side.**
- `bins/lore-runner` is the runner daemon. It takes jobs from a queue held in the `iotadb` workflow engine, runs each job in an executor, and reports a result.
- `executor-oci` runs ordinary command, test and lint jobs in rootless containers. It does not mount the Docker socket into the job. Untrusted jobs get no network by default.
- `executor-buildkit` builds a pinned commit into an image with `docker buildx build` and reports the image digest.
- `egress-proxy` lets a job reach only the hosts on its allowlist.
- `pipeline-intake` receives GitHub webhooks, checks them, submits a build job, waits for the result, runs tests and deploys.

**Client side.** Other repositories depend on `runner-protocol`, `lease-client-iotadb` and `runner-core`. A client builds a `JobSpec` (image, command, trust class, network policy, resource limits and a source pinned to a 40-character commit), submits it and waits for the `JobResult`. Messages are signed with HMAC. The deployment supplies the signing key through the environment.

## Quick start

Not verified. From `bins/lore-runner/src/main.rs`, the daemon reads these environment variables: `LORE_SIGNING_KEY` (required), `LORE_IOTADB_ADDR` (default `127.0.0.1:6390`), `LORE_TASK_QUEUE` (default `tq`), `LORE_MAX_CONCURRENT_JOBS`, `LORE_RUNNER_ID_FILE`, `LORE_EGRESS_ALLOW_PRIVATE` and `RUST_LOG`.

```sh
cargo build --release -p lore-runner
```

You need a running `iotadb` server for the queue. Delivery from the queue is at most once; see the `lease-client-iotadb` crate documentation.

## Scope and non-goals

- It does not speak the GitHub Actions or GitLab runner protocols. An importer that turns their workflow files into jobs is a possible later layer.
- Micro-VM isolation, agent sandboxes, log streaming, signed result evidence and artifact upload are not built.
- It is a service plus libraries. It has no web interface.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE).

## Attribution

`runner-core` adapts [cirun-agent](https://github.com/cirunlabs/cirun-agent) (MIT) and `executor-oci` adapts [rustwide](https://github.com/rust-lang/rustwide) (MIT or Apache-2.0). Full notices are in [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

## Security contact

Email security@webfold.ai. Do not open a public issue for a vulnerability.
