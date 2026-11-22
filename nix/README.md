# caretaker-nix

Reproducible, sandboxed [Crane](https://github.com/ipetkov/crane) builds for Rust workspaces: one Nix flake that
builds the binaries, runs each gate (fmt, clippy, test, doc, deny, audit) as its own derivation, emits a
CycloneDX SBOM and an OCI image, and ships a script that rebuilds twice and compares bytes. It is the
**reusable half of `tas-nix-build`**, moved here from `Tasmanian-Cloud/hosting-runtime` so that every
repository can take it as one flake input without depending on the platform repository it was born in.

## Why this layer exists

The point is that the gates are defined once, in the flake, and do not depend on a hosted CI service to
mean anything.

* **Any machine can run any gate.** `nix build .#checks.<system>.<gate>` runs the same derivation on a
  laptop, in a container, or on a server. Its result depends on the flake's locked inputs, not on a runner's
  image, its cache, or whether a hosted service is up. A gate that fails here fails the same way everywhere.
* **Hosted CI is not the source of truth.** The GitHub Actions workflows in this repository run overlapping
  checks (cargo check, test, fmt, clippy), but the gates themselves are defined in the flake. When a hosted
  runner does not start a job, the flake's gates can still be run locally with the same inputs.
* **Reproducibility is measured, not assumed.** `nix/scripts/repro-check.sh` rebuilds a binary twice and
  compares the bytes. The fixture's `fixture-canary` (which embeds the wall clock) is there to show the check
  rejects a non-deterministic build.
* **Each gate is its own derivation.** A failing clippy run does not hide the test results, and one gate can
  be rerun alone. `nix build` caches each derivation, so unchanged gates do not rerun.
* **The SBOM and the OCI image come from the same build graph.** They are outputs of the flake, not files
  generated afterwards in a separate job.

The limits, stated plainly:

* Nix must be installed on whatever does the build. The Nix sandbox must be on. Production builders must
  run Nix 2.34.5 or later (CVE-2026-39860); the rig described under *Status* ran Nix 2.26.3, for evaluation
  and testing only.
* Private git inputs must be reachable and pinned to a `rev`. A missing or unreachable input fails
  evaluation. It is never silently replaced.
* Docker is a delivery format here (the OCI image), not the build environment.

The full rationale is the decision record `Tasmanian-Cloud/tasmanian-cloud`
`docs/decisions/2026-10-21-tas-nix-build.md`. This section summarises the facts above from this repository.

## Use

```nix
inputs.tas-nix.url = "git+https://github.com/Ptyktos/caretaker?dir=nix&rev=<40 hex>&shallow=1";
outputs = { tas-nix, ... }: tas-nix.lib.mkRustFlake { name = "my-service"; src = ./.; bins = { my-service = { }; }; };
```

`nix flake init -t "git+https://github.com/Ptyktos/caretaker?dir=nix"` writes a working starting point. The API
(`lib.mkRustFlake`, `lib.mkRustPipeline`, `lib.mkOciImage`, `lib.defaultDenyConfig`) is documented in the header of
`lib/default.nix` and is unchanged from `tas-nix-build`, so a consumer changes only the input URL.

## Provenance

Copied **unchanged** from `Tasmanian-Cloud/hosting-runtime` at commit `69216bb31bf7c7581c190e6e3cc6af125121d34d`
(`nix/`): `lib/` (default, pipeline, toolchain, oci, deny.default.toml), `templates/rust-service`,
`examples/zentinel`, `scripts/{pin-input,repro-check}.sh`, `tests/fixture`. Changed in the move: this `flake.nix`
(the reusable outputs only, with the fixture as its check), the template and example input URLs, this README.
Design and decision record: `Tasmanian-Cloud/tasmanian-cloud` `docs/decisions/2026-10-21-tas-nix-build.md`.

Not moved, because it belongs to the platform and not to the library: hosting-runtime's own slices (`tas-lb`,
`edge-lb`) and their locks, `local-smoke.sh`, and the binary-cache operations (`attest`, `cache-*`).

## Status: read before relying on it

> Update 2026-11-22: the build box runs Nix 2.35.6 and the fixture's gates were reported passing there on 2026-11-15; see [docs/practices/nix-gates-on-the-build-box.md](../docs/practices/nix-gates-on-the-build-box.md). The text below is the original 2.26.3 evaluation record.

* **Verified** (Nix 2.26.3 from Debian, root, in a privileged test container with the Nix sandbox on, 4 CPUs):
  the flake locks (`flake.lock` is the one generated there); `lib` exposes `mkRustFlake`, `mkRustPipeline`,
  `mkOciImage`, `defaultDenyConfig`, `gateNames`; the fixture's packages and all six gates evaluate and **build**;
  `nix build --rebuild` reproduces `fixture-svc` byte for byte; the same check **rejects** `fixture-canary`
  (a build script that embeds the wall clock) as non-deterministic; each gate really runs (clippy with
  `--deny warnings`, the fixture's 2 tests, cargo-deny bans/licenses/sources) and the `fmt` and `clippy` gates
  **fail** on a deliberately badly formatted and lint-bearing crate and pass again once restored.
* **Not verified:** `nix flake check --no-build` does not work (it cannot realise the small source-assembly
  derivations; the original README says the same: run `nix flake check`, or `nix eval` the `.drvPath`s); the
  `oci` and `sbom` outputs; the `audit` gate against a vulnerable crate (it passed on a clean fixture); any real
  consumer (hosting-runtime, webfold, ...) built from this input; anything on Nix 2.34.5 or later. The decision
  record requires 2.34.5+ for production builders (CVE-2026-39860, sandbox escape); 2.26.3 was used only to
  evaluate and test, and this container is not a builder. The rig also has `sandbox-fallback = true`, which the
  decision record forbids for builders.
* **Known debt, in order:** (1) `lib/pipeline.nix` still carries the `slice` machinery that reads
  hosting-runtime's source tree; it is unused here and should be split out. (2) `scripts/*.sh` are shell; the plan
  is Rust (`caretakerctl`), not more shell. (3) Consumers (hosting-runtime, webfold, memoryfold, iotadb and others)
  still point at the old home and vendor copies; they move one at a time, and the copies are then deleted.
