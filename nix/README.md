# caretaker-nix

Reproducible, sandboxed [Crane](https://github.com/ipetkov/crane) builds for Rust workspaces: one Nix flake that
builds the binaries, runs each gate (fmt, clippy, test, doc, deny, audit) as its own derivation, emits a
CycloneDX SBOM and an OCI image, and ships a script that rebuilds twice and compares bytes. It is the
**reusable half of `tas-nix-build`**, moved here from `Tasmanian-Cloud/hosting-runtime` so that every
repository can take it as one flake input without depending on the platform repository it was born in.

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
  is Rust (`caretakerctl`), not more shell. (3) Consumers (hosting-runtime, webfold, memoryfold, sangdb and others)
  still point at the old home and vendor copies; they move one at a time, and the copies are then deleted.
