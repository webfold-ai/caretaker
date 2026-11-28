# Building lore-runner with Nix (tas-nix-build)

`flake.nix` builds this workspace on the Tasmanian Cloud build layer (`Tasmanian-Cloud/hosting-runtime`, `nix/`;
design `docs/tas-nix-build.md` there): binaries, SBOM, reproducible OCI images and the six gates. The licences
(`LICENSE-APACHE`, `LICENSE-MIT`, `THIRD-PARTY-NOTICES.md`) are untouched; the images carry
`org.opencontainers.image.licenses = MIT OR Apache-2.0` (the library's default label is AGPL).

## STATUS: the flake is wired and locked; the binaries do not compile at HEAD

`lore-runner` and `pipeline-intake` fail to compile, for reasons in this repository's dependencies, not in the
build layer. Everything else below was run.

| Crate | Compile error against the pinned dependencies |
|---|---|
| `lease-client-iotadb` (so `lore-runner`, and `pipeline-intake` with its default `iotadb` feature) | `iotadb::workflow::Command: Serialize` and `Event: Deserialize` are not implemented. No ref of `webfold-ai/iotadb` has serde on the workflow types, and `iotadb`'s `resp.rs` has no `WF*` commands at all: the crate targets a iotadb that is not published (the "control-plane migration in progress" note in `Cargo.toml`). |
| `pipeline-intake` (lib) | `unresolved import saga_pipeline::runner::LeaseBook`: saga's default branch (`42890a0`) moved `LeaseBook` to `fleet-lease`. |

Both are product changes (iotadb needs the serde derives and the `WF*` face, or this crate needs another client;
`pipeline-intake` needs `fleet-lease`), so they are reported, not patched here.

## What changed in the repository, and why

- `Cargo.toml`: `saga-pipeline` was `path = "../saga/crates/saga-pipeline"`, a sibling outside the repository that a
  hermetic build cannot see. It is now `git + rev` (saga `42890a0`, the default branch). `Cargo.lock` was
  **stale**: it did not contain `pipeline-intake`, axum, reqwest or `saga-pipeline`, named three unreachable
  `internal.example` sources, and `cargo build --locked` could not work. It was regenerated minimally
  (`cargo metadata`, existing versions kept; git sources redirected to local checkouts at the pinned revs with
  `url.<local>.insteadOf` in a scratch gitconfig) and now pins iotadb `657dc93`,
  hashtrinity `92a8863`, transport `829b91f`, relayfold `84169b1`, apeiron `255ca30`, saga `42890a0`. (It first pinned
  iotadb `20acbcd`, hashtrinity `8de00ef`, transport `1f15133`, relayfold `2a79c5a`, apeiron `a2b5093`; iotadb is an unpinned
  `git` dependency, so the lock moved it with `cargo update -p iotadb --precise 657dc93`, the rev that is on hashtrinity
  `92a8863`. saga stays at `42890a0`: saga-pipeline has no hashtrinity dependency.)
  To work on saga and lore-runner together use a local `[patch."https://github.com/Tasmanian-Cloud/saga"]` in an
  uncommitted `.cargo/config.toml`.
- `flake.nix`, `flake.lock`: seven inputs pinned by rev and narHash. `rustChannel = "1.99.0"` (no
  `rust-toolchain.toml`; `rust-version = 1.85`). Bins: `lore-runner`, `pipeline-intake`. No `deny.toml`: the shared
  policy is used.
- `crateNativeBuildInputs = [ git ]`: runner-core's `source::tests` run `git`.
- `testSkip`: five `executor-oci` tests need a Docker daemon (`failed to spawn docker`); they stay in a Docker lane.
- Two `TEMPORARY` blocks in `flake.nix` for tas-nix defects (below): `hashtrinity-vendorable` (02) and
  `saga-pipeline-only` (03).

## Commands

```sh
nix build .#lore-runner .#pipeline-intake        # blocked by the compile errors above
nix build .#lore-runner-sbom                     # CycloneDX 1.5, every crate: builds
nix build .#lore-runner-oci-layout               # (and .#pipeline-intake-oci-layout) once the binaries build
nix flake check                                  # six gates
nix run .#repro-check -- .#lore-runner-sbom      # build twice, compare
```

Only git-tracked files are visible to Nix: `git add` new files first. Builders need `sandbox = true`,
`sandbox-fallback = false`, Nix >= 2.34.5.

## Results (2026-10-23, x86_64-linux, Nix 2.34.6, `sandbox-fallback = false`, cold start)

| Item | Result |
|---|---|
| `lore-runner`, `pipeline-intake` binaries; OCI images; `repro-check` of them | **not built** (compile errors above) |
| `lore-runner-sbom` | builds (12 crates); `repro-check`: REPRODUCIBLE |
| gate `fmt` | **fail**: 164 diff hunks (largest: `lease-client-iotadb/src/lib.rs` 44) |
| gate `deny` | **fail**: licences only: `iotadb` has no `license` field; bans and sources pass (re-run 2026-10-23 at apeiron `255ca30`: the `apeiron` GPL-3.0 `LICENSE` finding is gone, `255ca30` ships the Apache-2.0 text and the SPDX field) |
| gate `audit` | **fail**: 5 advisories in the lock: `rustls 0.23.45` RUSTSEC-2026-0346/0347/0348/0349, `rustls-webpki 0.103.15` RUSTSEC-2026-0382 (update the lock). The log also prints a "couldn't check if the package is yanked" line per crate (no network in the sandbox); the gate ignores `yanked` on purpose |
| gates `test`, `clippy`, `doc` | **fail to compile** `lease-client-iotadb` (above); `doc` also reports 5 broken intra-doc links in it, `clippy` 2 `len() == 0` in `runner-core/src/daemon.rs:257,279` and 1 `must_use` in `executor-buildkit` |
| diagnostic: the crates that compile | the same gates with the workspace restricted to `--workspace --no-default-features --exclude lore-runner --exclude lease-client-iotadb --exclude pipeline-intake` (not committed): **tests pass**: runner-protocol 24, runner-core 27, executor-buildkit 15, executor-oci 15 (+5 skipped). clippy fails (above) |

No gate was weakened and no product code was edited, apart from the `saga-pipeline` dependency line and the lock.

## What was run

Only the tests above (the compiling crates, inside the Nix sandbox). The daemons were not started: they do not
build, and `lore-runner` additionally needs a iotadb with the `WF*` face and a Docker daemon for its executors.

## Known limits (tas-nix defects found while doing this; patches are in the lead's report)

- 02: a git dependency whose crate reaches outside its own directory cannot be vendored (hashtrinity's
  `hashtrinity_derive`); `hashtrinity-vendorable` hands the lib the same tree with the file inside the crate.
- 03: Crane runs `cargo metadata` on the whole workspace of a git checkout, and saga's workspace is not standalone
  (it reaches `hosting-core` outside the repository); `saga-pipeline-only` hands the lib the saga tree with the
  other members removed.
- 04: `pin-input.sh` cannot lock a flake with several private inputs (each run needs the others fetchable).

## Pinning and re-pinning the build layer

`inputs.tas-nix.url` names `hosting-runtime` rev `b42be0f2381f77a09e6cc86bb42f6d398b2e7b7a` (head of branch
`claude/vigilant-heisenberg-kjspke`). **That branch is not merged**; after the squash merge the rev may become
unreachable and every consumer must move to the merge commit:

1. Edit `rev=` in `flake.nix`.
2. Re-lock `tas-nix` from a trusted checkout at the new rev
   (`FLAKE_DIR=. <hosting-runtime>/nix/scripts/pin-input.sh tas-nix <checkout>`; it refuses a checkout at another
   rev or with local changes) and review the `flake.lock` diff like a `Cargo.lock` diff.
3. `nix flake check`. If the new tas-nix carries the fixes for defects 02/03, delete the two TEMPORARY blocks.

Git dependencies move the same way: the rev in `Cargo.toml`/`Cargo.lock` and in `flake.nix` together (the library
refuses a flake input at another rev than the lock), each on the dependency's default branch. Private repositories
cannot be fetched by a builder: lock them from a checkout at the pinned rev; builders substitute the tree from the
signed cache by narHash.
