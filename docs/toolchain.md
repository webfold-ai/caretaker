# Rust toolchain consistency (`caretaker-toolchain`)

A repository names its compiler in several places that drift apart. A dependency update raises what the
graph needs, and the one place nobody updated becomes a build that fails only in CI, only in the image, or
only under Nix. The motivating case: `webfold-saas-api`'s Dockerfile built on `rust:1.88-bookworm` while the
lock needed 1.94, and nothing noticed because only `ARG RUST_VERSION` was watched.

```text
caretaker-toolchain check [--root DIR]... [--channel X.Y.Z | --latest]   exit 1 if anything would change
caretaker-toolchain apply [same] [--commit]                               rewrite; one chore(toolchain) commit per repo
```

`check` prints one `file:line: old -> new` line per site that is out of step. Exit codes: 0 consistent,
1 something would change (or, for `apply`, something could not be fixed), 3 error.

## Where a compiler is named (all of these are scanned)

| Site | Forms |
|---|---|
| `rust-toolchain.toml` / `rust-toolchain` | `channel = "1.88.0"` |
| `Cargo.toml` | `rust-version = "1.88"` (the MSRV, handled separately, below) |
| Dockerfile / Containerfile | `ARG RUST_VERSION=1.88`, `ARG RUST_IMAGE=rust:1.88-bookworm`, `FROM rust:1.88`, `FROM rust:1.88-slim AS b`, `docker.io/library/rust:1.88.0-alpine3.20` |
| compose, k8s, any `*.yml`/`*.yaml` | `image: rust:1.88-bookworm`, `build.args` `RUST_VERSION: "1.88"` / `RUST_IMAGE: rust:1.88-bookworm`, `- RUST_VERSION=1.88` |
| `flake.nix` | `rustChannel = "1.88.0"` |
| `.github/workflows/*.yml` | `toolchain: 1.88.0`, `dtolnay/rust-toolchain@1.88`, `run: rustup toolchain install 1.88.0` |

Image tags: only the version part of the tag is rewritten. The suffix (`-bookworm`, `-slim`,
`-alpine3.20`), comments, and the shape (`1.88` stays short, `1.88.0` stays full) are kept.
`rust:${RUST_VERSION}` is the ARG's business and is not a site of its own.

Floating references are reported and left alone: `rust:latest`, `rust:bookworm`, `rust:slim`, `rust:1`,
`stable`, `nightly-...`, `dtolnay/rust-toolchain@stable`.

An image pinned by digest (`rust:1.88-bookworm@sha256:...`) cannot be retagged without its digest going
stale. If it is below the target it is reported, counted as unresolved, left unchanged, and keeps `check`
(and `apply`) at exit 1. Re-pin the digest by hand.

## Rules (`caretaker_datasource::toolchain::decide`, pure and unit-tested)

* Versions compare numerically, component by component: `1.100.0 > 1.94.1 > 1.88.0 > 1.85.0`, and
  `1.88 == 1.88.0`. (As text, `1.100` sorts below `1.85`; that is the bug this avoids.)
* **needed** = highest `rust-version` over every package in the locked graph (`cargo metadata --locked`).
* **target** = highest of the policy (explicit channel, `--latest`, or, with several `--root`s, the fleet's
  own highest pin), every exact pin already present, and *needed*. Pins are never lowered.
* Every exact pin becomes the target. A short Docker version (`rust:1.94`, `RUST_VERSION=1.94`) already
  means "latest 1.94.x", so it counts as current when its minor equals the target's minor; a stale short
  one is rewritten to the target (short if the target has no patch, else full) so it converges.
* An MSRV is a promise about the minimum: only ever raised, and only to *needed*. Never set to the toolchain.
* `--commit` refuses a repository with uncommitted edits in the files it would rewrite.

## Automatic runs

* `scripts/fleet-update.sh` runs `caretaker-toolchain apply --commit` after `caretaker-pins` (a pin update
  is what raises the need) and before `caretakers-bump`; a non-zero exit marks the repo failed. Set
  `CARETAKER_RUST_CHANNEL=X.Y.Z` or `latest` to move the fleet forward. That script runs from
  `deploy/k8s/fleet-update.yaml`.
* `caretakerctl verify --profile toolchain` runs the same check as a gate (`ProfileCommand::Toolchain`,
  evidence kind `dependency-scan`, producer `caretaker-toolchain`). It fails on any pending change and
  when the locked graph cannot be read; floating references do not fail it. It is a standalone profile
  so it does not touch `rust-fast`/`rust-standard`; add `ProfileCommand::Toolchain` to those once the
  `Pins`/`BaseFresh`/`NoRegression` command set has landed.

## Tests

`caretaker-datasource/src/toolchain.rs` (version order with negative controls, every site form, suffix and
comment preservation, floating, digest-pinned), `caretaker-datasource/tests/toolchain_cli.rs` (the
image 1.88 / graph 1.94 regression through the real binary: `check` exits 1 naming file and line, `apply`
rewrites to `1.94-bookworm`, a second `apply` is a no-op; controls for a consistent repo, a higher pin, a
digest pin), `caretaker-verification/tests/toolchain_gate.rs` (the same case through `run_profile`).
