# Rust toolchain consistency (`caretaker-toolchain`)

A repository names its compiler in several places that drift apart: `rust-toolchain.toml`,
`rust-version` (MSRV) in `Cargo.toml`, `ARG RUST_VERSION` in a `Dockerfile`, `rustChannel` in
`flake.nix`, `toolchain:` in a workflow. A dependency update raises what the graph needs, and the one
place nobody updated becomes a build that fails only in CI, only in the image, or only under Nix.

```text
caretaker-toolchain check [--root DIR]... [--channel X.Y.Z | --latest]   exit 1 if anything would change
caretaker-toolchain apply [same] [--commit]                               rewrite; one chore(toolchain) commit per repo
```

Rules (`caretaker_datasource::toolchain::decide`, pure and unit-tested):

* **needed** = highest `rust-version` over every package in the locked graph (`cargo metadata --locked`).
* **target** = highest of the policy (explicit channel, `--latest`, or — with several `--root`s — the
  fleet's own highest pin), every exact pin already present, and *needed*. Pins are never lowered.
* Every exact pin (toolchain file, Docker ARG, flake, workflow) becomes the target. Floating channels
  (`stable`, `nightly-…`) are reported and left alone.
* An MSRV is a promise about the minimum: only ever raised, and only to *needed*. Never set to the toolchain.
* `--commit` refuses a repository with uncommitted edits in the files it would rewrite.

`scripts/fleet-update.sh` runs it after `caretaker-pins` (a pin update is what raises the need) and before
`caretakers-bump`. Set `CARETAKER_RUST_CHANNEL=X.Y.Z` or `latest` to move the fleet forward.
