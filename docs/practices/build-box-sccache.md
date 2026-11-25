# Practice: sccache on the build box

Source: [mozilla/sccache](https://github.com/mozilla/sccache), Apache-2.0. Pinned release v0.19.0
(the task brief named 0.19.0 as the workstation copy; the workstation actually has 0.15.0, the box had none).
See `NOTICE`.

## What it does and does not do

sccache is a compiler wrapper. Cargo calls it instead of `rustc`; it hashes the compiler, flags and
inputs and serves a stored artifact on a match. It caches library crates, including proc-macro
dependencies' rlibs, `-C incremental` compilations are **not** cacheable, and linking and some bin
and proc-macro outputs are reported as non-cacheable calls. Consequences:

* Set `CARGO_INCREMENTAL=0`. Caretaker's `[profile.dev] incremental = true` is otherwise honoured by
  cargo and every unit is passed through uncached.
* The win is on dependency-heavy builds from a cold `target/`. A warm `target/` is already served by
  cargo's own fingerprints; sccache helps when the target dir is new, as it is for every `box-run`
  against a fresh worktree, every Docker layer rebuild and every CI job.
* `webfold-coding-agent` records sccache as measured slower than nothing for its own build profile
  (incremental, bin and proc-macro heavy). It is therefore **not** enabled in that repository's committed
  cargo config. The box-wide wrapper applies to it only if a build there sets `CARGO_INCREMENTAL=0`; the
  gate reports the hit rate so that claim stays measurable.

## The box

`scripts/provision-build-box-sccache.sh` (idempotent, `--remove` undoes it) installs the pinned release
into `$BOXRUN_TOOLS/bin` after a sha256 check, writes a managed block in `$CARGO_HOME/config.toml`
(`[build] rustc-wrapper = <sccache>`; `box-run` pins `CARGO_HOME` to `factory/.cargo-home`, so every
`box-run` build inherits it) and writes `~/.config/sccache/config` with a local disk cache
(`factory/.sccache`) and a 10 GiB cap. It changes no manifest, no `Cargo.lock`, no `--locked`, no git pin.

Run it through the runner, from a worktree that contains the script:

```sh
box-run <worktree> -- scripts/provision-build-box-sccache.sh
```

Local disk first: no remote cache is configured. A bucket can be added later in the sccache config; the
gate accepts it only in addition to the disk cache.

## Docker and Nix

* `Dockerfile` and `Dockerfile.fleet-update`: pinned, checksummed sccache in the builder stage,
  `RUSTC_WRAPPER`, a 5 GiB cap and `CARGO_INCREMENTAL=0` in the environment, and a BuildKit
  `--mount=type=cache,target=/sccache` on each `cargo` step. `--locked` is unchanged.
* `nix/lib/default.nix`: `devShellSccache` (default true) puts sccache on the development shell only.
  The sandboxed package and gate derivations are deliberately left without a wrapper: they must stay
  hermetic so `tas-repro-check` can compare byte-identical builds, and crane's dependency derivation is
  their cache.

## The gate

`caretaker-gate build-box [--min-hit-rate F]` (library: `caretaker_gates::build_box`) probes the machine
it runs on, with the environment of the build (so run it under the runner) and fails when:

* no wrapper: neither `RUSTC_WRAPPER` nor `build.rustc-wrapper` is set, or it is explicitly empty;
* the wrapper is not sccache, or does not run;
* there is no local disk cache directory (`SCCACHE_DIR` or `[cache.disk] dir`);
* there is no explicit size cap (`SCCACHE_CACHE_SIZE` or `[cache.disk] size`).

It prints the hit rate from `sccache --show-stats`, enforced only with `--min-hit-rate`, and warns when
`CARGO_INCREMENTAL` is not `0`. `caretaker-gate profile build-box` runs the same gate.

Demonstrated on the real box: red before the provisioning script ran (three problems), green after;
fixtures and a fake-box end-to-end test are in `caretaker-gates/tests/gates.rs`.

## Not this: blaze

[blaze](https://github.com/indexable-inc/blaze) is not a faster sccache. sccache sits below cargo and
caches `rustc` outputs; blaze sits beside cargo and replaces it, with its own front end, resolver, fetcher
and linker, building with its own pinned Rust nightly and ignoring the repository's `rust-toolchain.toml`.
The two do not compose: there is no `rustc` for a compiler wrapper to cache.

Measured on `webfold` and `apeiron` on 2026-11-25, blaze is 17.6× faster than cargo on a warm edit of
`webfold`'s library (16.55 s to 0.94 s) and 3.4× on `apeiron` (1.53 s to 0.45 s), and cargo is faster cold
on the small crate (7.23 s to 9.80 s). The stable release cannot build at all on a fresh install
([#2432](https://github.com/indexable-inc/blaze/issues/2432)), and the pilot is scoped to the developer
loop, not to the gates, because of the toolchain pin and the second lock file. The full record, the
measurements and the named fixes are in [build-box-blaze.md](build-box-blaze.md).

## Not to break

The Pins gate (one commit per git source in `Cargo.lock`) and `cargo --locked` read `Cargo.lock`; the
wrapper sits below cargo, after resolution, and cannot change either. Measured: `cargo build --workspace
--locked` succeeds through the wrapper and `Cargo.lock` is byte-identical before and after.
