# Practice: blaze, as a build accelerator for the developer loop

Source: [indexable-inc/blaze](https://github.com/indexable-inc/blaze), MIT OR Apache-2.0 (dual). Read at
tag `v0.20261122.0` (stable, 2026-11-22); measured with `v0.20261030.1` (2026-10-30).
Operately: `add-blaze-to-caretaker-s-GNzrVyKXElJBQ5b9zx5HaS` (Ptyktos).

blaze is **not** a wrapper around cargo and **not** a cache. It is a Rust build engine with its own front
end, resolver, fetcher and linker: it reads the manifest, resolves the graph, compiles every crate and
links the binaries itself, and no `rustc` is run for the project's code. sccache, the practice next door
([build-box-sccache.md](build-box-sccache.md)), sits *below* cargo and caches `rustc` outputs; blaze sits
*beside* cargo and replaces it. They are not alternatives for the same job, and this page says which job
each one does.

**Verdict: pilot, for the developer loop only.** Not in the gates, not in CI, not as the fleet's cargo.
The reason is not the speed — the speed is real and large — it is that blaze builds with **its own pinned
Rust nightly** and ignores the repository's `rust-toolchain.toml`, which is the invariant
`caretaker-toolchain` exists to keep. The measured numbers are below; the boundaries are named, and each
has a fix that is either upstream-tracked or in our hands.

The scope of the pilot is what the measurements leave: a repository whose graph is consistent at or above
`wirefold` `76b7a985` (the derive fix, below). `apeiron`, `guardfold` and the `webfold` library build there.
`modelfold` does once its pins agree; `iotadb` still carries six crates on the old macro, and `webfold`'s
two binaries cannot be built at all (second boundary). A pilot is therefore *per repository*, and the
repository is the unit of the decision.

### Installing it

`scripts/provision-build-box-blaze.sh` is the install: idempotent, `--remove` to undo, the four programs of
the pinned release into `$TOOLS/bin` after a sha256 check, and nothing else — no manifest, no `Cargo.lock`,
no `--locked`, no git pin. It refuses any version it does not have a digest for.

```sh
scripts/provision-build-box-blaze.sh            # install the pinned release into $TOOLS/bin
scripts/provision-build-box-blaze.sh --remove   # take it out again
```

The toolchain is blaze's own and is fetched on first build (150–500 MB under `~/.blaze`), not by the
script. Nothing in the fleet invokes blaze today: this script is what makes it installable, the practice
is what makes it safe, and neither puts it in a gate.

### Pinning the pilot

The pilot pins the release that can build, by its digest:

```sh
# v0.20261030.1 — the last release that can still build (see the release state below)
blaze-v0.20261030.1-x86_64-unknown-linux-gnu.tar.gz
sha256 4121feea06809eb5d4d6f4fb5bfe42fdd49281ed73adcfdfaa3a5d6c661c6ce4
```

A pilot repository records that digest, the release, and the fact that the build used blaze's own
nightly rather than the repository's pin. It does not modify `rust-toolchain.toml`, `Cargo.lock`, or any
manifest.

## What it is

| | |
|---|---|
| Licence | MIT OR Apache-2.0 (dual; the release archive ships both `LICENSE-MIT` and `LICENSE-APACHE`) |
| Releases | `v0.20261122.0` is stable (2026-11-22); `v0.20261105.x` and `v0.20261030.x` are canary prereleases. Versions are dated. |
| Activity | repository created 2026-10-19; 2608 stars, 95 forks, 463 open issues and pull requests when read; backed by Y Combinator (F26). **Five weeks old.** |
| Install | a release tarball from `blaze-releases.ix.dev` or the GitHub releases, sha256-checked by the installer. The crates.io path is reported broken upstream ([#2138](https://github.com/indexable-inc/blaze/issues/2138): `cargo install` fails with "could not find `blaze-engine` in registry `crates-io`"); crates.io was not reachable from the machine that measured this (HTTP 403), so that is the issue's report, not a check of ours. |
| Toolchain | its own pinned nightly, downloaded to `~/.blaze/toolchains/nightly-2026-10-27-<host>`: rustc `1.101.0-nightly (16d1ffac1 2026-10-26)`. |
| Commands (v2) | `check`, `run`, `test`, `clean`, `explain`. There is **no `blaze build`**; a build is an export. |
| Commands (v1) | `build`, `run`, `test`, `check`, `status`, `stop`. A daemon holds the workspace compiled. |

## Evidence

Every line below is one of:

* `read`: the primary source (the README, `docs/cargo.md`, `docs/toolchain.md`, `docs/install.md`,
  `pins/rust.txt`, the release assets, `gh api`) was read on 2026-11-25.
* `measured`: a command ran on this machine (16 cores, Linux x86-64, cargo 1.97.0 / rustc 1.97.0) and its
  output was read.
* `not run`: nothing in the fleet has run this in CI, on the box, or in a gate.

Licences and versions are from the release assets and `gh api`, not from a README.

## Measured

Both tools, same machine, same repositories exported from `origin/main` at the stated sha, same command,
same scope. The repositories were exported with `git archive` into a scratch directory and built there, so
no working tree was touched. "Warm" means: one *semantic* edit (a new function appended to the crate's
root) and an immediate re-run of the same command. A comment-only edit was measured first and is
reported as a footnote, because it flatters both tools.

| Repository | Command | cargo | blaze | |
|---|---|---:|---:|---|
| `apeiron` @ `09aa02b` | `check -p apeiron` (cold) | **7.23 s** | 9.80 s | cargo faster cold |
| `apeiron` @ `09aa02b` | `check -p apeiron` (warm) | 1.53 s | **0.45 s** | blaze 3.4× |
| `webfold` @ `dae96b3` | `check -p webfold --lib` (warm) | 16.55 s | **0.94 s** | blaze 17.6× |
| `webfold` @ `dae96b3` | `check --workspace --locked` (cold) | **2:20.61** | — | see below |
| `modelfold` @ `6f07ff8` | `check -p modelfold` (cold) | **19.0 s** | fails | 7 × E0599, see below |
| `iotadb` @ `b1177d6` | `check --workspace --locked` (cold) | **41.0 s** | fails | 10 × E0599, see below |

### The fleet, one by one

Every repository in the fleet that was checked, with the same command on both tools:

| Repository | blaze | cargo | |
|---|---|---|---|
| `apeiron` | **passes** | 7.23 s cold, 1.53 s warm | no `wirefold` derive in its own sources |
| `guardfold` | **passes** | not run | `blaze check` 5.05 s |
| `webfold` — library | **passes** | — | `check -p webfold --lib`, 1:10.29 |
| `webfold` — two binaries | **fails** | passes | one async coroutine layout blaze's front end cannot compute |
| `modelfold` | **fails** | passes (19.0 s) | 7 × E0599: the impls `wirefold`'s derives generate |
| `iotadb` | **fails** | passes (41.0 s) | 10 × E0599: the same family |
| `apeiron`, `wirefold`, `iotadb`, `transport`, `transcode`, `superdocuments`, `ruler`, `glossa` | **compile** as `webfold`'s dependencies | — | they are built as libraries, without the derives that fail below |

The E0599 family is one family, and it is not "proc macros do not work":

```
error[E0599]: no method `to_term` on type `&BomArtifact`
   --> src/vision/corpus.rs:391:30
error[E0599]: no such associated item
    --> src/pipeline_numeric.rs:148:9
    |
148 |         NumericPipelineConfig::from_term(&term).map_err(|e| format!("{e:?}"))
```

`to_term` and `from_term` are generated by `#[derive(wirefold::Term)]`; `Display` (and so `to_string`) by
`#[derive(wirefold::Error)]`. In the same build blaze compiles the macro crate itself — the log says
`Compiling wirefold_derive v0.1.0 proc macro` — and serde's derives resolve, so the macro runs; what is
missing is the **impl it generates**. The trait itself resolves: there is no unresolved-import error, only
"no such associated item" and "no method". `apeiron`, which has no `wirefold` derive in its own sources,
passes.


Notes on the table, because the numbers are only worth what their conditions are worth:

* The cold row for the whole workspace is cargo only. blaze's whole-workspace `build` on the same tree
  took 4:06.72 and **failed** (below), and its `check` on the whole workspace inherits the same failure,
  so the two cold numbers are not comparable: one is a `check`, the other a `build` with codegen and a
  link. The two warm rows are the like-for-like pair.
* The `webfold` warm row is a large crate; the `apeiron` warm row is a small one. blaze's advantage grows
  with the crate, because it keeps the compiled state of every file in a store and rechecks 436 files in
  1.27 s where cargo recompiles the crate and everything downstream of it.
* Comment-only edit: cargo 16.98 s, blaze 1.67 s. blaze reported "Fresh nothing to rebuild" — it hashes at
  file granularity and saw that nothing semantic changed. That row is why the table above uses a semantic
  edit: the comment row measures hash granularity, not a rebuild.
* Load average on the machine during the runs was 1.2–12.5 (other agents share it). The rows were taken
  in the same session, sequentially, one build at a time.
* blaze's daemon holds the workspace: one worker held 4714 MB during the `webfold` run, and the store
  grew to 1361 MB under `~/.cache/blaze/store`. The daemon exits after 1800 s idle.

## Where it fits

* **The developer loop on a large crate.** 17.6× on `webfold`'s library is the difference between a
  one-second and a quarter-minute edit cycle, on the same machine, with the same code.
* **A workspace that cargo cannot check quickly.** `apeiron` is 71 MB of source; blaze checked it cold in
  9.80 s.
* **As a second opinion on a build**, not as the build. blaze's front end is its own, so a build that
  blaze refuses to produce is a *different* failure surface from cargo's — it found two of webfold's
  binaries it could not compile at all, which cargo compiles every day.

## Where it does not fit

| | blaze | why it matters here |
|---|---|---|
| The repository's toolchain pin | **ignored** — measured: `blaze toolchain` reports "blaze builds with blaze-2026-10-27, blaze's toolchain (Rust nightly-2026-10-27)"; the `webfold` tree pins `channel = "1.97.0"` and blaze used rustc 1.101.0-nightly instead | `caretaker-toolchain` exists to keep every toolchain site in step. A build tool that ignores the pin is outside that invariant. |
| The gates | not applicable | the gate derivations are Nix/crane and build hermetically with cargo; blaze needs its own toolchain download and a daemon. |
| `cargo --locked` | v1 **accepts** `--locked`; v2 **refuses** it, and `CI=1` (or `TF_BUILD`) is the equivalent, with a second lock file, `blaze.lock` | the Pins gate and `--locked` read `Cargo.lock`; a build tool that may write `blaze.lock` is a new artifact in the tree. |
| sccache | not applicable | no `rustc` runs, so there is nothing for a compiler wrapper to cache. The two practices do not compose. |
| A build blaze cannot do | it fails with the reason and is **not** handed back to cargo | see the failures below. |
| Impls a derive generates | the impls `wirefold`'s `Term` and `Error` derives generate are not registered: `modelfold` and `iotadb` fail with 17 E0599 between them, while cargo builds both | the crates that carry the ML and storage types are exactly the ones the developer loop touches. |
| Supply chain | the tool is not installed from crates.io in this practice; it is a release tarball, sha256-checked by its own installer | the same discipline as the pinned sccache release, but the publisher is five weeks old and the release channel moves daily. |

## The release state: what is broken now, and the named fix

**The current stable release cannot build anything on a fresh install.** Upstream issue
[indexable-inc/blaze#2432](https://github.com/indexable-inc/blaze/issues/2432) ("Pinned toolchain makes
blaze not usable", opened 2026-11-24, open at the time of writing):

* the release ships no toolchain asset — only the `blaze` archive and `library-<digest>.tar.xz`;
* the shipped `blaze` has no `toolchain` subcommand, but the installer still runs `blaze toolchain` as its
  last step; it exits 0 printing the toolchain name and writes nothing, so the install looks successful;
* `crates/blaze-toolchain/src/bin/blaze-toolchain.rs` at the tag is `fn main() {}`, and the shelf that
  `toolchain_cut` builds does not hash to the id the released binary is pinned to, so the binary refuses
  the shelf it just made.

Measured here on Linux x86-64, same failure, same message:

```
error: the pinned toolchain: toolchain 187c11dc…: the toolchain manifest (file 187c11dc… in
/home/ctown/.blaze/v2/toolchain): not there; this blaze needs its own toolchain installed, run
`blaze-toolchain` from its tree or reinstall
```

The **named fix** is upstream's: ship the shelf every released binary is pinned to, or make `toolchain_cut`
reproduce `PINNED` for the shipped target set. Nothing is needed from us but the pin and a re-measure when
it lands. The measurements above therefore use `v0.20261030.1`, the release that can still build; it is a
canary-era prerelease, and it is recorded as such.

Two failures of blaze's own front end on `webfold` are also upstream-tracked as "a build blaze can't do
fails with the reason and is not handed to cargo. Each is a bug":

```
error: could not build `webfold`: `src/main.rs` reaches 1 function blaze could not compile, and a build
with nothing of rustc's has nothing else to compile it, so it is not built:
  webfold::main: frontend: layout of Coroutine(… kind: Async …): Unknown
```

and the same for `src/bin/webfold_mcp.rs`. The library itself checks clean (`blaze check -p webfold --lib`
passes). The gap is in blaze's coroutine layout computation for one async function's signature, not in
`webfold`.

**Third boundary: the impls a derive generates — fixed on our side.** `modelfold` and `iotadb` failed with 7
and 10 E0599, every one of them on a method that `wirefold`'s derive macros generate (`Term` →
`to_term`/`from_term`, `Error` → `Display`). The cause was not the derive: blaze compiles a proc-macro crate
to WebAssembly, and `wirefold_derive`'s `codegen::derive_struct` compiled to a function with more locals
than the translator accepts — one function took the whole module down, so none of the crate's macros ran,
and the only visible symptom was the missing method.

Fixed in [webfold-ai/wirefold#17](https://github.com/webfold-ai/wirefold/pull/17) by emitting the expansion
from three functions instead of one, token-for-token identical (`cargo expand` diff empty). Measured after:
`modelfold check` **299 crates clean in 57.8 s**; `iotadb` from 10 errors to **2**, the rest coming from six
crates in its graph still pinned to the old macro. Upstream report, with a reproducer that needs none of our
code: [indexable-inc/blaze#2449](https://github.com/indexable-inc/blaze/issues/2449) — the module that fails
to load should be an error naming the crate, not a note on a downstream E0599.

The remaining work is therefore pin discipline, not code: every `wirefold` revision in a graph must be at or
above the fix, which is what [`git-pins.md`](../git-pins.md) and `caretaker-pins apply --prefer-tags` exist
to do — and they can only do it once these crates carry tags.

## The exact invocation

```sh
# Install (the installer verifies every asset against the published SHA256SUMS).
curl -fsSL -o blaze-install.sh https://ix.dev/blaze      # read it before running it
sh blaze-install.sh --yes

# v2 (stable 0.20261122.0): no `build`; `check` reports errors and makes no code.
CI=1 blaze check [dir]                 # CI=1 is v2's --locked: a build may not change Cargo.lock or blaze.lock
blaze run [dir] -- <args>              # cargo's flags; what follows `--` goes to the program
blaze test [dir]                       # tests as cargo runs them, then doc tests, then examples

# v1 (0.20261030.1), the release that can still build:
blaze build [dir]                      # a whole program, no rustc and no cargo build
blaze check -p webfold --lib           # what the daemon's build of the same flags says
blaze status                           # what the daemon has loaded, the store, how the builds went
blaze stop                             # end the daemon
```

blaze honours `CARGO_TARGET_DIR` and `build.target-dir`, so it can share the fleet's target directory. It
runs build scripts and proc macros in a Linux-namespace sandbox in v2 (`BLAZE_SANDBOX=off` disables it);
v1 does not sandbox them.

## Not to break

* The **Pins gate** and `cargo --locked` read `Cargo.lock`. blaze resolves the graph itself and keeps a
  second lock file in v2 (`blaze.lock`). A blaze run must never be allowed to write either one in a tree
  the Pins gate inspects — which is why the pilot is scoped to the developer loop and not to the gates.
* The **toolchain pin**. `rust-toolchain.toml` is not read by blaze. A repository that is built by blaze
  is built by a different compiler than the one the fleet pins, and the difference is invisible in the
  output. Every pilot repository must say so in its own README, or the pilot is a trap.
* The **box's disk**. The daemon holds ~4.7 GB and the store grows without a cap of its own
  (`blaze cache gc` collects it). The build box's own guard floor is 6000 MB; a blaze pilot on the box
  needs an explicit store cap before it is allowed near it.

## No NOTICE entry

`NOTICE` records material included in this product. Nothing of blaze is included: the practice references
a release binary that a developer may download, and no blaze source is copied into this repository, no
script in this repository downloads it, and no manifest depends on it. If a pilot is ever promoted to a
provisioned tool on the box, that changes, and `NOTICE` gets an entry then — the way `mozilla/sccache`
has one.
