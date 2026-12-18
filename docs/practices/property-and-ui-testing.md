# Practice: the verification stack — Hegel properties, Lean models, Bombadil UI runs, all as caretaker gates

Added 2026-11-30. Status: **PLAN WITH EVIDENCE. Nothing here was built, compiled or run.** Owner direction, 2026-11-30:
"use hegel on iotadb + more lean, for everything; bombadil, and check caretaker as well." No cargo, nix, docker, node or
chromium was run on this machine or on the build box to write this page (hold until the owner sends GO).

**Relation to the merged docs.** The tool-by-tool survey is already merged and is **not repeated here**:
[`testing-toolkit.md`](testing-toolkit.md) (caretaker PR #31, Operately `caretaker-fleet-testing-GBT0y65W4Yk9TCPRS8LTzS`,
read 2026-11-22: proptest, Hegel, testscript-rs, Bombadil, Antithesis DST, Fluke, Madness) and
[`testing-engine.md`](testing-engine.md) (which tool answers which question, the `proptest` first use and its mutation
controls, how to run on the box). Read those first. What is **new on this page**:

| New here | Section |
|---|---|
| Hegel facts read from the source at `main` on 2026-11-30 (how the engine arrives, MSRV, replay settings), not just from the crate page | 2 |
| The iotaDB-specific plan: properties per component, what existing checkers stay, where the code goes | 3 |
| Lean: which new models, and the pairing that stops spec and test drifting | 4 |
| Bombadil facts the toolkit marked "not yet known" (spec language, browser need, replay, terminal driver) | 5 |
| Caretaker gate wiring, receipts bound to the exact subject, NOT RUN rules, finding path | 6 |
| Box admission order and measurement command | 6, 7 |
| The ordered plan and the owner decisions | 8 |

### Conflicts between this page and the merged docs

Not resolved silently; the owner or a follow-up PR picks.

| # | Merged docs say | This page says | Note |
|---|---|---|---|
| C1 | `testing-toolkit.md`: Hegel and Bombadil are **Pilot**. `testing-engine.md`: both are **ADOPT LATER**. (The two merged docs already disagree.) | Owner direction 2026-11-30 asks to use them: this page is a plan to adopt, gated on the owner decisions in section 8 | The verdict rows in both merged docs should be updated once the owner decides |
| C2 | Hegel pilot candidates: "the iotadb event log or the saga executor" | First slice is `iotadb-log` frame and scan, then Lorelake | `iotadb-log` is the journal under the event log; the saga executor was not read here |
| C3 | Bombadil "would be a second QA producer beside `webfold-qa`" ingested as versioned JSON (`docs/qa-checks.md`) | `QaKind` has three kinds and the native envelope has no slot for a property violation, so a new `UiProperty` gate and evidence kind is proposed | Either extend `QaKind` or add the new kind; undecided |
| C4 | `hegeltest` 0.54.1 | 0.54.2 (released 2026-11-24) | Version drift, not a disagreement |
| C5 | Bombadil: report format, determinism and terminal driver "not yet known"; manual "not read" | Read on 2026-11-30: binary trace file, replay by `--reproduce`, terminal driver via a PTY; a fuzz seed flag is still UNKNOWN | This page supersedes those lines |
| C6 | `testing-engine.md`: Bombadil "default properties only" because of R3 | Same, kept as the first Bombadil spec; TypeScript specs stay an owner decision | Consistent, listed so it is not lost |

The merged docs' rule that every Hegel result carries a proptest baseline and a seeded-defect control is **kept**, not
changed.


**Evidence tags.** `VERIFIED <source> <date>` = read in that file or URL on that date. `ASSUMED` = inferred, not read or
run. `UNKNOWN` = not found; stays UNKNOWN until measured. Sources are cited at `main` of each repository on 2026-11-30
(iotaDB `f6c4d338`, caretaker `475e722`), not at a release tag, unless a tag is named.

## 1. Answer first

1. **Hegel (Rust frontend only).** Usable as an ordinary dev-dependency. The engine is a pure-Rust crate linked in, not a
   downloaded library, so it can build offline from `Cargo.lock`. It does state-machine testing, shrinking, a seed, and a
   printed replay blob. It is beta and edition 2024. First slice: `iotadb-log` frame and torn-tail recovery (zero
   dependencies today), then Lorelake.
2. **iotaDB already has checkers; Hegel adds input generation, shrinking and stateful sequences. It replaces none of them.**
   One finding from reading the code: refs are last-write-wins in `merge_from` and there is no compare-and-swap, so the
   "no acknowledged write lost" statement is a **design to add**, not a property of today's code (section 3).
3. **Lean.** Four new models, each paired with a Hegel property over the same Rust function (section 4). Lean statements
   about the *design* (ref CAS) can be written before the Rust exists; the Hegel test is what shows the Rust does not yet
   satisfy them.
4. **Bombadil.** A single Rust binary with an embedded JS engine; specs are TypeScript or JavaScript modules. A web run
   needs Chrome or `chrome-headless-shell`, which the build box did not have on 2026-11-22. The terminal driver needs no
   browser. Apply to webfold-webgui (web) and peregrine (terminal); not to nexus until its UI contract is read.
5. **Caretaker.** Each of the three is a gate whose receipt is keyed on `EvaluationSubject` (head, base, patch id, policy
   digest, profile digest). **Caretaker has no such gate today**: `ProfileCommand` is a closed enum, so this needs new
   variants (section 6). A gate that did not run must never be `Skipped`, because `Skipped` counts as passed.

## 2. Hegel (`hegeldev/hegel`)

| Fact | Status |
|---|---|
| Family of property-based testing libraries inspired by Hypothesis; the engine `libhegel` has a C ABI; frontends for Rust, Python, TypeScript, C++, Java, C#, OCaml. MIT. "Beta ... may make breaking changes." | VERIFIED `README.md` of hegeldev/hegel main, 2026-11-30 |
| Rust crate is `hegeltest` (lib name `hegel`), version 0.54.2 released 2026-11-24, `edition = "2024"`, `rust-version = "1.86"` | VERIFIED `frontends/rust/Cargo.toml`, releases page via `gh api`, 2026-11-30 |
| **How the engine arrives:** `hegeltest` depends on `hegeltest-c = "=0.53.2"` (lib name `hegel_c`, crate types cdylib, staticlib, rlib), "linked in as an ordinary Rust dependency". There is **no `build.rs`** in `frontends/rust`. `static-engine` is a deprecated no-op. The prebuilt `libhegel-*` assets on GitHub releases are for other-language frontends, not needed for Rust | VERIFIED `frontends/rust/Cargo.toml`, `frontends/rust/AGENTS.md`, `gh api .../contents/frontends/rust` (no `build.rs`), 2026-11-30 |
| Engine dependencies: `rand`, `dashu-int`, `miniz_oxide`, `rustc-hash`, `hashbrown`, `libm`, `once_cell`, `toml`; on unix `rustix` | VERIFIED `libhegel/Cargo.toml`, 2026-11-30 |
| **Offline build from a pinned lock:** follows from the two rows above (registry crates only, no downloaded binary, no `build.rs` in `hegeltest`). `hegeltest-c`'s own build script, if any, was not checked | ASSUMED. `libhegel/` has a `build.rs`? UNKNOWN; list `gh api repos/hegeldev/hegel/contents/libhegel` showed `src`, `include`, `scripts`, `cbindgen.toml` and no `build.rs` at top level |
| **MSRV:** crate 1.86; this workspace is 1.89 (`AGENTS.md`). iotaDB's own pin: `flake.nix` has `rustChannel = "1.99.0"`; no `rust-toolchain.toml`, no `rust-version` in the root `Cargo.toml` | VERIFIED iotaDB `flake.nix`, `Cargo.toml`, 2026-11-30. Whether 1.99.0 is a value nix resolves today: UNKNOWN |
| **Edition:** hegeltest is edition 2024; iotaDB and `iotadb-log` are edition 2021. A dependency's edition does not constrain the consumer | ASSUMED (Cargo behaviour, not run) |
| **A test:** `#[hegel::test] fn t(tc: TestCase) { let v = tc.draw(gs::vecs(gs::integers::<i32>())); assert_eq!(...) }`; on failure it prints the minimal counterexample | VERIFIED `frontends/rust/README.md`, 2026-11-30 |
| **Stateful testing:** `#[hegel::state_machine]` on an `impl` with `#[rule]` and `#[invariant]` methods, run with `hegel::stateful::machine(sm).run(tc)`; default step count `DEFAULT_STEP_COUNT`; `#[hegel::concurrent_state_machine]` runs rules from worker threads. Assumptions inside a rule are not transactional: put `tc.assume` first | VERIFIED `frontends/rust/src/stateful.rs`, 2026-11-30 |
| **Shrinking:** a `Shrink` phase is part of every run (`Phase::{Explicit, Reuse, Generate, Target, Shrink}`) | VERIFIED `frontends/rust/src/runner.rs`, 2026-11-30 |
| **Determinism and replay:** `seed` (integer), `derandomize` (seed derived from the test name; a fixed seed wins), `database` (default `.hegel/examples` under the working directory, or a path, or `disabled`), `print_blob` (default true) prints `#[hegel::reproduce_failure("…")]`. Environment: `HEGEL_SEED`, `HEGEL_DERANDOMIZE`, `HEGEL_DATABASE`, `HEGEL_TEST_CASES`, `HEGEL_PHASES`, `HEGEL_DEFAULT_PROFILE`, `HEGEL_CONFIG`; profiles `development`, `ci`, `workload`; `hegel.toml` at package or workspace root | VERIFIED `frontends/rust/src/docs/settings.md`, `runner.rs`, 2026-11-30 |
| The default profile is picked from the environment (`workload` inside Antithesis, `ci` on a CI server, else `development`), so **a gate must name its profile and seed rather than inherit them** | VERIFIED `runner.rs` doc on `Settings`, 2026-11-30 |
| `Backend::Urandom` exists for Antithesis and reads `/dev/urandom`; the default backend is a seeded PRNG. Never select `urandom` or the `workload` profile in a gate | VERIFIED `runner.rs`, 2026-11-30 |
| Is a replay from `HEGEL_SEED` identical across hegeltest versions? | UNKNOWN. A seed is only evidence for the exact `hegeltest` and `hegeltest-c` versions locked in `Cargo.lock`; record both in the receipt |
| Shared build box cost (compile time, `target/` size) | UNKNOWN until measured; command in section 7 |

**How to run under caretaker.** `cargo test --locked -p <crate> --test hegel_props` (no `--quiet`, because `NoRegression`
compares libtest's `test … ok` lines) with the settings pinned by environment:
`HEGEL_DEFAULT_PROFILE=ci HEGEL_SEED=<n> HEGEL_TEST_CASES=<n> HEGEL_DATABASE=disabled`. Two modes:

* **PR mode** (the gate): fixed seed, fixed case count, database disabled. The same head gives the same run, so a red
  gate can be reproduced from the receipt.
* **Soak mode** (not a gate; scheduled, off the PR path): a fresh seed that is **written into the receipt**, database at a
  path named in the receipt. A counterexample found by a soak run is copied into a plain `#[test]` (the existing rule in
  `testing-engine.md`), and only that test joins the PR gate.

`.hegel/` must be in `.gitignore`; the default database writes into the working tree.

## 3. iotaDB: what is there, what Hegel adds

Read at iotaDB `main` `f6c4d338` (2026-11-30). **Lorelake is not a crate.** It is the module merged into the root
`src/lib.rs` (about 10,700 lines; the Lorelake section starts around line 3065), and the root package has about 100
binaries under `src/bin/`.

### Already there (kept, not replaced)

| Existing | What it is | VERIFIED |
|---|---|---|
| `iotadb-log/src/properties.rs` | Checkers R1–R6, each a `fn(...) -> Result<(), &'static str>` run over the real code **and** over real mutants (`scan_no_crc`, `scan_no_bounds_check`, `read_off_by_one`, …). The real one must pass and every mutant must fail. (The file header still says R1–R5; R6, the checkpoint CRC, is in the file: a doc drift to fix.) | 2026-11-30 |
| `tests/store_properties.rs` | R7 restart-survives, R8 no lost acked event, R9 torn tail dropped, over `DurableStore`, with three mutants | 2026-11-30 |
| `sim/` (`iotadb-sim`) | Seeded, replayable crash, ENOSPC and torn-write simulation against the real journal, an independent model, delta-debugging minimizer, same seed gives the same trace | 2026-11-30 |
| `cluster/src/checker.rs` | An independent history checker for **Raft** properties (election safety, log matching, leader completeness, commit agreement, state-machine safety). It is specific to the Raft log; the owner's design is content-addressed chunks, sharding, placement and ref compare-and-swap, not a Raft log, so this checker does not cover the new design | 2026-11-30 |
| `proofs/` | S2 journal-fold Lean model (`Journal.lean`, `Audit.lean`), Charon/Aeneas runner and receipt gate; `extract/lib.rs` includes the **real** `iotadb-log/src/{crc32,frame}.rs` and `bm25/src/lib.rs` by `#[path]`, with `w_*` wrappers as Charon roots | 2026-11-30 |
| Tests in `src/lib.rs` | e.g. `a_corrupted_chunk_file_is_refused_rather_than_served`, `merge_makes_both_lineages_reachable`, `merge_fast_forwards_instead_of_recording_an_empty_merge` | 2026-11-30 |

### What Hegel adds, and what it must not do

* **Adds:** generated inputs instead of hand-picked bytes; shrinking to a minimal counterexample; stateful sequences
  (arbitrary interleavings of `put`, `commit`, `merge`, `receive`, crash) with invariants checked between steps; a replay
  blob.
* **Does not replace:** the R-checkers and their mutants (they are the negative control: a Hegel property that does not
  catch `scan_no_crc` is too weak), `sim/` (fault injection and byte-for-byte trace determinism), the Raft checker (still
  the right tool for the Raft code that exists), or the Lean proofs.
* **Baseline in every slice:** the same property over the same inputs under `proptest` (the standing rule in
  `testing-engine.md`). Report quality (bugs found, shrunk size), speed, and the proptest baseline, with one seeded
  defect as the negative control. A Hegel result without that table is not evidence of a gain.

### Properties worth checking, per component

"Function" is the real name read in the source. "Statement" is scoped to what the code does today.

| Component | Function(s) | Statement (scoped) | Existing coverage | Hegel adds |
|---|---|---|---|---|
| Chunk put/get and dedupe | `ChunkStore::put_chunk`, `get_chunk` | `get_chunk(put_chunk(d)) == Some(d)`; putting `d` twice leaves `len()` unchanged and returns the same hash | doc comment only | arbitrary `d` including empty and large; stateful put sequences |
| Re-hash on read | `read_chunk_into` (disk path), `load_from_dir`, `seal_to_dir` | after sealing, flipping any one byte of a chunk file makes `read_chunk_into` return `false`; never returns altered bytes | one fixed corrupt-file test | any byte position and any flip; shrinks to the single byte |
| Version round trip | `Lorelake::commit`, `checkout` | `checkout(commit(r, d)) == Some(d)` for arbitrary `d` and chunk-size parameters | partial | arbitrary data and `(min, avg, max)` |
| Ref safety (fast-forward only) | `Lorelake::receive` | a ref is only ever moved to a descendant of its current value; `Diverged` leaves the ref unchanged | `merge_*` tests | stateful: random `receive` order across a DAG |
| Merge base | `merge_base`, `is_ancestor` | the result is a common ancestor of both inputs. **Optimality in a criss-cross history is not claimed**: the search is breadth-first from `a` and returns the first hit, and whether that is a lowest common ancestor is ASSUMED false in some histories | two tests | random DAGs; this is where a counterexample is plausible |
| `merge_from` | `Lorelake::merge_from` | **chunks and manifests** merge as a set union: commutative, associative, idempotent (observed through `chunk_count`, `get_chunk_bytes`, `get_version`). **Refs, notes, rows, edges, posting and counts are last-write-wins on the key** (the code says so), so two forks that moved the same ref disagree on order. Scope the property to disjoint ref names or equal values, and report the LWW case as a **finding about the design**, not a test to loosen | none | two-fork random sequences, both merge orders |
| Merge (versions) | `Lorelake::merge` | the merged version has both inputs as ancestors; fast-forwards when one is an ancestor. Note `merge` takes the **caller-computed** merged `data`: it is not a content three-way merge, so "three-way merge is convergent" is a statement about callers, not about this function | two tests | ancestry facts on random DAGs |
| Replication | `missing_chunks`, `get_inventory`, `peer_fetch`, `raw_sync::get_chunk_verified` | after fetching everything `missing_chunks` names, `missing_chunks` is empty; a chunk whose bytes do not hash to its name is refused | `raw_sync` socket tests | random chunk sets and a lying peer. `peer_fetch` is `async` and takes closures: drive it with an in-process fake peer; no `tokio::spawn` in library code |
| Placement | `Policy::bind`, `LocationIndex::stat_at(hash, now)` | `Protected` iff `good_copies >= required_copies && domains_covered >= min(required_copies, domains)`; a stale, refused or unknown-backend copy never counts as good; `required_copies == 0` is refused at bind. The index is RAM-resident in P1 (named `ephemeral`) | fixtures | random copy sets, random clocks |
| Log framing | `frame::encode`, `decode_at`, `build_record`, scan | encode/decode round trip; the valid prefix of `valid ++ arbitrary_tail` is exactly `valid`; one flipped bit in a record is never accepted | R1–R2 with mutants | arbitrary payload and tail; shrunk counterexamples |
| BM25 | `bm25` crate: idf, tf-norm, term, score | `idf >= 0`; the term score is monotone in tf; score is a fold; score is permutation-invariant. Floating point: assert with a stated tolerance, label the tolerance, and do not call it a proof | `examples/bm25_parity_*` | arbitrary corpora; pairs with S1 in Lean (the float boundary is `proofs/boundary-axioms.txt`) |
| Vector face | `src/vector.rs` persist/load | save then load returns the same points; a nearest-neighbour query is unchanged | not read | round trip. The exact save/load function names: UNKNOWN (not read past the module header) |
| Relations | `rel_store.rs` (`DurableRel`) | `relate`/`unrelate` are on disk before they return; a reopened store answers `check` as before the crash | `rel_restart.rs` | stateful: random `relate`/`unrelate`/reopen versus a model set |

### Where the code goes (so no one builds 100 binaries)

Cargo builds a package's binaries when an integration test in that package runs (ASSUMED from Cargo behaviour, not run).
The root `iotadb` package has about 100 `src/bin/` targets, so a `tests/hegel_*.rs` file there would plausibly build all of
them. Two options that avoid that, in order of preference:

1. `iotadb-log`: a `tests/hegel_frame.rs` in that crate. It has **no dependencies** and is a workspace member (`cargo test
   -p iotadb-log`, VERIFIED `iotadb-log/Cargo.toml`). Its dev-dependency closure is hegeltest's own.
2. Lorelake: a `#[cfg(test)] mod` run with `cargo test --lib`, which builds the lib and not the bins. The lib pulls the
   fleet's git dependencies (`sangsec`, `modelfold`, `wirefold`, `apeiron`, …, all `rev`-pinned; see below), so the build
   cost is the lib's, UNKNOWN until measured. Moving Lorelake into its own member crate is the clean fix and is a larger
   change than this plan.

iotaDB's `deny.toml` allows MIT and only the crates.io registry (`unknown-git = "deny"`); hegeltest and its dependencies
come from crates.io. Whether every hegeltest transitive licence is on iotaDB's allow-list: UNKNOWN (`cargo deny` was not
run).

Side finding for the pin rule in `AGENTS.md`: iotaDB pins its fleet git dependencies by `rev`, which this workspace's
`AGENTS.md` ranks last. Not part of this plan; noted so it is not rediscovered.

## 4. Lean: which new models, and how each is tied to a Hegel property

### What exists

VERIFIED `proofs/README.md`, `docs/PRODUCTION-ACCEPTANCE.md`, 2026-11-30:

* Pipeline: Rust → Charon (LLBC) → Aeneas (Lean) → `lake build` → axiom audit, driven by one Rust program
  (`proofs/runner`), writing a receipt that binds tools and files. Pins in `proofs/PINS` (Aeneas release `nightly-2026.09.09-505b6ca`,
  Charon `b104e24`, Lean `v4.31.0`, Mathlib `fabf563`).
* Proved and checked (2026-11-29, Lean core only, no Mathlib): S2 journal fold, 8 theorems (`scan_wellFormed`,
  `scanWhole_is_prefix`, `scan_is_prefix`, `scanWhole_wellFormed`, `scanTorn_ignores_the_tail`, `scan_never_partial`,
  `apply_append`, `replay_append`); audit reports only `propext` and `Quot.sound`, no `sorryAx`.
* **Not done:** the Rust-to-model refinement (needs the extraction, which has not run), BM25 S1 (four statements not yet in
  Lean), the anti-vacuity witness (rationals with `ln := identity`, needs Mathlib), and `proofs/RECEIPT` (written only by a
  green `check --write-receipt`; the receipt test fails until it exists). The README's own rule: a receipt is evidence of a
  run, a theorem count is not evidence, a specification is not an execution refinement.

### Proposed new models, most value first

Each Lean statement is a statement about one named Rust function, and the Hegel property is the same sentence run on the
real function.

| # | Model | Lean statement (sketch) | Paired Hegel property (same Rust function) | Boundary, not proved |
|---|---|---|---|---|
| L1 | **Chunk store identity and dedupe** | `put` is idempotent and commutative as a map from hash to bytes; `get (put s d) (h d) = some d`; `checkout (commit d) = d` when chunk concatenation is the identity | `put_chunk`, `get_chunk`, `commit`/`checkout` round trip and dedupe (section 3) | BLAKE3 collision resistance is an **axiom** (injectivity of `h`), stated and audited like the float axioms; the chunker's boundary choice is opaque; only concatenation equals the input |
| L2 | **Ref update safety** | refs move only along ancestry under `receive`; a divergent receive leaves the ref unchanged. The **design**: `update_ref(expected_old, new)` succeeds only if current equals expected; the set of acknowledged commits is always reachable from the ref (no acknowledged write lost) | `receive` ancestry monotone (today's code); a stateful machine over `update_ref` once it exists | There is **no compare-and-swap in the code today** (grep over `src/lib.rs`, 2026-11-30) and `merge_from` overwrites refs. L2 is first a spec the Rust must reach; the Hegel test is expected to fail on current `merge_from` for diverging refs (ASSUMED from reading, not run) |
| L3 | **Merge algebra and merge base** | chunk/manifest merge is a join-semilattice (commutative, associative, idempotent); `merge_base` is sound (a common ancestor); for refs, define the order (ancestry) and prove the join is least upper bound only where the caller supplies the merged content | `merge_from` over chunks and manifests in both orders; `merge_base` soundness on random DAGs | Optimality of `merge_base` is not claimed (criss-cross); `merge` takes caller data, so content convergence is out of scope |
| L4 | **Placement invariant** | `Protected` iff `good ≥ required_copies ∧ domains ≥ min(required_copies, |domains|)`; stale, refused, unknown-backend copies are never good; `required_copies = 0` is refused | `stat_at(hash, now)` over random copy sets and clocks | ZEN and Cedar evaluation are **not** in iotaDB (no `telos-policy` or `cedar-policy` dependency), so the policy decision is out of the model; only the arithmetic over a bound policy is |
| L5 (later) | BM25 S1 and journal refinement | already specified; unfinished | R-checkers and BM25 properties | float boundary in `boundary-axioms.txt` |

### How spec and test cannot drift

1. **One entry point.** The Hegel property calls the same `w_*` wrapper (or the real function the wrapper calls) that
   `proofs/extract/lib.rs` hands to Charon. The wrapper list (`w_crc32`, `w_frame_size`, `w_header_len`, `w_bm25_*`) is
   extended for L1–L4; a function with a Lean statement and no wrapper, or a wrapper with no Hegel property, fails a
   caretaker check (section 6, `lean-hegel-pairing`).
2. **One name.** A pairing table, `.caretaker/pairing.toml`, lists `{rust_symbol, lean_theorem, hegel_test}`. The proof-plan
   obligation already carries `symbol` and `proof_theorem` (`docs/agents/proof-verifier.md`); the new field is
   `hegel_test`. The gate fails if any of the three names does not resolve in the checked-out head.
3. **One digest.** The Lean receipt digests `extract/lib.rs` and the included source files. A change to a function body
   that the Hegel test also covers changes the digest and makes the old receipt stale for that head.
4. **Boundary items are labelled, not hidden.** Hash injectivity, the chunker, floats, and the `async` `peer_fetch` are
   axioms or out of scope in the receipt, and the Hegel property is the only check on them: a boundary item with no Hegel
   property is reported as unchecked.

No Lean proof is written in this task. Charon and Aeneas support a safe, mostly loop-free subset; whether Lorelake's
`Store`/`Table` types (hashtrinity-based) are inside it: UNKNOWN. Until the extraction runs, treat L1–L4 as hand-written
models whose statements are checked by the paired Hegel test, never as a proof of the Rust (the same wording iotaDB uses
for S2).

## 5. Bombadil (`antithesishq/bombadil`)

| Fact | Status |
|---|---|
| "Property-based testing for web and terminal UIs." Rust, MIT, runs locally, in CI, or inside Antithesis. Latest release v0.8.0, 2026-11-19; binaries `x86_64-linux`, `aarch64-linux`, `aarch64-darwin`, plus Docker and npm packages | VERIFIED GitHub repo and releases via `gh api`, `README.md`, 2026-11-30 |
| **Specs** are plain TypeScript or JavaScript ES modules exporting properties (LTL-style `always`, `eventually`, `next`, over values from `extract(state => …)`) and action generators. TypeScript is accepted | VERIFIED `docs/manual/src/03-specification-language.md`, 2026-11-30 |
| **No Node needed to run a spec:** `lib/bombadil` depends on `boa_engine` and `oxc` (an embedded JS engine and a TS transpiler). Node is only the optional route to the editor type definitions (`@antithesishq/bombadil` on npm) | VERIFIED `lib/bombadil/Cargo.toml`, 2026-11-30. The npm route is **not** used here (R3) |
| **Browser:** drives "a regular Chrome or Chromium" by default; `--chrome-variant headless-shell` uses `chrome-headless-shell` (marked experimental, up to 4x faster); put it on `PATH` or set `CHROME`. Bombadil does not download it | VERIFIED `docs/manual/src/04-workflows.md`, 2026-11-30 |
| The build box has no Chrome, Chromium or `chrome-headless-shell` | VERIFIED `testing-engine.md` (checked on 2026-11-22). Not re-checked today |
| **Headless:** `bombadil browser test --headless --time-limit 5m <url>` | VERIFIED `lib/bombadil-cli/src/lib.rs` help text, 2026-11-30 |
| **Offline:** the tool itself reads a local or LAN URL; the install path (binary download, or a chrome-headless-shell fetch via npm) needs network once. Whether a run phones home: no code path seen, but `lib/antithesis-fuzzer` is linked and exports an init function in `.init_array` that loads `libvoidstar`. Inert outside Antithesis | ASSUMED inert (the loader's behaviour when the library is absent was not read); confirm before running on the box |
| **Exit codes:** 0 = completed (including time limit), 1 = other error, 2 = property violation(s) | VERIFIED `partials/cli-reference.md`, 2026-11-30 |
| **Failure report and replay:** the run writes a **binary compressed trace file** (v0.8.0; not directory-based), `--output-path <file>`. `bombadil trace <file> [--json] [--screen] [--screenshots dir]` prints states, actions, URLs and violations (JSONL with `--json`). `bombadil browser inspect <trace>` opens a viewer. `--reproduce=<trace>` replays the action sequence (not guaranteed: if the system diverges, Bombadil fails with an error; use identical options). `bombadil browser shrink --trace <trace>` searches for a shorter violating trace | VERIFIED `docs/manual/src/04-workflows.md`, `CHANGELOG.md` 0.8.0, 2026-11-30 |
| **Seed for a fuzzing run:** a way to fix the random seed of `test` | UNKNOWN. Replay is by trace file, which is the receipt artefact |
| **Terminal UI side:** `bombadil terminal test --specification spec.ts <command> [args]`; the driver uses `portable-pty` and `libghostty-vt` (a PTY and a terminal emulator), no browser. Default properties: exits zero, prints nothing the terminal cannot render. `state.grid.rowText(n)` is the extractor for custom specs | VERIFIED `docs/manual/src/02-getting-started.md`, `03-…`, `lib/bombadil-terminal/Cargo.toml`, 2026-11-30 |
| Output is **not** caretaker's `webfold-qa` JSON shape; `QaKind` has three kinds (visual, accessibility, web security) and the native envelope has no slot for a property violation | VERIFIED `caretaker-domain/src/qa.rs`, `docs/qa-checks.md`, 2026-11-30 |
| Cost on the box (compile or run time, memory of Chrome) | UNKNOWN |

### Where it applies

* **webfold-webgui** (SvelteKit SPA in `web/`, Rust BFF): routes seen under `web/src/routes/(app)/`: home, `artifacts`,
  `ask`, `automations`, `billing`. The route listing was truncated; a `chat` route and the sign-in page were **not**
  confirmed (UNKNOWN). Sign-in goes to `auth.webfold.ai` and its real test is in `deploy/README.md` (not read); a
  Bombadil run against a signed-in session needs a test identity, an owner decision. Start with the home page and billing
  page without sign-in state changes, default properties only (no console error, no uncaught exception, no 5xx).
* **nexus** (one Rust binary behind the Kaneo, Operately, cezar and autonoma-gui UIs, re-implemented as facades): its UI
  contract was not read. UNKNOWN. Apply only after reading `docs/` there.
* **TUIs.** `peregrine-harness` has a terminal UI, but its README says "The repository does not currently build from a clean
  clone" (VERIFIED 2026-11-30). A TUI spec has nothing to run until that is fixed. `bombadil terminal test` needs only the
  built binary and a PTY.
* **Antithesis:** see `testing-toolkit.md`. This plan sends no code or data to it; using it is an explicit owner decision
  per repository. Hegel's `workload` profile and `Backend::Urandom` exist for it and are never selected by a gate.

## 6. Caretaker: each run as a gate with a receipt

### What caretaker has (VERIFIED, `caretaker` main `475e722`, 2026-11-30)

* `caretakerctl verify --workdir . --profile fast|standard` runs a `VerificationProfile` (`README.md`). `rust-fast`
  starts with `Pins`, `BaseFresh`, then fmt, check, deny; `rust-standard` adds clippy, test and `NoRegression` last
  (`caretaker-verification/src/lib.rs`).
* **`ProfileCommand` is a closed enum.** An unknown command deserializes to `Other` and the run reports a failure, never a
  silent skip. The run stops at the first row that does not `counts_as_passed()` (fail-fast).
* **`EvidenceStatus::Skipped` counts as passed.** VERIFIED at caretaker `main` `475e722`, 2026-11-30, by `git show`:
  `caretaker-domain/src/evidence.rs` lines 129-131 (`pub fn counts_as_passed(self) -> bool { matches!(self, Self::Passed |
  Self::Skipped) }`), and the test `skipped_counts_as_passed` at lines 182-183 (`assert!(EvidenceStatus::Skipped.counts_as_passed())`).
  The variant is declared at line 118. A text search for "Skipped" can miss it because the match arm is written
  `Self::Skipped`. So a not-run gate must **not** be recorded as `Skipped`.
* `EvaluationSubject` = `repository_id, head_sha, base_sha, patch_id, policy_digest, profile_digest, environment`; its
  `digest()` is what evidence rows are keyed on (`caretaker-domain/src/evaluation.rs`). This is the "exact commit, base,
  policy and profile" rule, already in the data model.
* Evidence is an append-only, ML-DSA-87-signed stream (`caretaker-evidence/src/lib.rs`).
* QA producers are ingested as versioned JSON; a check that cannot run is `errored`, never passes (`docs/qa-checks.md`).
  The `webfold-qa` fixture (`caretaker-verification/tests/fixtures/webfold-qa/`) is a content-hashed manifest
  (`root_blake3`, per-file `blake3`): the pattern for an artefact bundle.
* Formal verification: `docs/agents/proof-verifier.md` and `caretaker-review::proof`. A plan in
  `.caretaker/proof-plan.json` is validated; without a runtime sandbox executor it stays `Unproven` and the run
  `Inconclusive`. `FormalVerificationStatus` has `ProvenByLeanKernel` only when Charon, Aeneas and Lean all pass for the
  same SHA and artefact chain. **The sandbox executor is not integrated** (the page says so).
* Resource admission already exists in Rust: `caretaker-gates/src/build_slot.rs` (`cargo-slot`): refuses below 8000 MB free
  disk, 3800 MB available memory, or on swap churn above 2048 KB/s or nearly full swap; one flock slot
  (`/var/tmp/ufp-cargo.lock`); exit 75 = could not start. `testing-engine.md` also records `box-run` refusing below
  12 GB free on the box (read 2026-11-22, not re-checked).
* `caretaker-harness` (`manifest.rs`) has a TOML `Manifest` (`harness`, `env`, `phases` with `cmd`/`args`/`expect_exit`,
  `properties` of kinds `file-exists`, `file-contains`, `hmac-sha256`, `json-equals`, a seed and an impurity log). Its
  source says it is **inspired by** Bombadil's declarative shape and takes no Bombadil code. It is a phase runner, not a
  UI fuzzer, and it has no TypeScript. It stays the place for end-to-end scenarios; it is not the Bombadil gate.
* `caretaker-spbench/src/property.rs` is a hand-lifted proptest shrinker used by nothing outside its tests; deleting it is
  its own reviewed change (`testing-engine.md`), and Hegel does not change that.

### Proposed gates (not implemented; each needs a Rust change, listed under "Plan")

| Gate (`ProfileCommand`) | Profile | Command | Fails when | Evidence kind |
|---|---|---|---|---|
| `Property { suite }` | `rust-property` (opt-in) | `cargo test --locked -p <crate> --test hegel_props --no-fail-fast -- --nocapture` with `HEGEL_DEFAULT_PROFILE=ci HEGEL_SEED=<n> HEGEL_TEST_CASES=<n> HEGEL_DATABASE=disabled` | any property fails; the run lists **fewer properties than `.caretaker/properties.toml` names**; zero properties ran; a named mutation control passes (the property is too weak); `hegeltest` is not exactly the locked version | new `PropertyTest` |
| `LeanProof { plan }` | `lean-proofs` (opt-in) | `cargo run --release --manifest-path proofs/runner/Cargo.toml -- check` (the runner `setup`/`regen --check`/`lean`/`check --write-receipt` from `proofs/README.md`) | a pin differs, `regen --check` drifts, `lake build` fails, `sorry` or a forbidden token appears, any theorem depends on an axiom other than `propext`, `Classical.choice`, `Quot.sound` **plus the declared boundary axioms**, or no receipt for this head | existing `FormalVerificationStatus` path |
| `PairingCheck` | with both of the above | resolves every `{rust_symbol, lean_theorem, hegel_test}` triple in `.caretaker/pairing.toml` against the head | any name does not resolve; a wrapper has no Hegel property | `PolicyEvaluation` |
| `UiProperty { driver, spec }` | `ui-property` (opt-in) | `bombadil browser test --headless --chrome-variant headless-shell --time-limit <d> --exit-on-violation --output-path <trace> <url> <spec>` or `bombadil terminal test --time-limit <d> --output-path <trace> <cmd>` | exit code 2 (violation); exit 1 (error) is **infrastructure error**, not a pass | new `UiProperty` |

All four are opt-in profiles: not in `rust-fast` or `rust-standard`, so they cannot slow or break the existing gates, and
a repository opts in by naming the profile. Whether to make `rust-property` required for iotaDB PRs is an owner decision.

### The receipt

A receipt is an evidence row (signed, in the append-only stream) plus an artefact bundle with a `root_blake3`, shaped like
the `webfold-qa` manifest. It is valid only for the `EvaluationSubject` digest it carries.

| Field | Property gate | Lean gate | UI gate |
|---|---|---|---|
| Subject (head, base, patch id, policy digest, **profile digest**) | yes | yes | yes |
| Tool identity | `hegeltest` and `hegeltest-c` versions from `Cargo.lock`, rustc version | Aeneas, Charon, Lean, Mathlib pins from `proofs/PINS` | `bombadil --version`, Chrome or headless-shell version, spec file digest |
| Inputs | seed, test-case count, resolved Hegel profile, `Cargo.lock` digest | digest of `extract/lib.rs` and the included sources | target URL or command, build digest of the thing under test, viewport |
| Result | per-property pass/fail, shrunk counterexample, `reproduce_failure` blob, **mutation controls: each named mutant caught** | per-theorem axiom list, `lake build` log digest, `RECEIPT` digest | exit code, trace file digest, violation list (`bombadil trace --json`) |
| Coverage of the claim | expected-versus-run property count | expected theorem list from `Audit.lean` versus audited | pages or screens reached |

Rules: a change to head, base, policy, or profile (including seed or test count) changes the subject digest, so the old
receipt does not apply. A Lean receipt for `HEAD~1` is stale at `HEAD`. A soak-mode Hegel run is a receipt for **its own
seed only** and is never promoted to the PR gate.

### NOT RUN is never green

Because `Skipped` counts as passed, the plan must not use it. Mapping:

| Situation | Recorded as | Forge state |
|---|---|---|
| Resource gate refused (disk below 8000 MB, memory, swap, slot busy; `cargo-slot` exit 75) | `InfrastructureError`, reason text begins `NOT RUN:` | `error` |
| Required tool missing (no Chrome, no `bombadil`, no Aeneas pin) | `InfrastructureError`, `NOT RUN: <tool>` | `error` |
| Zero properties, or fewer than the manifest names | `Failed` ("vacuous") | `failure` |
| Profile not run for this head (no row for this subject digest) | **absent**; the aggregate reads **NOT RUN**, never "all green" | `pending` |
| Lean: plan valid, no executor | `FormalVerificationStatus::Unproven`, run `Inconclusive` (already the behaviour) | `pending` |
| Bombadil exit 1 | `InfrastructureError` | `error` |
| Bombadil exit 2 | `Failed`, trace attached | `failure` |

Plan item P0 is to add an explicit `EvidenceStatus::NotRun` (not counting as passed) or to confirm the string convention
above is enforced by a test. Whether the `status` column is plain text (so a new variant needs no migration): UNKNOWN; the
`EvidenceKind` doc says `kind` is `TEXT`, and nothing was read for `status`.

### Resource admission on the build box (R12, R17)

Order on every job, one job at a time:

1. `df -m /` first. If free space is below 8000 MB the gate is `NOT RUN` (no attempt). On this machine at 2026-11-30 the
   root filesystem had 11,743 MB free (VERIFIED `df -m /`): above the 8000 MB floor, below `box-run`'s 12 GB refusal.
2. Take the single build slot through `cargo-slot`; report its stage (resource gate, lock queue, running) with
   `~/.claude/bin/lane-status`; never wait silently.
3. Run Hegel, then Lean, then Bombadil, **never together**. Lean with Mathlib and Chrome are the likely heavy ones
   (UNKNOWN until measured); Hegel on `iotadb-log` is the lightest.
4. After the job: record `df -m /` and `du -sm` of the target directory in the receipt, delete only target directories
   this job created.

### How a failure reaches a PR review

* Caretaker's review path pins a run to `(repository, base_sha, head_sha)`; a finding has a repository-relative path, a
  line range, a severity, an origin and a fingerprint, and inline comments need changed-line evidence
  (`docs/CODE-REVIEW-SERVICE.md`, `caretaker-domain/src/review.rs`). **No agent gets merge authority.**
* `FindingOrigin` has five values (`DeterministicRule`, `CodeGraph`, `DependencyScanner`, `SecurityAgent`,
  `ModelSpecialist`): **no property-test origin**. `ReviewRun` has a `formal_verification` field, which is the existing
  slot for the Lean result.
* Plan: a Hegel failure becomes a finding at the **property's source line**, with the shrunk counterexample and the
  `reproduce_failure` blob in the explanation and the seed in the fingerprint inputs, so the same failure on the same head
  dedupes. Category `property_violation`. Whether this is a new `FindingOrigin::PropertyTest` or `DeterministicRule` with
  that category: an owner decision (a new variant is a domain change). A Bombadil violation has no source line; it can be
  an informational finding on the spec file, or a forge check with the trace attached, not an inline comment.

### Example manifest (proposed shape, NOT PARSED, NOT RUN)

No fixture file is added: the profile commands above do not exist yet, so a file in the repository would deserialize to
`Other` and read as a failure. The shape, for review only:

```json
{
  "id": "rust-property",
  "commands": [
    { "kind": "pins" },
    { "kind": "base_fresh" },
    { "kind": "build_slot" },
    { "kind": "property", "suite": "iotadb-log/hegel_frame",
      "env": { "HEGEL_DEFAULT_PROFILE": "ci", "HEGEL_SEED": "1", "HEGEL_TEST_CASES": "200", "HEGEL_DATABASE": "disabled" },
      "expect": ".caretaker/properties.toml", "mutation_controls": ["scan_no_crc", "scan_no_bounds_check"] }
  ]
}
```

`pins` and `base_fresh` are existing commands; `build_slot` and `property` are not.

## 7. Measuring cost (after GO only)

```sh
df -m /                                        # before; record it
~/.claude/bin/box-run --fetch Cargo.lock <worktree> -- cargo test --locked -p iotadb-log --test hegel_frame > out.log 2>&1; echo $?
df -m /; du -sm /opt/factory/.target/<name>    # after; record both
```

Do not pipe cargo through `head` or `tail`. Report wall time, target-dir size and free disk before and after. Until this
has run, the box cost is UNKNOWN.

## 8. Ordered plan

Nothing below has started. GO from the owner is required before step 1.

1. **P0, evidence plumbing (no build):** decide `NotRun` (new `EvidenceStatus`) versus the `InfrastructureError` +
   `NOT RUN:` convention; add `EvidenceKind::PropertyTest` and `UiProperty` (a Rust change in `caretaker-domain`).
2. **First Hegel slice: `iotadb-log` (`frame::encode`/`decode_at` and the scan).** Three properties:
   (a) encode/decode round trip for an arbitrary payload; (b) for `valid ++ arbitrary_tail` the recovered prefix is exactly
   `valid`; (c) flipping any one bit of any record in a valid file is never accepted. Controls: the existing mutants
   `scan_no_crc` and `scan_no_bounds_check` must each be caught by (b) and (c), and the **same three properties under
   proptest** are the baseline. Pairs with the existing S2 Lean theorems (`scan_is_prefix`, `scanTorn_ignores_the_tail`,
   `scan_never_partial`). Box cost: UNKNOWN; zero first-party dependencies, so the lightest build in iotaDB; measure with
   section 7.
3. **Second Hegel slice: Lorelake, in the lib (`cargo test --lib`), not as an integration test:** `put_chunk` dedupe and
   round trip; corrupt chunk refused on read; `merge_from` on chunks and manifests commutes. Expect to **find** that refs
   diverge under `merge_from`. Box cost UNKNOWN (builds the lib and its git dependencies).
4. **First Lean model: L1 (chunk store identity and dedupe)** with the injectivity axiom declared and audited, paired with
   step 3's `put_chunk` properties; then L2 as a design spec for ref CAS. No proof in this task; the model lands with its
   pairing table.
5. **Gate wiring:** the `Property` and `PairingCheck` commands, `.caretaker/properties.toml`, the receipt bundle.
6. **First Bombadil spec:** `bombadil terminal test` is the cheaper start (no browser) but peregrine does not build from a
   clean clone; so the first run is **webfold-webgui home and billing pages, default properties only**, headless-shell,
   against a local or LAN build, after the owner decisions below.

### What the owner must decide

1. Depend on a **beta crate** (`hegeltest` 0.54.x: breaking changes between minors, 266 releases in eight months per
   `testing-toolkit.md`)? Recommended: yes, as a dev-dependency only, pinned to an exact version, with proptest kept as the
   baseline.
2. The **engine**: the C ABI engine is linked as a Rust crate (no prebuilt download). Accept `hegeltest-c` as a
   transitive dependency in iotaDB's `Cargo.lock`?
3. **Add compare-and-swap to refs** (`update_ref(expected_old, new)`), or state that refs are last-write-wins and scope the
   safety claims to fast-forward `receive`. Without this, L2 has no Rust to bind to.
4. **A browser on the build box** (`chrome-headless-shell` or Chrome; not present on 2026-11-22), and where it may live
   without filling the disk.
5. **TypeScript specs for Bombadil** versus R3 (Rust only for new work): the spec language is TypeScript or JavaScript
   run by the embedded engine, no Node needed, but the files are TS. Default properties only avoid this decision.
6. A **test identity** for signed-in webgui runs.
7. **Antithesis:** stay out (this plan), or allow it for named repositories. It is a hosted service that receives the code.
8. A new `FindingOrigin` variant for property failures, and whether `rust-property` is required on iotaDB PRs.

### UNKNOWN list

* Whether hegeltest and its transitive crates pass iotaDB's `cargo deny` licence allow-list; whether `hegeltest-c`'s own
  build needs a build script; compile time and disk of any of the three tools on the box.
* Whether iotaDB's `rustChannel = "1.99.0"` resolves; whether the Rust edition mix causes any lint noise.
* Hegel seed replay across versions.
* Whether Lorelake's `Store`/`Table` types are inside Aeneas's supported subset.
* Bombadil: a fuzz seed flag; whether `lib/antithesis-fuzzer` is fully inert outside Antithesis; runtime cost; the
  report shape for a caretaker parser (the trace is binary; `bombadil trace --json` is the text form).
* webgui: the `chat` and sign-in routes and the test identity; nexus UI contract.
* The `vector.rs` persist/load function names; the exact vector and `rel_store` properties beyond the module headers.
* Whether `EvidenceStatus` is stored as text (no migration for a new variant).
* Whether `box-run`'s 12 GB refusal still holds today (last read 2026-11-22).
* `merge_base` optimality in criss-cross histories (ASSUMED false in some; not run).
