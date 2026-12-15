# The 2026-12 tag ladder (rounds 1-6)

The rule in [git-pins.md](git-pins.md) - a repository that releases is consumed by `tag = "vX.Y.Z"`,
never by a `rev` - was applied to the fleet's crates bottom-up in December 2026 (Orca item 426).
Twenty-five releases are recorded below (5 + 5 + 7 + 6 + 1 + 1 rows). Every one was cut with
`caretakers-bump`: `plan` recorded, `apply --no-sign` (the owner's ruling: unsigned annotated tags
until a signing key exists; the evidence key is generated per bump and not kept, so each receipt
says it cannot be verified), gated in a fresh build container before the push (`cargo build
--locked` plus the crate's tests, counted against the previous tag), and the main branch and the tag
pushed in one session and read back. A gate that refused stopped its rung; the refusal is recorded
verbatim and nothing was forced or hand-cut - with one stated exception: round 5's release needed
the tool's own forced path (the planner read no bump in a history whose one commit carried a
non-conventional subject), so the coordinator forced the semver-correct minor with the reason
written into the release commit; its row and refusals say so.

## Rounds 1-3

| round | repo | before | after | tag (deref) | gate counts |
|---|---|---|---|---|---|
| 1 | transcode | no tag | **0.2.0** | v0.2.0 (eaaff2a3) | 88 passed |
| 1 | ruler | no tag | **0.1.1** | v0.1.1 (19b53336) | 14 passed |
| 1 | glossa | no tag | **0.2.0** | v0.2.0 (84b80873) | 112 passed |
| 1 | superdocuments | v0.9.1 | **0.10.0** | v0.10.0 (615a1364) | 647 passed |
| 1 | iotadb | v0.1.1 | **0.2.0** | v0.2.0 (d0f8557d) | 1,488 passed |
| 2 | transport | v0.4.0 | **0.5.0** | v0.5.0 (75fd9f48) | 537 passed / 1 failed (a flaky counters test, `native::tests::concurrent_writers_never_produce_out_of_order_counters`; passed on re-run) |
| 2 | apeiron | v0.1.0 | **0.2.0** | v0.2.0 (e98d525f) | 837 passed / 2 failed / 57 ignored, measured at the tag (the two failures: the stale coopmat SPIR-V fixture against the distribution's glslc, an environment fixture); the base was not run in round 2 |
| 2 | wirefold | v0.1.1 | **0.2.0** | v0.2.0 (7ce3b486) | 204 passed / 0 failed over 12 suites |
| 2 | guardfold | v0.1.0 | **0.1.1** | v0.1.1 (8388e4e1) | 31 passed / 0 failed |
| 2 | modelfold | v0.1.0 | **0.1.1** | v0.1.1 (cf96ebf4) | 528 passed / 7 failed, identical before and after |
| 3 | wirefold | 0.2.0 | **0.2.1** | v0.2.1 (2e453229) | 204 passed / 0 failed / 1 ignored over 12 suites |
| 3 | superdocuments | 0.10.0 | **0.10.1** | v0.10.1 (fceaf357) | 923 passed / 0 failed / 1 ignored |
| 3 | tokenizer | 0.1.0 (tag v0.1.1 existed, never bumped) | **0.1.2** | v0.1.2 (f427cfb9) | 20 passed / 0 failed |
| 3 | boost | 0.1.0, no tag | **0.1.1** | v0.1.1 (517bfa1a) | 83 passed / 0 failed (first tag) |
| 3 | modelfold | 0.1.1 | **0.1.2** | v0.1.2 (dbdd12ce) | 528 passed / 7 failed / 3 ignored, identical to the v0.1.1 gate |
| 3 | talon (`sangsec`) | 0.1.0 | **0.1.1** | v0.1.1 (1ba384f9) | 170 passed / 3 failed / 5 ignored (the rule-pack regex data test) |
| 3 | iotadb | 0.2.0 | **0.2.1** | v0.2.1 (232f6048) | 1,485 passed / 2 failed / 9 ignored, one test filtered for memory |

## Round 4

Counts are `passed / failed / ignored` over the suites of `cargo test --locked --workspace
--no-fail-fast` unless a package is named; "base" is the unre-pinned main measured in the same
container, so a row compares like with like.

| repo | before | after | tag (deref) | base | re-pinned tree | tag | what moved |
|---|---|---|---|---|---|---|---|
| transport | 0.5.0 | **0.5.1** | v0.5.1 (7385a162) | 983 / 1 / 2 over 38 suites, twice, a different test each time: run 1 failed tas-lb's concurrent-flows test with EMFILE at the default 1,024 fd limit (every later run used a 65,536 fd limit; not re-run alone), run 2 failed `meshd_bin`'s health probe (passes alone 3/3) | 984 / 0 / 2 | 983 / 1 / 2 (`meshd_bin` health deadline, passes alone 3/3) | apeiron rev 1c3d4a1 -> v0.2.0; kleis rev 208e6e94 -> v0.2.1 (that revision is no longer served, so v0.5.0's own lock cannot be fetched from a fresh clone) |
| servelet | 0.1.0 | **0.1.1** | v0.1.1 (014381ca) | 233 / 0 / 0 over 47 suites | 233 / 0 / 0 | 233 / 0 / 0 | wirefold rev 28d8757 -> v0.2.1 (apeiron arrives at v0.2.0) |
| autofold | 0.1.0 | **0.1.1** | v0.1.1 (309bca5f) | 216 / 2 / 1 over 2 suites | 216 / 2 / 1 | 216 / 2 / 1 | apeiron, boost, guardfold, wirefold by tag; one compatibility fix (boost v0.1.1's `ModelFileError` mapped to the AutoUnit error string) |
| verdict | 0.1.0 | **0.1.1** (first tag) | v0.1.1 (d7212ed0) | 11 / 0 / 1 over 4 suites | 11 / 0 / 1 | 11 / 0 / 1 | autofold rev 9fe9e7e9 -> v0.1.1 |
| talon (`sangsec`) | 0.1.1 | **0.1.2** | v0.1.2 (8d32c487) | 207 / 4 / 8 over 9 suites | 207 / 4 / 8 | 207 / 4 / 8 | verdict rev 662b292e -> v0.1.1 (the revision carried modelfold 0.1.0 by revision) |
| iotadb | 0.2.1 | **0.2.2** | v0.2.2 (37ebe174) | lib 1,486 / 2 / 9, `--memory 20000`, the lake-profile fixture re-derivation included and passing | lib 1,486 / 2 / 9, the lake-profile test alone 147.65 s, 11,755,800 KB peak RSS | lib 1,486 / 2 / 9, the lake-profile test alone 155.11 s, 11,755,708 KB peak RSS | sangsec v0.1.1 -> v0.1.2 (verdict by tag, modelfold 0.1.0 gone), transport v0.5.0 -> v0.5.1 (apeiron rev 1c3d4a1 gone); the servelet move refused (below) |

## Round 5

iotadb after its servelet migration: every gate below ran as a non-root user (so the two blob rows
that need one run as they do in CI) in one container at `--memory 20000`; the iotadb lib tests
include the lake-profile fixture re-derivation, which passes at every commit measured. "base" is
the previous tag v0.2.2; the release commit is the tree the tag points to.

| repo | before | after | tag (deref) | base | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|---|
| iotadb | 0.2.2 | **0.3.0** | v0.3.0 (e15d6a33) | build rc 0; lib 1,488 / 0 / 9; `search_authorization` 0 / 3 (red by design); kleis 167 / 0 over 7 result lines; `cargo test --workspace` 2,159 / 9 / 36 over 169 result lines | build rc 0; lib 1,491 / 0 / 9; `search_authorization` 0 / 3 (the same three); kleis 170 / 0; `cargo test --workspace` 2,166 / 7 / 36 over 169 result lines (base's failing set less the two iotadb-server tests that pass here) | build rc 0; lib 1,491 / 0 / 9; `search_authorization` 0 / 3; kleis 170 / 0; `iotadb-codeindex` 13 / 0 | servelet rev 098a594 -> v0.1.1 (the checked-`HeaderValue` migration) and six application dependencies dropped (the dependency reduction merged as iotadb PR #44); one alignment commit, `codeindex`'s `iotadb` requirement `0.2.0` -> `0.3.0`, travelling with the release; the plan read `bump: none` and the unforced apply refused (below), so the minor was forced through the tool's own recorded path |

## Round 6

cast, released after item 563's bound merged into its main. The gates ran on the build box (never
the workstation); "main before the release" is cast's main ac13d0b and the release commit is the
tree the tag points to. The tag is annotated and unsigned - the ladder's owner ruling until a
signing key exists.

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| cast | 0.1.0 (tag v0.1.1 existed, never bumped) | **0.2.0** | v0.2.0 (a998d227 -> fa2f9e75c3ef663f8246ceb7219328f5b0588bde = main fa2f9e7) | build ok; lib 225 / 0 / 4 | build ok; lib 225 / 0 / 4; doc-tests 2 / 5, identical at the base a4df964 (the pre-existing `castfold` / `crate::model` references) | cut with caretakers-bump: `plan` read 0.1.0 -> 0.2.0 (minor, 3 commits; the `test(linear):` squash adds no bump) and the apply was `--no-sign` - the annotated tag unsigned per the owner's ladder word; `linear::tests::merge_is_exact` now asserts the measured bound route (fold state 1e-12 relative, solved map 1e-4, recorded in the test with its reason) after PR #6 merged ac13d0b9; main and the tag pushed in one session (Orca item 563) |

## Refusals, verbatim

- Round 1, transport: `bump failed at step refresh Cargo.lock: rewrite error: cargo update: cargo update failed for transport 0.2.0` - the workspace members did not share one version; fixed in round 2 by one workspace version, then released.
- Round 2, wirefold (resolved in the same round): `candidate versions found which didn't match: 0.2.0 ... required by package wirefold_facet v0.1.0 ... cargo update failed for wirefold 0.2.0`.
- Round 3, transport: `error: failed to get `saga-pipeline` as a dependency of package `edge-lb v0.5.0`` / `Caused by: failed to acquire username/password from local configuration` - a private git dependency over HTTPS; resolved in round 4 without any credential in the container by fetching git dependencies over SSH through a forwarded agent (a git `insteadOf` rewrite plus cargo's `git-fetch-with-cli`; the manifest and the lock are unchanged by it).
- Round 3 and round 4, cast (resolved in round 6 - v0.2.0 released): `merged solve must match the union solve: 0.051504863891750574 vs 0.05149996839463711` (`linear::tests::merge_is_exact`, tolerance 1e-6). Round 4 measured the base: at cast's main with no bump the test fails three of three times with exactly those values, so it is cast's own test (float summation order between the merged shards and the union fold), not the bump's. The rung stayed skipped until round 6.
- Round 4, iotadb (the servelet move): `error[E0277]: the trait bound `servelet_core::HeaderValue: From<&str>` is not satisfied` (and `From<std::string::String>`), 58 errors from `src/s3.rs:298` on: `error: could not compile `iotadb` (lib) due to 58 previous errors`. servelet v0.1.1 constructs `HeaderValue` through its checked constructor only; moving iotadb's servelet pins is a source migration, and another change (the dependency reduction in progress on iotadb) was active on that source, so the move was not forced. iotadb's servelet pins stayed at rev 098a594 in round 4.
- Round 5, iotadb (the plan): `Error: no bumps in plan — nothing to do`. The only commit since v0.2.2 was the squash merge of PR #44, whose subject `iotadb: drop six application dependencies and the duplicated mechanisms behind them` uses the repository's own prefix where the planner reads a conventional type; an unknown type is a chore, so `plan` printed `bump: none` and `next version: 0.2.2`. The change is breaking in 0.x (`MemCube::new` takes the injected redactor, the RRSI checks moved to `rrsi::contract`, six dependencies removed), so the coordinator forced the minor through the tool's own recorded path - `apply --no-sign --force minor --reason …`, the reason written into the release commit body - on the owner's ladder order (e14305). Not a hand-cut tag.
- Round 5, iotadb (the lock refresh, resolved in the same session): `error: failed to select a version for the requirement `iotadb = "^0.2.0"` / candidate versions found which didn't match: 0.3.0 / [...] / required by package `iotadb-codeindex v0.1.0 [...]`` - the two elided fragments carry only a build-checkout path - `Error: bump failed at step `refresh Cargo.lock`: rewrite error: cargo update: cargo update failed: cargo update failed for iotadb 0.3.0; restored Cargo.toml byte-identically`. The workspace member `codeindex` was the one member that required the root crate with a version range (`"0.2.0"`, a caret); every patch release satisfied it, a minor cannot. Resolved by one alignment commit (`codeindex`'s requirement to `0.3.0`) made in the same session as the release and never pushed alone - the shape of round 1's transport refusal.

## What the ladder left, and why

Measured in the consumer after round 5 (webfold PR #312 at 17645621, `cargo metadata
--locked`, default graph / full lock, same container, main 897de16d -> the re-pinned branch): apeiron
1/2 -> **1/1**, wirefold 1/2 -> **1/1**, wirefold_derive 0/2 -> **0/1**, iotadb and iotadb-log 0/1,
kleis and iotadb-bm25 1/1 (all four at v0.3.0), servelet x5 0/1 at v0.1.1 (602 -> 535 lock packages).
No first-party crate has more than one source id in the default graph or in the full lock.

- The one revision pin left in webfold's lock is `statfold`, through iotadb's manifest - and that
  revision is a release: statfold's annotated tag v0.1.0 (tagged 2026-12-10) dereferences to exactly
  the commit iotadb pins. Under git-pins.md's `--prefer-tags` rule what remains is iotadb's one-line
  re-pin from the revision to `tag = "v0.1.0"` - the same commit, a patch release of iotadb, then
  webfold's re-pin - not a wait for a tag (round 6).
- caretaker's own three revision pins, all members of its root workspace: `caretaker-ml/Cargo.toml`
  (iotadb rev 0a773cb5), `roadrunner/crates/lease-client-iotadb/Cargo.toml` (iotadb rev 0a773cb5,
  a dev-dependency) and `roadrunner/crates/cargo-remote/Cargo.toml` (wirefold rev 28d87579) -
  round 6, in this repository.
- Fifteen other repositories pin iotadb or one of its members by revision on their default branches
  (the consumers scan), a bump in any of them being that repository's own change, not this ladder's:
  - the root crate: omnigenous (its root `Cargo.toml` and its training-pipeline member crate's
    manifest), nexus, memorybench,
    peregrine-harness, inventoryfold, lexigraph-docs (`lexigraph-docs-cli`), domain-ontologies,
    web-search-bench (two lane engines), agent-evals (`memoryfold`, iotadb's earlier name);
  - `kleis`: memorybench, peregrine-harness, peregrine-agent-api (`service`), webfold-saas-api,
    ai-gateway (a `[patch]` entry);
  - `iotadb-log`: peregrine-agent-api (`service`), relayfold (`relayfold-control`), saga
    (`fleet-lease-store`, `runnerd`), webfold-saas-api (`webfold-fleet`), webfold-webgui;
  - and seventeen more pin transport, wirefold or apeiron by revision: Galvanize, difffold,
    fleet-daemon, forecast-research, guardfold, hosting-core, hosting-runtime, ptyktos-experiments,
    seed-format, superdocuments (an excluded bench workspace), telos, webfold-research, webfold-sdk,
    webfold-wizard (archived), webfold-workshop, workflow-worker, workorder-types.
