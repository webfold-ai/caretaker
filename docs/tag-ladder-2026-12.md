# The 2026-12 tag ladder (rounds 1-12)

The rule in [git-pins.md](git-pins.md) - a repository that releases is consumed by `tag = "vX.Y.Z"`,
never by a `rev` - was applied to the fleet's crates bottom-up in December 2026 (Orca item 426).
Forty-four releases are recorded below (5 + 5 + 7 + 6 + 1 + 2 + 1 + 1 + 1 + 2 + 1 + 12 rows), with the two consumer
re-pins round 6 made beside its second release and the 772 chain's consumer re-pins in round 12. Rounds 1-6 were each cut with
`caretakers-bump`: `plan` recorded, `apply --no-sign` (the owner's ruling: unsigned annotated tags
until a signing key exists; the evidence key is generated per bump and not kept, so each receipt
says it cannot be verified), gated in a fresh build container before the push (`cargo build
--locked` plus the crate's tests, counted against the previous tag), and the main branch and the tag
pushed in one session and read back. A gate that refused stopped its rung; the refusal is recorded
verbatim and nothing was forced or hand-cut - with one stated exception: round 5's release needed
the tool's own forced path (the planner read no bump in a history whose one commit carried a
non-conventional subject), so the coordinator forced the semver-correct minor with the reason
written into the release commit; its row and refusals say so. Round 7 (apeiron) took the same
tool's forced path again: the planner read a patch under a `gpu/proof:` prefix it cannot parse, so
the minor was forced with the reason in the release commit, and a forced bump writes no CHANGELOG
section. Round 8 (apeiron again) needed no force: six conventional merge subjects planned the minor 0.3.0 -> 0.4.0.
Round 9 (apeiron's v0.4.1) needed no force either: PR 86's conventional `fix(gpu):` subject planned the
patch 0.4.0 -> 0.4.1 - the rung that carries the item 631 fix for the regression v0.4.0 itself carries (PR 80's
one-pass quantize emitter lost its loop bounds). v0.4.0 is unmoved; the gate added the three 631 reproductions
on the build box's GPU to the usual full-tree count.
Round 10 (apeiron's v0.4.2) needed no force either: PR 89's conventional `fix(gpu):` subject planned the
patch 0.4.1 -> 0.4.2 - the rung that carries the item 633 fix (the split-K flash's `red[0]` reuse race). It was the first
rung whose repository declares crate release targets, so it waited at the registry guard until the tool made the crate
publish conditional (caretaker PR #127, Orca item 647); the apply then took the guard's recorded allowance and the publish
was deferred in the release body. v0.4.1 is unmoved; the gate added the four 633 device rows to the usual full-tree count.
Round 10 also cut telos's v0.2.0, at 03:58Z that day, before apeiron's v0.4.2 (10:30Z): the plan read the minor
0.1.0 -> 0.2.0 with no force - the v0.1.1 tag had never bumped the manifest, so the tool planned from 0.1.0 - and the gate
was the full workspace suite judged against main's known failures by name. v0.1.0 and v0.1.1 are unmoved. Its row was
lost: the PR carrying it (#125) merged `main`, where apeiron's row had already taken the Round 10 heading, and the merge
resolution dropped every telos addition, so the squash landed with no file change; the row is restored below from the
rung lane's own commit, with what could be re-read from the repositories on 2026-12-22 and the gate figures attributed
to its record.
Round 11 (webfold's v0.3.0) needed no force either, but its expectation was wrong: the lane set out for the patch
v0.2.2 and the tool planned the minor 0.2.0 -> 0.3.0 over 28 commits, because webfold's v0.2.1 tag had never bumped
the manifest; the plan was accepted on the tool's words. The registry guard failed closed on the five freighter
targets the previous commit on main had declared, and the apply took the guard's recorded allowance, as in
round 10. It is the first rung whose release commit reached main by a merge commit (webfold PR #315) rather than a
direct push. v0.2.1 and v0.2.0 are unmoved.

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
| 3 | talon | 0.1.0 | **0.1.1** | v0.1.1 (1ba384f9) | 170 passed / 3 failed / 5 ignored (the rule-pack regex data test) |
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
| talon | 0.1.1 | **0.1.2** | v0.1.2 (8d32c487) | 207 / 4 / 8 over 9 suites | 207 / 4 / 8 | 207 / 4 / 8 | verdict rev 662b292e -> v0.1.1 (the revision carried modelfold 0.1.0 by revision) |
| iotadb | 0.2.1 | **0.2.2** | v0.2.2 (37ebe174) | lib 1,486 / 2 / 9, `--memory 20000`, the lake-profile fixture re-derivation included and passing | lib 1,486 / 2 / 9, the lake-profile test alone 147.65 s, 11,755,800 KB peak RSS | lib 1,486 / 2 / 9, the lake-profile test alone 155.11 s, 11,755,708 KB peak RSS | talon v0.1.1 -> v0.1.2 (verdict by tag, modelfold 0.1.0 gone), transport v0.5.0 -> v0.5.1 (apeiron rev 1c3d4a1 gone); the servelet move refused (below) |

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

The rest of round 6 (Orca item 426): iotadb's patch - the one-line re-pin of statfold from the
revision to the tag that names the same commit - and the two consumers that followed it, caretaker
and webfold. Every gate ran as a non-root user in one fresh build container (iotadb at
`--memory 20000`; the lake-profile fixture re-derivation passes at both commits); "main before the
release" is iotadb's main cfffd0d6. For the two consumers the "main" column is the source ids
(`cargo metadata --locked`, default graph / full lock) and the gates at main, the "release commit"
column the same at the re-pinned head.

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| iotadb | 0.3.0 | **0.3.1** | v0.3.1 (5b0cd052 -> c6813d716f24557fb320775e2380622d335ab74d = main c6813d71) | build rc 0; lib 1,491 / 0 / 9; `iotadb-codeindex` 13 / 0 over 4 result lines | build rc 0; lib 1,491 / 0 / 9; `iotadb-codeindex` 13 / 0 | statfold rev f7fda2a6 -> tag v0.1.0 (the annotated tag of 2026-12-10 that names exactly the pinned commit): one manifest line and the lock's source id, re-pin commit 4c105b6d; `plan` read `bump: patch` (the `deps(statfold):` subject; the two squash subjects since v0.3.0, `chore(bench):` and `docs:`, add no bump), the apply `--no-sign` with no force, and the release wrote its own CHANGELOG section (0.3.1), which round 5's forced bump could not; release commit c6813d71, main and the tag pushed in one session |
| caretaker (this repository; PR #111, merged as caretaker main 3a99d9db at 20:43:47Z) | iotadb rev 0a773cb5 (two manifests), wirefold rev 28d8757 | **iotadb v0.3.1, wirefold v0.2.1** | v0.3.1 (c6813d71), v0.2.1 (2e453229), consumed | iotadb 1/1/1 (revision), wirefold 3/3/4, apeiron 3/3/4, transport 1/1/2; 24 revision sources, lock 923; check / clippy -D warnings / fmt rc 0; caretaker-ml 11 / 0 / 0 + 7 / 0 / 0; 16 packages 288 / 9 / 3 over 39 result lines (the nine: `executor-oci`'s docker-backed rows, no daemon in the container) | iotadb 1/1/1 (tag), statfold 1/1/1 (tag v0.1.0), servelet x5 at tag v0.1.1; wirefold 3/3/4, apeiron 4/4/5, transport 1/1/2 - the surviving copies enter through the root workspace's `talon` revision and telos-policy's own lock (below); 15 revision sources, lock 890; check / clippy / fmt rc 0; caretaker-ml 11 / 0 / 0 + 7 / 0 / 0; 287 / 10 / 3 (the same nine, plus the `executor-microvm` admission flake: two tests of that suite, `live_charges_are_summed_from_the_ledger_and_stop_admission_at_the_budget` and `agent_entries_are_written_and_counted_in_the_ledger`, size a charge from one `MemAvailable` read while `admit` re-reads it (`admission.rs:214`; the assertions at `:587` and `:749`); measured twice - 3 of 18 and 2 of 18 full-suite runs by the writer, 3 of 42 and 0 of 42 by the independent review, base then head - and alone 3 / 3 at both commits) | the three revision pins in `caretaker-ml`, `lease-client-iotadb` (a dev-dependency) and `cargo-remote` to tags; caretaker's own source is untouched and every public signature caretaker calls is unchanged between the revision and the tag, although iotadb changed 13 files under `src/validation/` and `src/resp.rs` on the way (+4,449 / -367; 390 files in the whole tree): of the 22 `pub` item lines of `src/resp.rs` 20 are verbatim and two (`serve`, `pg_serve`) are rustfmt reflows with the same parameters and return type, and under `src/validation` only two `pub fn` signatures differ, both reflows too (`profile_diff_with_threshold`, `from_rows`), so the suites are identical apart from that admission flake |
| webfold (PR #313, merged as webfold main ea1b0f77 at 20:43:55Z) | iotadb / kleis / iotadb-bm25 tag v0.3.0 | **tag v0.3.1** | v0.3.1 (c6813d71), consumed | revision sources 1 (statfold rev f7fda2a6, through iotadb's manifest); 535 lock packages, every first-party crate one source; check / clippy -D warnings / fmt rc 0; webfold-core 341 / 0 / 0, webfold-seo 1,790 / 0 / 4, webfold-wizard 56 / 0 / 0, webfold-view 614 / 1 / 3, webfold 2,246 / 27 / 16 over 113 result lines | revision sources **0** (statfold 0/0/1 at tag v0.1.0); 535 lock packages, no registry version moved, eight registry crates with a target-specific edge re-resolved among copies the lock already held; check / clippy / fmt rc 0; the five suites identical to main by count and by failing + ignored name | five pin lines in three manifests, the root crate's requirement 0.3.0 -> 0.3.1; iotadb-log resolves at the same source |
| caretaker (this repository; PR #113) | talon rev ce8732be (0.1.0) | **talon v0.1.2** | v0.1.2 (8d32c487), consumed | apeiron 4/4/5, wirefold 3/3/4 (default graph / full lock / Cargo.lock); caretaker-review 4 / 0 / 0; caretaker-worker 13 / 0 / 0; check / clippy -D warnings / fmt rc 0 | apeiron 1/1/3, wirefold 1/1/2; caretaker-review 4 / 0 / 0; caretaker-worker 13 / 0 / 0; check / clippy / fmt rc 0; workspace test 3,042 / 0 / 13 | the root workspace's `talon` pin from a revision to talon's tag v0.1.2; no call-site change - `src/toolpolicy.rs` is byte-identical between the two commits and caretaker-worker's only import (`toolpolicy::{CredentialRef, ToolRule}`) is unchanged - and Cargo.lock's talon subgraph moves to the tag releases (apeiron v0.2.0, wirefold v0.2.1, modelfold v0.1.2, verdict v0.1.1) |

## Round 7

apeiron, seated at main 1560b88d: PR #80 (`gpu/proof: f32<->Q32.32 glue and the two-pass residual
quantizer`) was still open at the 09:00Z hard stop, so it is not in this tag. The clone was fresh on
the build box (`fetch --tags` first) and main and the tag were pushed in one session. The gate ran at
the tag in an ephemeral 4-core container: `cargo build --locked --workspace` rc 0 and `cargo test
--locked --workspace --no-fail-fast` 1,531 passed / 7 failed / 128 ignored over 127 test binaries in
3 h 25 min; the main binary reads 866 / 3 / 58 against v0.2.0's 837 / 2 / 57. The seven failures are
three stale coopmat SPIR-V rows (the distribution `glslc`), the 4-core affinity test, the
`/tmp/apeiron` fixture the pack test assumes, and two doc-tests - each reproduces at v0.2.0. The
forced bump wrote no CHANGELOG section.

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| apeiron | 0.2.0 | **0.3.0** | v0.3.0 (ba6cf1d2 -> b111363732f3c5361dad07cfc26bf1057d14b68c = main b1113637) | 1560b88d (v0.2.0 derefs e98d525f, unmoved) | b1113637 `release(apeiron): bump 0.2.0 → 0.3.0 [caretakers-bump]` | `plan` read 0.2.0 -> 0.2.1 (patch, 2 commits: `fix:` e90f887 and `gpu/proof:` 1560b88d, the latter a chore to the planner), so the minor was forced: `apply --no-sign --force minor --reason "gpu/proof feature merges the parser cannot see (PR 79 at 1560b88d; PR 80 open, not seated at the 09:00Z stop): device kernels + glue; caretakers-bump plans a patch under the gpu/proof prefix (Orca item 585, Operately orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR)"`; the tag is annotated and unsigned per the ladder's owner ruling; gated at the tag in an ephemeral 4-core container: build rc 0, 1,531 / 7 / 128 over 127 test binaries (3 h 25 min), main 866 / 3 / 58 vs v0.2.0's 837 / 2 / 57, all seven failures reproducing at v0.2.0 |

## Round 8

apeiron, seated at main c0f09038 (PR 85 after PR 83): the release covers PRs 80, 81, 84, 83 and 85.
`plan` read 0.3.0 -> 0.4.0 (minor, 6 commits) with no force, so the tool's own path cut it. The clone
was fresh on the build box (`fetch --tags` first) and main and the tag were pushed in one session.
The full-tree gate ran at 06205c0f (the commit before PRs 83 and 85) in an ephemeral 4-core
container: `cargo build --locked --workspace` rc 0 and each of the 130 test binaries run on its own
under a per-binary timeout, 1,534 passed / 8 failed / 128 ignored, plus doc-tests 9 / 2 / 5. The
delta gate at the release target c0f09038 - the changed files are `proof/` (PR 83), the two
`src/gpu/` files and `tests/gpu_dp4a_batch_parity.rs` (PR 85), so it ran the `gpu::` unit-test filter,
the 36 gpu/simt/spirv test binaries and the doc-tests - read 69 passed / 5 failed. (`proof/` is a Lean package, not a Cargo crate: it has no Rust test binary, and its `regen.sh --check` freshness check needs the pinned proof toolchain, so it stays the recorded non-blocking proof gate.) Every failure is in
the known environment classes: four coopmat SPIR-V rows (the distribution `glslc`), the 4-core
affinity test, the `/tmp/apeiron` fixture the pack test assumes, and two doc-tests.

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| apeiron | 0.3.0 | **0.4.0** | v0.4.0 (54934c11 -> 921ee002bd98322d3f28a4c96030a7044acf8c5f = main 921ee002) | c0f09038 (v0.3.0 derefs b1113637, unmoved; v0.2.0 derefs e98d525f, unmoved) | 921ee002 `release(apeiron): bump 0.3.0 → 0.4.0 [caretakers-bump]` | `plan` read 0.3.0 -> 0.4.0 (minor, 6 commits: PR 80 f4e15ed, PR 81 f6b20f7, PR 84 06205c0, PR 83 fe1af74, PR 85 c0f0903), no force; the tag is annotated and unsigned per the ladder's owner ruling; full gate at 06205c0f 1,534 / 8 / 128 over 130 binaries plus doc-tests 9 / 2 / 5, delta gate at c0f09038 69 / 5, no new failure class |

## Round 9

apeiron, seated at main 1fcaf267 (PR 86, the item 631 fix: `fix(gpu): restore the block bound in the
one-pass quantize emitter`): one commit over v0.4.0. `plan` read 0.4.0 -> 0.4.1 (patch, 1 commit) with no
force, so the tool's own path cut it; the registry guard reads `not-configured` for apeiron (the repository
declares no release target, and the crates.io name belongs to another project). The clone was fresh on the
build box (`fetch --tags` first) and main and the tag were pushed in one session. The full-tree gate ran at
the release commit 1fcaf267 in an ephemeral 4-core container: `cargo build --locked --workspace --features
gpu` rc 0, `cargo build --locked --workspace` rc 0, then `cargo test --locked --workspace --no-run` and each
of the 133 test binaries on its own under a per-binary timeout, 1,528 passed / 6 failed / 123
ignored, plus doc-tests 9 / 2 / 5; the main binary reads 872 / 3 / 58 against v0.4.0's 870 / 3 / 58. The
failures are the known environment classes (four coopmat SPIR-V rows - the container has no `glslc`; both `spirv_storage_race` rows pass on the build box with the pinned one -, the 4-core affinity test, the `/tmp/apeiron` fixture the pack test assumes, and two doc-tests; each reproduces at v0.4.0). Main did not move during the gate, so no delta gate
was needed. The three 631 reproductions ran at the same commit on the build box's RTX 3060 under the item
lease, the serving crate pinned to the commit in a private clone: the five quantize-emitting builders are
byte-identical to their ea6d077a forms (apeiron's own pin 5/5 `same` at 903 / 1069 / 843 / 955 / 1125 words;
the serving crate's 44-row `basis_identity` table reads 34 of 44 `same`, the ea6d077a table, with the five
rows at 3612 / 4276 / 3372 / 3820 / 4500 as at ea6d077a and 3692 / 4356 / 3452 / 3900 / 4580 at v0.4.0);
`every_width_pins_the_sequential_greedy_tokens` is pinned at every width 2..=40 (width 4 included); and
`vram_pool_device_chain_weighted_sum_and_eviction` reads worst |dev| 0.615 over row scale 35.46 (62.85 at
v0.4.0).

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| apeiron | 0.4.0 | **0.4.1** | v0.4.1 (a770b4b6 -> f9969a86651ea7736aedfde571efe8db704be898 = main f9969a86) | 1fcaf267 (v0.4.0 derefs 921ee002, unmoved; v0.3.0 derefs b1113637, unmoved) | f9969a86 `release(apeiron): bump 0.4.0 → 0.4.1 [caretakers-bump]` | `plan` read 0.4.0 -> 0.4.1 (patch, 1 commit: PR 86 1fcaf26), no force; the tag is annotated and unsigned per the ladder's owner ruling; full gate at 1fcaf267 1,528 / 6 / 123 over 133 binaries plus doc-tests 9 / 2 / 5, no new failure class; the three 631 device rows green on the build box's GPU |

## Round 10

apeiron, seated at main 2a6c4c17 (PR 89, the item 633 fix: `fix(gpu): flash_partial determinism - one workgroup
barrier after each racy red[0] read`; and b4f8dba2, which declared the repository's two crate release targets): two
commits over v0.4.1. `plan` read 0.4.1 -> 0.4.2 (patch, 2 commits) with no force, so the tool's own path cut it.
The registry guard read `registry-unverified` for both targets - freighter's Cargo index is not configured on the
build box, and the guard never passes an unreadable registry - and the tool of the time would also have published
both crates before the tag, so the first attempt held at the guard (Orca item 645, the coordinator's ruling D) with
the full-tree gate and the four 633 device rows finished and recorded. caretaker PR #127 (Orca item 647) then made
the crate publish conditional on a credential provider and read per-target member versions, and the second attempt
applied with the guard's own recorded allowance (`--allow-unverified-registry`, item 426's ruling), the publish
deferred in the release body (`crate publish deferred: no credential provider`; the freighter publish is a later
rung). The clone was fresh on the build box (`fetch --tags` first) and main and the tag were pushed in one session.
The full-tree gate ran at the release commit 2a6c4c17 in an ephemeral 4-core container: `cargo build --locked
--workspace --features gpu` rc 0, `cargo build --locked --workspace` rc 0, then `cargo test --locked --workspace
--no-run` and each of the 134 test binaries on its own under a per-binary timeout, 1,528 passed / 6 failed / 123
ignored, plus doc-tests 9 / 2 / 5 - the v0.4.1 gate's counts exactly, the 133 common rows identical and the one new
row (PR 89's `gpu_flash_partial_repeat`) empty without `--features gpu`. The failures are the same eight environment
classes as round 9 (four coopmat SPIR-V rows - the container has no `glslc` -, the 4-core affinity test, the
`/tmp/apeiron` fixture the pack test assumes, and two doc-tests). Main did not move between the gate and the apply
(re-read in the apply session), so no delta gate was needed. The four 633 rows ran at the same commit on the build
box's RTX 3060 under the item lease, the serving crate pinned to the commit in a private clone: the same prompt twice
on the real checkpoint is bit-identical - apeiron's `gpu_flash_partial_repeat` reads 0 of 144 differing buffer reads at
both positions (94 at v0.4.1), 20,760 per-stage records are byte-identical and 0 of 248,320 boundary logits differ
between two fresh processes, and the chain's `same_prompt_twice_is_bit_identical_on_the_real_checkpoint` passes; the
identity table keeps the five quantize-emitting builders byte-identical to their ea6d077a forms (apeiron's own pin
5/5 `same` at 903 / 1069 / 843 / 955 / 1125 words) and moves by exactly one row, `flash_partial_bytes` - 3136 words,
FNV-1a b6ba13d5d54b32d0, against v0.4.1's 3132 words, 2fed19b05a8bbf0e: the one barrier's four words - while the
serving crate's 44-row `basis_identity` table reads 33 of 44 `same` (34 at v0.4.1), the moved row
`DIFF fork=12528 apeiron=12544`;
`every_width_pins_the_sequential_greedy_tokens` is pinned at every width 2..=40 (width 4 included) with the fixture
directory set, without which the test passes vacuously; and `vram_pool_device_chain_weighted_sum_and_eviction` reads
worst |dev| 0.615 over row scale 35.46 (as at v0.4.1).

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| apeiron | 0.4.1 | **0.4.2** | v0.4.2 (20fb82d8 -> f7ae7eadf0662df4de944a1e79530d44fb028949 = main f7ae7ead) | 2a6c4c17 (v0.4.1 derefs f9969a86, unmoved; v0.4.0 derefs 921ee002, unmoved) | f7ae7ead `release(apeiron): bump 0.4.1 → 0.4.2 [caretakers-bump]` | `plan` read 0.4.1 -> 0.4.2 (patch, 2 commits: PR 89 2a6c4c1, the registry chore b4f8dba), no force; the tag is annotated and unsigned per the ladder's owner ruling; `registry-unverified allowed` and `crate publish deferred: no credential provider` recorded in the release body; full gate at 2a6c4c17 1,528 / 6 / 123 over 134 binaries plus doc-tests 9 / 2 / 5, no new failure class; the four 633 device rows green on the build box's GPU |

telos, cut in the same round at 2026-12-18T03:58:05Z, before apeiron's v0.4.2 (10:30Z), and seated at main 2b416fc0
(`docs: record agentvfs consolidation state and conduit exclude list`). This entry is a restoration: the rung lane wrote
it in caretaker commit dbc4b23d, but that PR (#125) merged `main` after apeiron's row had taken this heading and the
resolution dropped every telos addition, so the squash landed with no file change; the text below keeps the lane's
facts, re-read against the repositories on 2026-12-22 where they can be, and names the gate figures as its record.
`plan` read 0.1.0 -> 0.2.0 (minor) with no force: the manifest said 0.1.0 at v0.1.1 and at main, because v0.1.1 was a
re-tag of v0.1.0's own commit (da069f1e) and never a bump. The plan counted 31 commits; the range da069f1e..2b416fc0
reads 32 on the first-parent line - 31 without its one merge (dcfabd7, PR #16) - and 33 in all. The release commit
moved `[workspace.package]` 0.1.0 -> 0.2.0 and the eight members that inherit it in the lock (telos-client, telos-gate,
telos-harness, telos-injection, telos-policy, telos-receipt, telos-signature, telos-workorder), and wrote the
CHANGELOG's 0.2.0 section; its `evidence.jsonl` verdict reads `allow`, `from 0.1.0 to 0.2.0 (minor)`, under an Ed25519
key (`ed25519:3f7a0c017ed19a93`) - the webfold rung's verdict the next day is under ml-dsa-87. The tag is annotated
and unsigned per the ladder's owner ruling. The release commit sits on main's first-parent line; main has moved 15
commits since (to 42e7f459). The gate, as the rung lane recorded it: the full workspace suite in a container at the
release tree, `cargo build --locked --workspace` rc 0, `cargo test --locked --workspace --no-run` rc 0, each test
binary on its own under a per-binary timeout - 1,975 passed / 4 ignored, plus the named failures the gate letter
allowed (telos-hook's five table-drift rows, telos-harness lib's five, the box-run/R-H table rows; their count is not
stated in the record); the bwrap sandbox rows green in an ephemeral container with bubblewrap installed
(pipeline_stages 6/6, telos-runtime 107/107, telos-agent's sandbox row); the extra gates the letter required - wasm32
400/400 kept, 4/4 redacted, 0 traps; the doc gate rc 0; policy_reader 13/13. `clippy -D warnings` and `rustfmt
--check`, which the letter also required, were red at the base (main) itself - 26 clippy errors, all in telos-harness,
and 923 rustfmt diffs - pre-existing, recorded and flagged, not introduced by the rung. None of these gate figures can
be read again in public: telos has no CI workflows, the gate logs stayed on the build box, and the record states no
failed count; they stand as the rung lane's record.

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| telos | 0.1.0 (tags v0.1.0 and v0.1.1 existed, both at da069f1e, never a bump) | **0.2.0** | v0.2.0 (c564c73d -> 5a8cc01ad9c9155b6cf102c418375246a08024c4 = main at the push; 15 commits behind main on 2026-12-22) | 2b416fc0 (v0.1.0 and v0.1.1 deref da069f1e, unmoved) | 5a8cc01a `release(telos-core): bump 0.1.0 → 0.2.0 [caretakers-bump]` | `plan` read 0.1.0 -> 0.2.0 (minor, 31 commits by its count; the range reads 32 first-parent, 31 without its one merge, 33 in all), no force; the tag is annotated and unsigned per the ladder's owner ruling; `[workspace.package]` 0.1.0 -> 0.2.0 and the eight members that inherit it, the CHANGELOG's 0.2.0 section, the `evidence.jsonl` verdict under an Ed25519 key; full gate per the rung lane's record 1,975 passed / 4 ignored plus the named failures, no figure re-readable in public; clippy (26 errors) and rustfmt (923 diffs) red at the base itself, pre-existing and flagged per the gate letter; the tag is what the four consumers re-pinned by - peregrine-agent-api #61, ai-gateway #57, caretaker #126 and peregrine-sre #56, all merged on 2026-12-18 |

## Round 11

webfold, seated at main c79c3f48 (`registry: the webfold crates publish to freighter, never crates.io`, the
commit that declared the five crate release targets on the owner's item 534 order). The lane's brief expected
the patch v0.2.2; its first attempt stopped at the plan on the rung's own rule (verbatim below), and the
coordinator answered both stops on the tool's words (Orca item 697 comment e17852). `plan` read
`current version: 0.2.0 / next version: 0.3.0 / bump: minor / commits: 28`: 28 first-parent commits since
v0.2.1's 7895b876 - three `feat`, two `refactor`, six `deps`, the rest chores, as the CHANGELOG section the
tool wrote groups them - with the version read from `Cargo.toml`, which said 0.2.0 at v0.2.1 and still said it
at main, because v0.2.1 was never a bump. So the minor was the tool's right answer and the PATCH expectation
the error: accepted verbatim, no force. The registry guard read `registry-unverified` for all five freighter
targets (`private/webfold-core`, `private/webfold-view`, `private/webfold-auth`, `private/webfold`,
`private/webfold-seo` - freighter's Cargo index is not configured on the build box, and the guard never passes
an unreadable registry), so the apply took the tool's own recorded allowance (`--allow-unverified-registry`,
item 426's ruling, as round 10), the reason written into the release commit body, the tag message and the
signed `evidence.jsonl` verdict, with the crate publish deferred in the body (`crate publish deferred: no
credential provider`).
The full-tree gate ran first, at the release tree c79c3f48, in the item's seat clone on the build box
`nervous-system-twn` (rustc 1.97.0, 4 jobs under `nice -n 10`): `cargo build --locked --workspace` rc 0 with no
warning, then `cargo test --locked --workspace --no-run` and each of the 136 test binaries on its own under
`--test-threads=4`, 5,250 passed / 29 failed / 31 ignored, plus doc-tests 0 / 1 / 0 over 6 result lines. Counted
per package, the four member suites are round 6's webfold row exactly - webfold-core 341 / 0 / 0, webfold-seo
1,790 / 0 / 4, webfold-wizard 56 / 0 / 0, webfold-view 614 / 1 / 3, its one failure the `totp` doc-test - and the
root crate reads 2,264 / 29 / 16 over its 112 binaries plus the doc-test line - 113 result lines, as in round 6 - against
round 6's 2,246 / 27 / 16 at ea1b0f77: 18 more passing, two more failing, the ignored count the same. The 29 sit in
seven review binaries: 22
`browser_acquisition_review` rows (`browser tier unavailable: no CDP endpoint configured`), two `saas_boundary`
rows (an `--offline` dependency check that cannot download `bon v3.10.1`, and `net_policy.rs` found under
`src/crates/webfold-core/src/` where the test expects `src/`), and one each in `capability_manifest_review`
(`evidence path src/acquisition/browser.rs does not resolve`), `cli_document_defects` (an OCR assertion),
`cli_ergonomics` (`unknown command: "sink"`), `protos_perf` (`dispatch regressed: 43395 ms vs baseline 21199 ms`)
and `render_determinism` (a path not found) - no new failure class (e17852); which two of them round 6's 27 did
not count cannot be read from its row, which names no failing test. The only commit on main between the two heads,
c79c3f4, moved no external dependency and left the lock untouched: it added `publish = ["freighter"]` to the five
crate manifests and gave the five intra-workspace path dependencies their versions.
The apply then ran in one session with a delta gate: one alignment commit, 1e2f16a2 `chore(release): align the
intra-workspace caret requirements for the 0.3.0 rung` (the root package's own version and those five carets
0.2.0 -> 0.3.0 - the round 1 and round 5 shape, travelling with the release and never pushed alone); the apply
`--no-sign` cutting the release commit 52d92f6a (`[workspace.package]` 0.2.0 -> 0.3.0, the six member versions
in the lock, the CHANGELOG's 0.3.0 section and `evidence.jsonl`); the changed crates `webfold`, `webfold-view`
and `webfold-seo` built and tested at that commit under a refusal to push on any failure outside the full gate's
set (its counts stayed in the seat's logs on the box); then the tag pushed. This is the first rung whose release
commit reached main by a merge rather than a direct push: webfold PR #315 (`release/webfold-v0.3.0-697`) merged it
as 2fe8f5f at 06:15:37Z so v0.3.0 keeps pointing at a commit on main, and main has moved one commit since
(348bf1d, a bench doc). The older tags were read before the push (v0.1.0 6736c134, v0.2.0 96ae0799, v0.2.1
7895b876) and again by `git ls-remote` on 2026-12-22: unmoved.

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| webfold | 0.2.0 (tag v0.2.1 existed, never bumped) | **0.3.0** | v0.3.0 (017a459e -> 52d92f6a9bb66b8da94076a3e8cd1ed083992f9e; on main through PR #315's merge 2fe8f5f) | c79c3f48 (v0.2.1 derefs 7895b876, unmoved; v0.2.0, a lightweight tag, at 96ae0799, unmoved) | 52d92f6a `release(webfold): bump 0.2.0 → 0.3.0 [caretakers-bump]` | `plan` read 0.2.0 -> 0.3.0 (minor, 28 commits: the version from `Cargo.toml`, 0.2.0 at v0.2.1), the lane's PATCH expectation withdrawn on the tool's words, no force; `registry-unverified` on the five freighter targets, allowed through the tool's own recorded path (`--allow-unverified-registry`, the reason in the release body, the tag message and `evidence.jsonl`) and `crate publish deferred: no credential provider`; the tag is annotated and unsigned per the ladder's owner ruling; one alignment commit 1e2f16a2 travelling with the release; full gate at c79c3f48 5,250 / 29 / 31 over 136 binaries plus doc-tests 0 / 1 / 0 over 6 result lines, the four member suites round 6's counts exactly, no new failure class (e17852); a delta gate at 52d92f6a over the changed crates, scripted to refuse the push on any failure outside the full gate's set |

## Round 12 - the 772 chain

The 772 chain (Orca item 772) is the follow-up pass over the same fleet: eleven rungs released
guardfold, relayfold, telos, biota, caretaker, autofold, modelfold, verdict, talon twice, worktrunk
and apeiron, the consumers re-pinned each, and the gateway closed on one source per first-party
crate. Each release was cut with `caretakers-bump` (`plan` recorded, `apply --no-sign` - the
annotated tag unsigned per the ladder's owner ruling - and gated in a disposable container before
the push). Every tag, deref, release commit and main sha below was re-read from the repositories
with `git ls-remote` and the GitHub API on 2026-12-22; the gate figures are the rung reports', not
re-run in this docs-only lane, and the re-read notes after the table name every figure that differs.

| repo | before | after | tag (deref) | main before the release | release commit (the tag) | what moved |
|---|---|---|---|---|---|---|
| guardfold | 0.1.1 | **0.1.2** | v0.1.2 (e3bcf09c -> 8cda03e3 = `master`, the default branch) | fa38d30d `fix(deps): re-pin verdict-consult wirefold to v0.2.1` | 8cda03e3 `release(guardfold): bump 0.1.1 → 0.1.2 [caretakers-bump]` | `plan` read 0.1.1 -> 0.1.2 verbatim; the tag is annotated and unsigned; gate build rc 0 and test 39 / 0 / 0 in a disposable container destroyed after the run (the teardown route recorded); lock 159 packages, wirefold and apeiron one source each (1 -> 1) [split 8cda03e3]. The record's note that v0.1.1 had been tagged on a child of `master` is corrected by the re-read below. |
| relayfold | 0.2.0 | **0.3.0** | v0.3.0 (6cedb81b -> 4066c1e1 = main) | b9a73711 (PR 26, one workspace version; PR 25 8ea8516f pinned by tag on the webfold v0.3.0 basis with the lock committed) | 4066c1e1 `release(relayfold): bump 0.2.0 → 0.3.0 [caretakers-bump]` | `plan` read the minor over 31 commits verbatim; gate 152 / 0 / 0 like-for-like against main's 152 / 0 / 0; the sole 0.3.0 CHANGELOG section is the tool's; v0.2.0, v0.1.1 and v0.1.0 unmoved [split 4066c1e1]. |
| telos | 0.2.0 | **0.3.0** | v0.3.0 (5d44afab -> 5169bcfa) | c7924fde (PR 53: telos-policy pins apeiron, transport and wirefold by tag, the PSP header via `FromStr`, the PSP test, the leak fix) | 5169bcfa `release(telos-core): bump 0.2.0 → 0.3.0 [caretakers-bump]` | `plan` read the minor over 18 commits verbatim; gate 2,048 / 42 / 6 against main's 2,046 / 44 / 6 - no new failure; no registry target. The worktrunk rev pin (telos-harness, optional) was the named exception and telos PR 56 closed it [split 5169bcfa]. |
| biota | 0.1.0 | **0.2.0** (first tag) | v0.2.0 (c81ad987 -> 9ad536f7) | 6df52f27 `docs(biota): retire the old name from the readme (#14)` | 9ad536f7 `release(biota-serve): bump 0.1.0 → 0.2.0 [caretakers-bump]` | `plan` read the minor over 81 commits verbatim, no force (the forced-initial path was not needed); gate build rc 0 (74 crates) and 287 / 0 / 2 over 33 suites; no registry target (`publish = false`); PR 15 (ruler by tag) merged after the release as main 741fb9aa. |
| caretaker | 0.6.0 | **0.7.0** | v0.7.0 (54b1f2a9 -> 72c0a6f7) | a3877385 (PR 146: pii-core by tag) | 72c0a6f7 `release(caretaker): bump 0.6.0 → 0.7.0 [caretakers-bump]` | `plan` read the minor over 31 commits verbatim; gate 3,314 / 24 / 13 over 269 results - the 24 are all Docker-backed tests in a container with no Docker daemon, identical at main in the same container; the gate container was destroyed after the run (the teardown route recorded); no release targets, nothing published. Main has moved three commits since, to 22ff39b. |
| autofold | 0.1.1 | **0.1.2** | v0.1.2 (a1742fc9 -> 7ddad68a = main) | d630b40a (PR 21: guardfold by tag) | 7ddad68a `release(autofold): bump 0.1.1 → 0.1.2 [caretakers-bump]` | the tag is the release commit and main; v0.1.1 (309bca5f) and v0.1.0 (ec3e30e2) unmoved. |
| modelfold | 0.1.2 | **0.1.3** | v0.1.3 (bfbe1cfc -> 73221c1b = main) | 4348c84b (PR 56: guardfold by tag) | 73221c1b `release(modelfold): bump 0.1.2 → 0.1.3 [caretakers-bump]` | the tag is the release commit and main; v0.1.2 (dbdd12ce) and v0.1.1 (cf96ebf4) unmoved. |
| verdict | 0.1.1 | **0.1.2** | v0.1.2 (185afda7 -> 1e6f54ce = main) | 79e31245 `fix(deps): autofold pinned by tag v0.1.2, guardfold v0.1.2 through it` | 1e6f54ce `release(verdict): bump 0.1.1 → 0.1.2 [caretakers-bump]` | the tag is the release commit and main; v0.1.1 (d7212ed0) unmoved. |
| talon | 0.1.3 | **0.2.0** | v0.2.0 (aa23fcbd -> d1c12bca) | b8206fdb (PR 60: the mechanical clippy cleanup at main, no behaviour change) | d1c12bca `release(talon): bump 0.1.3 → 0.2.0 [caretakers-bump]` | preconditions PR 61 (README and action text) eb6c0931 and PR 62 (the explicit version) 9e3c7d58; main is now 42fe9c0f, the v0.2.1 release. |
| talon | 0.2.0 | **0.2.1** | v0.2.1 (a1291426 -> 42fe9c0f = main) | 9e3c7d58 (PR 62) | 42fe9c0f `release(talon): bump 0.2.0 → 0.2.1 [caretakers-bump]` | a forced patch, because PR 61 was a `docs:` squash of a default fix; the forced-patch reason is recorded in the release. |
| worktrunk | 0.83.0 | **1.0.0** | v1.0.0 (c3124d30 -> 6d509db7 = main) | dbd8a605 (PR 3: the declared MSRV corrected to 1.96, the suite proven identical under both toolchains) | 6d509db7 `release(worktrunk): bump 0.83.0 → 1.0.0 [caretakers-bump]` | the last previous tag was v0.9.5 (13ce6a5d); the version the tool bumped is the manifest's 0.83.0, not that tag's. |
| apeiron | 0.4.2 | **0.5.0** | v0.5.0 (fd7b8d6d -> 5d25d4a8 = main) | adea8d81 (PR 147: the Q5_K pin fix) | 5d25d4a8 `release(apeiron): bump 0.4.2 → 0.5.0 [caretakers-bump]` | `plan` read the minor verbatim, no force (registry-unverified allowed, publish deferred); the proof `regen --check` passed under the 48G rig (peak 11.4 GiB, 0 OOM kills); the full-tree gate 1,654 / 21 / 172 over 122 binaries plus doc-tests - all 21 in the known no-`glslc` and no-Vulkan environment classes, no new failure class; every older tag unmoved. |
| ai-gateway | first-party pins split across revision and tag sources | **one source id per first-party crate, by tag** | consumed (the gateway has no tag of its own) | PR 70 b6be2c64, then PR 71 36112e7f | PR 72 c44e07e9 = main | PRs 70, 71 and 72, each merged on an independent MERGE-READY: every git source is webfold-ai and tag-pinned (0 revision, 0 retired-org); lock 861 at the base d88f8c70 -> 851 (PR 70) -> 847 (PR 71) -> 846 (PR 72), so the record's 851 -> 846 and 847 -> 846 are both real at their scopes [split 36112e7f vs c2466fb, like-for-like on one split]. The record's 22 first-party crate names and the lock's 23 are named in the re-read below. |

**Re-read on 2026-12-22 (this lane, from the repositories with `git ls-remote` and the GitHub API):**

- Every tag and deref in the table matches. The older tags named in the rows are unmoved: guardfold v0.1.1 8388e4e1 and v0.1.0 9f23aeab; telos v0.2.0 5a8cc01a, v0.1.1 and v0.1.0 both da069f1e; apeiron v0.4.2 f7ae7ead, v0.4.1 f9969a86, v0.4.0 921ee002, v0.3.0 b1113637, v0.2.0 e98d525f.
- guardfold's default branch is `master` (8cda03e3). `main` is 8388e4e1, v0.1.1's deref, two commits behind `master` - so v0.1.1 reads as an ancestor of master's tip, not a child of it.
- Each "main before the release" is the release commit's parent, read from the GitHub API. Where the record names a consumer sha it is that parent: relayfold b9a73711 (PR 26), caretaker a3877385 (PR 146), autofold d630b40a (PR 21), modelfold 4348c84b (PR 56), verdict 79e31245, talon 9e3c7d58 (PR 62). talon 42fe9c0f is v0.2.1 and main; ai-gateway c44e07e9 is PR 72 and main.
- telos 3ac0ca81 (PR 56) is main, two commits ahead of the v0.3.0 release: it pins telos-harness's optional worktrunk at tag v1.0.0, closing the named rev exception. biota 741fb9aa (PR 15, ruler by tag) is main, one commit after the v0.2.0 release (whose parent is 6df52f27).
- apeiron's release was cut from main adea8d81 (PR 147); the release commit 5d25d4a8 is now main, so the record's "main adea8d81" is the pre-release main.
- The gateway lock, re-read at four commits: 861 at d88f8c70, 851 at b6be2c64, 847 at 36112e7f, 846 at c44e07e9. At c44e07e9 every git source is webfold-ai and tag-pinned (23 packages, 0 revision, 0 retired-org); the record counts 22 first-party crate names and the lock lists 23, a difference that cannot be resolved from the lock alone.

## Refusals, verbatim

- Round 1, transport: `bump failed at step refresh Cargo.lock: rewrite error: cargo update: cargo update failed for transport 0.2.0` - the workspace members did not share one version; fixed in round 2 by one workspace version, then released.
- Round 2, wirefold (resolved in the same round): `candidate versions found which didn't match: 0.2.0 ... required by package wirefold_facet v0.1.0 ... cargo update failed for wirefold 0.2.0`.
- Round 3, transport: `error: failed to get `saga-pipeline` as a dependency of package `edge-lb v0.5.0`` / `Caused by: failed to acquire username/password from local configuration` - a private git dependency over HTTPS; resolved in round 4 without any credential in the container by fetching git dependencies over SSH through a forwarded agent (a git `insteadOf` rewrite plus cargo's `git-fetch-with-cli`; the manifest and the lock are unchanged by it).
- Round 3 and round 4, cast (resolved in round 6 - v0.2.0 released): `merged solve must match the union solve: 0.051504863891750574 vs 0.05149996839463711` (`linear::tests::merge_is_exact`, tolerance 1e-6). Round 4 measured the base: at cast's main with no bump the test fails three of three times with exactly those values, so it is cast's own test (float summation order between the merged shards and the union fold), not the bump's. The rung stayed skipped until round 6.
- Round 4, iotadb (the servelet move): `error[E0277]: the trait bound `servelet_core::HeaderValue: From<&str>` is not satisfied` (and `From<std::string::String>`), 58 errors from `src/s3.rs:298` on: `error: could not compile `iotadb` (lib) due to 58 previous errors`. servelet v0.1.1 constructs `HeaderValue` through its checked constructor only; moving iotadb's servelet pins is a source migration, and another change (the dependency reduction in progress on iotadb) was active on that source, so the move was not forced. iotadb's servelet pins stayed at rev 098a594 in round 4.
- Round 5, iotadb (the plan): `Error: no bumps in plan — nothing to do`. The only commit since v0.2.2 was the squash merge of PR #44, whose subject `iotadb: drop six application dependencies and the duplicated mechanisms behind them` uses the repository's own prefix where the planner reads a conventional type; an unknown type is a chore, so `plan` printed `bump: none` and `next version: 0.2.2`. The change is breaking in 0.x (`MemCube::new` takes the injected redactor, the RRSI checks moved to `rrsi::contract`, six dependencies removed), so the coordinator forced the minor through the tool's own recorded path - `apply --no-sign --force minor --reason …`, the reason written into the release commit body - on the owner's ladder order (e14305). Not a hand-cut tag.
- Round 5, iotadb (the lock refresh, resolved in the same session): `error: failed to select a version for the requirement `iotadb = "^0.2.0"` / candidate versions found which didn't match: 0.3.0 / [...] / required by package `iotadb-codeindex v0.1.0 [...]`` - the two elided fragments carry only a build-checkout path - `Error: bump failed at step `refresh Cargo.lock`: rewrite error: cargo update: cargo update failed: cargo update failed for iotadb 0.3.0; restored Cargo.toml byte-identically`. The workspace member `codeindex` was the one member that required the root crate with a version range (`"0.2.0"`, a caret); every patch release satisfied it, a minor cannot. Resolved by one alignment commit (`codeindex`'s requirement to `0.3.0`) made in the same session as the release and never pushed alone - the shape of round 1's transport refusal.
- Round 6, iotadb (the apply's flag, resolved in the same session): `error: unexpected argument '--no-sign' found` - `--no-sign` is the tool's top-level option and was given after the subcommand; nothing was applied, and `--package iotadb --no-sign apply` is the form.
- Round 6, caretaker (the lock refresh, resolved in the same session): `error: specification `wirefold` is ambiguous` - four wirefold 0.1.0 revision sources in the lock; the changed manifests force wirefold's re-resolution, so `cargo update -p iotadb` alone was the refresh.
- Round 6, the gate's user (an environment finding, recorded so no lane re-learns it): run as root, iotadb's two blob GC review rows report `this row needs a non-root user: the directory permission did not stop a write` and the codeindex tests' scratch root is left owned by root (`create scratch: Os { code: 13, kind: PermissionDenied, message: "Permission denied" }`); every round-6 gate ran as a non-root user, and both read as they do in CI (lib 1,491 / 0 / 9, codeindex 13 / 0).
- Round 10, apeiron (the registry guard: the first attempt held, the tool was fixed, the second applied): `Error: registry-unverified: could not verify one or more configured registries (registry-unverified: private/apeiron-derive: registry adapter mismatch for freighter/cargo/apeiron-derive: private registry `freighter` has no Cargo index configured; set CARETAKERS_BUMP_REGISTRY_FREIGHTER_INDEX_URL; registry-unverified: private/apeiron: ... the same words for apeiron); pass --allow-unverified-registry <reason> to record an explicit allowance on apply`. The two crate targets apeiron declared after v0.4.1 made the guard read freighter, which is not configured on the build box, and the tool of the time would have published both crates before the tag - at the workspace version for both, wrong for apeiron-derive 0.1.0. Nothing was forced or hand-cut: the rung waited (ruling D) with its gate and device rows recorded, caretaker PR #127 (Orca item 647) made the publish conditional on a credential provider and per-target, and the apply then took the guard's own recorded allowance (`--allow-unverified-registry`, the reason in the release body) with the publish deferred in the body. The freighter publish is a later rung (item 534, on the owner's registry credential, item 629).
- Round 11, webfold (the plan and the registry guard: the first attempt stopped on the rung's own rule, both stops were answered, the second applied): `Error: registry-unverified: could not verify one or more configured registries (registry-unverified: private/webfold-core: registry adapter mismatch for freighter/cargo/webfold-core: private registry `freighter` has no Cargo index configured; set CARETAKERS_BUMP_REGISTRY_FREIGHTER_INDEX_URL; ... the same words for private/webfold-view, private/webfold, private/webfold-seo and private/webfold-auth); pass --allow-unverified-registry <reason> to record an explicit allowance on apply`, after `plan` had printed `current version: 0.2.0 / next version: 0.3.0 / bump: minor / commits: 28`. The lane's brief expected the patch 0.2.1 -> 0.2.2; the tool reads the version from `Cargo.toml` (0.2.0 - v0.2.1 was never a bump) and the 28 commits since v0.2.1 include three `feat` merges, so the minor is its right answer and the coordinator accepted it verbatim (Orca item 697 comment e17852). Nothing was forced or hand-cut: the guard's allowance is the tool's own recorded path, as round 10's.

## What the ladder left, and why

Measured in the consumer after round 5 (webfold PR #312 at 17645621, `cargo metadata
--locked`, default graph / full lock, same container, main 897de16d -> the re-pinned branch): apeiron
1/2 -> **1/1**, wirefold 1/2 -> **1/1**, wirefold_derive 0/2 -> **0/1**, iotadb and iotadb-log 0/1,
kleis and iotadb-bm25 1/1 (all four at v0.3.0), servelet x5 0/1 at v0.1.1 (602 -> 535 lock packages).
No first-party crate has more than one source id in the default graph or in the full lock.

- Resolved in round 6: the one revision pin left in webfold's lock was `statfold`, through iotadb's
  manifest, and that revision was already a release (statfold's annotated tag v0.1.0 of 2026-12-10
  names exactly the pinned commit). iotadb v0.3.1 re-pins it to the tag and webfold consumes v0.3.1
  (the row above): revision sources in webfold's lock 1 -> **0**, every first-party crate one source
  in the default graph and the full lock.
- Resolved in round 6, in this repository (PR #111): caretaker's own three revision pins
  (`caretaker-ml/Cargo.toml` and `roadrunner/crates/lease-client-iotadb/Cargo.toml` on iotadb rev
  0a773cb5, `roadrunner/crates/cargo-remote/Cargo.toml` on wirefold rev 28d8757) name release tags.
  iotadb is one source here now. The root workspace's `talon` pin followed in PR #113:
  rev ce8732be -> tag v0.1.2 (8d32c487), with no call-site change (`src/toolpolicy.rs` is
  byte-identical between the two commits). The apeiron and wirefold revisions that remain enter
  through `telos-policy` (telos tag v0.1.0, whose own manifest pins apeiron rev 85b404b8 and
  transport rev 74e3ce1b, the latter pulling relayfold -> wirefold rev 98df8bfb -> apeiron rev
  1c3d4a1d) - telos's own.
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
- iotadb's own lock carries five revision sources outside the ladder's four crates: `caretaker-harness`
  (the `sim` member's pin of this repository at rev d993c1e6) and `iceberg` (three crates) and
  `lakekeeper-io` (`iotadb-catalog`'s pins of lakekeeper) - each its own member's change.
