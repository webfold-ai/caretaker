# The 2026-12 tag ladder (rounds 1-4)

The rule in [git-pins.md](git-pins.md) - a repository that releases is consumed by `tag = "vX.Y.Z"`,
never by a `rev` - was applied to the fleet's crates bottom-up in December 2026 (Orca item 426).
Every release below was cut with `caretakers-bump`: `plan` recorded, `apply --no-sign` (the owner's
ruling: unsigned annotated tags until a signing key exists; the evidence key is generated per bump
and not kept, so each receipt says it cannot be verified), gated in a fresh build container before
the push (`cargo build --locked` plus the crate's tests, counted against the previous tag), and the
main branch and the tag pushed in one session and read back. A gate that refused stopped its rung;
the refusal is recorded verbatim and nothing was forced or hand-cut.

## Rounds 1-3

| round | repo | before | after | tag (deref) | gate counts |
|---|---|---|---|---|---|
| 1 | transcode | no tag | **0.2.0** | v0.2.0 (eaaff2a3) | 88 passed |
| 1 | ruler | no tag | **0.1.1** | v0.1.1 (19b53336) | 14 passed |
| 1 | glossa | no tag | **0.2.0** | v0.2.0 (84b80873) | 112 passed |
| 1 | superdocuments | v0.9.1 | **0.10.0** | v0.10.0 (615a1364) | 647 passed |
| 1 | iotadb | v0.1.1 | **0.2.0** | v0.2.0 (d0f8557d) | 1,488 passed |
| 2 | transport | v0.4.0 | **0.5.0** | v0.5.0 (75fd9f48) | 537 passed |
| 2 | apeiron | v0.1.0 | **0.2.0** | v0.2.0 (e98d525f) | 837 passed / 2 failed (the stale coopmat SPIR-V fixture against the distribution's glslc, identical before and after) |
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
| transport | 0.5.0 | **0.5.1** | v0.5.1 (7385a162) | 983 / 1 / 2 over 38 suites, twice, a different timing-sensitive e2e test each time (each passes alone 3/3) | 984 / 0 / 2 | 983 / 1 / 2 (`meshd_bin` health deadline, passes alone 3/3) | apeiron rev 1c3d4a1 -> v0.2.0; kleis rev 208e6e94 -> v0.2.1 (that revision is no longer served, so v0.5.0's own lock cannot be fetched from a fresh clone) |
| servelet | 0.1.0 | **0.1.1** | v0.1.1 (014381ca) | 233 / 0 / 0 over 47 suites | 233 / 0 / 0 | 233 / 0 / 0 | wirefold rev 28d8757 -> v0.2.1 (apeiron arrives at v0.2.0) |
| autofold | 0.1.0 | **0.1.1** | v0.1.1 (309bca5f) | 216 / 2 / 1 over 2 suites | 216 / 2 / 1 | 216 / 2 / 1 | apeiron, boost, guardfold, wirefold by tag; one compatibility fix (boost v0.1.1's `ModelFileError` mapped to the AutoUnit error string) |
| verdict | 0.1.0 | **0.1.1** (first tag) | v0.1.1 (d7212ed0) | 11 / 0 / 1 over 4 suites | 11 / 0 / 1 | 11 / 0 / 1 | autofold rev 9fe9e7e9 -> v0.1.1 |
| talon (`sangsec`) | 0.1.1 | **0.1.2** | v0.1.2 (8d32c487) | 207 / 4 / 8 over 9 suites | 207 / 4 / 8 | 207 / 4 / 8 | verdict rev 662b292e -> v0.1.1 (the revision carried modelfold 0.1.0 by revision) |
| iotadb | 0.2.1 | **0.2.2** | v0.2.2 (37ebe174) | lib 1,486 / 2 / 9, `--memory 20000`, the lake-profile fixture re-derivation included and passing | lib 1,486 / 2 / 9, the lake-profile test alone 147.65 s, 11,755,800 KB peak RSS | lib 1,486 / 2 / 9, the lake-profile test alone 155.11 s, 11,755,708 KB peak RSS | sangsec v0.1.1 -> v0.1.2 (verdict by tag, modelfold 0.1.0 gone), transport v0.5.0 -> v0.5.1 (apeiron rev 1c3d4a1 gone); the servelet move refused (below) |

## Refusals, verbatim

- Round 1, transport: `bump failed at step refresh Cargo.lock: rewrite error: cargo update: cargo update failed for transport 0.2.0` - the workspace members did not share one version; fixed in round 2 by one workspace version, then released.
- Round 2, wirefold (resolved in the same round): `candidate versions found which didn't match: 0.2.0 ... required by package wirefold_facet v0.1.0 ... cargo update failed for wirefold 0.2.0`.
- Round 3, transport: `error: failed to get `saga-pipeline` as a dependency of package `edge-lb v0.5.0`` / `Caused by: failed to acquire username/password from local configuration` - a private git dependency over HTTPS; resolved in round 4 without any credential in the container by fetching git dependencies over SSH through a forwarded agent (a git `insteadOf` rewrite plus cargo's `git-fetch-with-cli`; the manifest and the lock are unchanged by it).
- Round 3 and round 4, cast: `merged solve must match the union solve: 0.051504863891750574 vs 0.05149996839463711` (`linear::tests::merge_is_exact`, tolerance 1e-6). Round 4 measured the base: at cast's main with no bump the test fails three of three times with exactly those values, so it is cast's own test (float summation order between the merged shards and the union fold), not the bump's. The rung stays skipped.
- Round 4, iotadb (the servelet move): `error[E0277]: the trait bound `servelet_core::HeaderValue: From<&str>` is not satisfied` (and `From<std::string::String>`), 58 errors from `src/s3.rs:298` on: `error: could not compile `iotadb` (lib) due to 58 previous errors`. servelet v0.1.1 constructs `HeaderValue` through its checked constructor only; moving iotadb's servelet pins is a source migration, and another change (the dependency reduction in progress on iotadb) was active on that source, so the move was not forced. iotadb's servelet pins stay at rev 098a594 in round 4.

## What the ladder left, and why

Measured in the consumer after round 4 (webfold PR #311, `cargo metadata --locked`, default graph /
full lock, main -> the re-pinned branch): apeiron 2/4 -> **1/2**, wirefold 1/3 -> **1/2**, transport 1/1,
transcode 1/2 -> **1/1**, guardfold 0/2 -> **0/1**, modelfold 0/2 -> **0/1**, iotadb 0/1 (610 -> 602 lock
packages). Every first-party crate in the default graph resolves to ONE source.

- The one duplicate pair left in the full lock, apeiron rev 85b404b8 and wirefold rev 28d8757, is
  reached only through iotadb's servelet pins at rev 098a594 (the refused move above).
- `aim-core`, `pii-core` and `statfold` are still consumed by iotadb by revision; none releases
  tags yet, which is the `branch`/`rev` case in git-pins.md until they do.
- cast: its `linear::tests::merge_is_exact` fails at its own main; the rung is cast's to fix before
  it is released.
