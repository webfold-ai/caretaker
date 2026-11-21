# Practice: the testing engine, and which tool goes where

Added 2026-11-22. Operately: `caretaker-fleet-testing-GBT0y65W4Yk9TCPRS8LTzS`. The per-tool evidence (what each of
the seven tools is, licence, version) is in `docs/practices/testing-toolkit.md` (PR #31). This page is the other half:
where each tool lands in the engine we already have, what was run, and what we are not doing yet.

Every claim is one of `ran` (a command and its output are in the PR that adds this page), `read` (a primary source
was read on 2026-11-22) or `not run`.

## The engine is already here

There is no separate test platform to build. The pieces, all in this workspace:

| Need | Home | Notes |
|---|---|---|
| Fault injection against a network service or a guest (latency, reset, timeout, slow close; Docker, Proxmox, LXD, Kubernetes, Spin, process, micro-sandbox) | `caretaker-chaos` (`faultbox serve`) | Merged from `Ptyktos/spbench` and `Ptyktos/faultbox` (PR #22), which no longer exist as repositories |
| Time a command, store the run, compare with a base run, regression alert | `caretaker-spbench` (`spbench run/compare/report`) | Statistics live in `caretaker_spbench::stats` only |
| Declarative scenarios: phases in TOML, `.txtar` scripts, a fingerprint of what the run depended on | `caretaker-harness` | `run_manifest`, `run_scenario_against_faultbox` |
| Property tests with shrinking | `proptest`, a **dev-dependency** of the crate under test | First use: `caretaker-spbench/tests/stats_properties.rs` |

## Which tool for which question

| Question | Use | Not |
|---|---|---|
| Does this function satisfy a law for every input (round trip, bounds, symmetry, invariance)? | A property test (proptest). The oracle is the law, never a re-implementation | A table of hand-picked cases |
| Does this binary behave, end to end, for a given command line and files? | A `.txtar` scenario in `caretaker-harness`; `testscript-rs` is the same format with a fuller runner (see the table below) | A shell script |
| Does the service survive a slow, reset or partitioned dependency? | A scenario that drives `caretaker-chaos` | Mocks of the failure |
| Is this change slower? | `spbench compare` against a stored base run | A single timing |
| Does a web UI misbehave when driven at random? | Bombadil (not adopted yet, see below) | Hand-written click paths only |
| Is the state machine right under every interleaving and crash? | Deterministic simulation. Hosted Antithesis is an owner decision (it sends the code to a third party). In-tree today: a stateful property test and `loom`/`turmoil` verdicts recorded by `spbench test` | Sleeping and hoping |

A property test finds the input you did not think of; a scenario proves the path you did; fault injection proves
the failure path; a benchmark proves cost. None replaces the others.

## Decision per tool

Licence and last activity are from `gh api` and crates.io on 2026-11-22. Verdicts: ADOPT NOW, ADOPT LATER (with its
condition), REFERENCE ONLY, REJECT.

| Tool | Verdict | Why | Licence | Last push |
|---|---|---|---|---|
| proptest 1.12.0 | **ADOPT NOW** | Used for the first time in this PR; found a real defect on the first run (below). Our `caretaker-spbench/src/property.rs` is a hand-lifted shape of its `ValueTree`, used by nothing outside its own tests | MIT OR Apache-2.0 | 2026-10-10 |
| testscript-rs 0.2.10 | **ADOPT LATER** | `caretaker-harness` lifted its parser and wrote a minimal runner, on the stated ground that upstream's runner is a stub. That is wrong: `src/run/` has `exec`, `stdout`, `stderr`, `cmp`, `exists`, `cp`, `env`, `stdin`, `wait`, `kill`. Condition: the harness needs `stdout`/`cmp` assertions (its own roadmap says so) or `run_manifest` is reshaped around the crate's `RunParams`. Then delete `scenario.rs` and the runner instead of growing them. `antithesishq/testscript-rs` is a fork of `imjasonh/testscript-rs` (8 commits ahead, not on crates.io); depend on the crates.io release | Apache-2.0 | fork 2026-08-04, upstream 2026-01-01 |
| Hegel (`hegeltest` 0.54.1) | **ADOPT LATER** | Pure Rust, ordinary crates, no Python sidecar (read `libhegel/Cargo.toml`: `rand`, `dashu-int`, `miniz_oxide`, `hashbrown`...); MSRV 1.86, edition 2024, this workspace is 1.89. Self-declared beta ("may make breaking changes"). Condition: a stateful or concurrent workload where proptest's shrinking is the limit, run side by side with proptest on the same inputs | MIT | 2026-11-20 |
| Bombadil v0.8.0 | **ADOPT LATER** | One Rust binary, runs headless, specs run in an embedded runtime so Node is not needed to run it. But specifications are TypeScript or JavaScript modules (R3: no Node for new work, so only its built-in default properties qualify), and it drives a real Chrome or `chrome-headless-shell`, which the build box does not have (`which chromium chrome google-chrome` finds nothing there, 2026-11-22). Condition: `chrome-headless-shell` on the box and an owner decision on JS specs. Then: default properties only, against the webfold GUI and the artifacts viewer | MIT | 2026-11-20 |
| Antithesis DST (the sqlsync.dev post) | **REFERENCE ONLY** | A customer's account of the commercial platform. What we copy is the method: assert `sometimes` (a rare path was reached) as well as `always`, compose random workloads with injected faults, shrink to a replayable timeline. Using the platform sends code out: owner decision | n/a | n/a |
| Fluke | **REJECT** | A Nix evaluation cache that needs a patched Lix; the box runs CppNix. Its idea (fingerprint what a run depended on) is already in `caretaker-spbench/src/impurity.rs` | MIT | 2026-04-07 |
| Madness | **REJECT** | Lets one binary run on NixOS and elsewhere; no NixOS host in the fleet | BSD-3-Clause | 2025-09-04 |

### Copies that stay for now, and why

`caretaker-spbench/src/property.rs` (a hand-lifted proptest shape) and `caretaker-harness/src/scenario.rs` plus its
runner (a lifted testscript-rs parser) are copies of tools we now know are complete. The standing rule is to delete
copies, not wrap them. Deleting them removes their tests, and the unwaivable `NoRegression` gate fails any test that
passes at the base and disappears at `HEAD`. So the deletion has to be its own change, reviewed as a deliberate
removal, with a replacement that covers the same cases. It is not done here.

## What was found

`caretaker_spbench::stats::Sample::percentile` took the percentile of the values in arrival order, not sorted, so
`percentile(0.0)` was not the minimum. The property `percentile_is_bounded_by_min_and_max` failed on its first run,
and proptest shrank it to `values = [0.0, -625007.0635325316], p = 0.0` (left `0.0`, right `-625007.06...`). The
method had no caller in the workspace, which is why nothing had noticed. Fixed by sorting a copy.

## Mutation controls

A property that cannot fail proves nothing, so each law was broken on purpose and the suite had to go red:

| Broken behaviour | Property that failed |
|---|---|
| `Sample::percentile` unsorted (the original defect) | `percentile_is_bounded_by_min_and_max`, `percentile_is_monotone_in_p` |
| `confidence_interval` lower and upper swapped | `confidence_interval_is_ordered_and_inside_the_data` |
| Welch denominator used `self.n` for both samples | `t_statistic_is_antisymmetric` |
| Tukey quartiles taken from the unsorted values | `tukey_labels_are_translation_and_order_invariant` |

## How to run, on the box

No local builds. The mirror and target are keyed on the worktree's directory name, so give each worktree its own name.

```sh
~/.claude/bin/box-run --fetch Cargo.lock <worktree> -- cargo test --locked -p caretaker-spbench --test stats_properties > out.log 2>&1; echo $?
```

Print the exit code yourself and do not pipe cargo through `head` or `tail`. `box-run` refuses below 12 GB free on the
box: wait and retry, and delete only target directories you created under `/home/ctown-admin/factory/.target/<name>`.
This workspace has no root `flake.nix`; its gates are the `AGENTS.md` verification table run through `box-run`. For
repositories that do have one, see `docs/practices/nix-gates-on-the-build-box.md` (PR #30).

Commit `proptest-regressions/` files: a persisted failing seed is a regression test. Also copy each shrunk
counterexample into a plain `#[test]` (done here for the percentile case), so it survives a change to the strategies.
