# Practice: the fleet testing toolkit

Added 2026-11-22. Operately: `caretaker-fleet-testing-GBT0y65W4Yk9TCPRS8LTzS` (Webfold).

Seven tools were named for use across the fleet. This page records what each one is, where it fits
and where it does not, so a repo picks one for a reason instead of by habit.

**Evidence.** Every line below is one of:

* `read`: the primary source (README, docs page, crates.io JSON API, `gh api`) was read on 2026-11-22.
* `measured`: a command ran on a named machine and its output was read.
* `not run`: nothing in our fleet has run this tool yet. **No tool on this page has been run in a fleet
  repo.** Adoption below is a recommendation, not a result.

Licences and versions are from crates.io and `gh api`, not from READMEs.

## Summary

| Tool | What it is | Licence | Version / activity | Fleet verdict |
|---|---|---|---|---|
| [proptest](#proptest) | Hypothesis-like property testing for Rust | MIT OR Apache-2.0 | 1.12.0, MSRV 1.88, passive maintenance | **Adopt** as the default property-test dev-dependency |
| [Hegel](#hegel) | Property-testing engine (`libhegel`, Rust core) with per-language frontends | MIT | `hegeltest` 0.54.1, MSRV 1.86, 266 releases since 2026-03 | **Pilot** against proptest on one stateful workload |
| [testscript-rs](#testscript-rs) | `.txtar` script DSL for CLI integration tests | Apache-2.0 | 0.2.10, MSRV 1.70 | **Adopt** for CLI acceptance tests, with one rule (below) |
| [Bombadil](#bombadil) | Property-based testing for web and terminal UIs | MIT | v0.8.0 (2026-11-19) | **Pilot** on one UI, after reading its report format |
| [Antithesis DST](#antithesis-deterministic-simulation-testing) | Hosted deterministic simulation platform | commercial | n/a | **Owner decision** before any private code leaves the fleet |
| [Fluke](#fluke) | Tracing-based Nix evaluation cache | MIT | 2 commits, Lix only | **Not adoptable today** (the box runs CppNix) |
| [Madness](#madness) | One binary on NixOS and non-NixOS | BSD-3-Clause | last push 2025-09-04 | **Not needed today** (no NixOS host) |

## proptest

Source: <https://github.com/proptest-rs/proptest>. `read`.

* Property testing with per-value strategies and automatic shrinking to a minimal failing input.
  Failing seeds persist in a `proptest-regressions/` directory; **commit it**, and copy each persisted
  failure into a plain unit test so the case survives a strategy change.
* `proptest-state-machine` (same repository) covers stateful sequences.
* Dev-dependency only. MSRV 1.88 is below the workspace's 1.89.
* Stated limit, from its own README: random sampling will not find a single value in a huge space
  (`i64::MIN`). Keep hand-picked boundary tests next to the properties.
* Generating complex values can be up to an order of magnitude slower than QuickCheck (README).

Fit: the parsers, planners and plan-format code in this workspace, and the Part 2 gates tracked in
Operately (release-config, doc-claim, installed-binary). Their text-parsing halves (reading a release
config, scanning a doc for a claim, parsing a `--version` line) are pure functions and the easiest place
to get a property plus a mutation control; the tag, release and binary lookups are not and need fakes.
`not run`.

## Hegel

Source: <https://hegel.dev/>, <https://crates.io/api/v1/crates/hegeltest>. `read`.

* Built by Hypothesis developers at Antithesis. `libhegel` (Rust) owns generation, shrinking and the
  example database; each language frontend owns the property syntax. The Rust frontend is `hegeltest`.
* Has concurrent stateful testing (`hegel::stateful`, concurrent state machines) and a documented path
  to run the same workload inside Antithesis.
* **Pre-1.0 and fast-moving:** 0.54.1, 266 releases in eight months, edition 2024. Pin an exact version
  and expect breaking changes between minors.

Fit: pilot it on one concurrent or stateful workload (the iotadb event log or the saga executor are the
candidates) and run **the same property set under proptest** on the same inputs. Report quality (bugs
found, shrunk size), speed and the proptest baseline, with a seeded defect as the negative control. Do
not replace proptest fleet-wide on the strength of this page. `not run`.

## testscript-rs

Source: <https://crates.io/api/v1/crates/testscript-rs>, <https://github.com/antithesishq/testscript-rs>.
`read`.

* A Rust port of Go's `testscript`: scripts in `.txtar` files with `exec`, `stdout`, `cmp`, `env`,
  `stdin`, `cd`, background `wait`/`kill`, `[unix]` conditions and `!` negation. Output patterns are
  regexes; `-literal` and `-count=N` are explicit.
* **Provenance:** the `antithesishq` repository is a GitHub **fork** of `imjasonh/testscript-rs`, and
  the crate on crates.io points at `imjasonh/testscript-rs` and is published from that repository.
  Depend on the crates.io release (0.2.10, Apache-2.0) and treat `imjasonh` as upstream.
* **Rule: never run with `UPDATE_SCRIPTS=1` (or `.update_scripts(true)`) in a gate.** That mode rewrites
  the expected `stdout`/`stderr` to match whatever the program printed, so a failing test becomes a
  passing one. A gate that cannot fail has no weight. Allow it only in a local, reviewed refresh whose
  diff a human reads.

Fit: black-box tests of CLIs, which is what `caretakerctl`, `webfold` and the planned `webfold setup`
are. A script can build a throwaway `HOME` and `PATH`, run the installer and assert the resulting
files. `not run`.

## Bombadil

Source: <https://github.com/antithesishq/bombadil>. `read` (README only; the manual was not read).

* Property-based testing for web and terminal UIs; autonomously explores a UI and checks properties.
  Runs locally, in CI and inside Antithesis. Rust, MIT, v0.8.0 released 2026-11-19, about 3k stars.
* **Not yet known:** its report format, its determinism guarantees and how it drives a terminal UI.
  Caretaker consumes producers' versioned JSON (see `docs/qa-checks.md`); read Bombadil's manual and
  report schema before writing a parser, and do not assume it matches the `webfold-qa` shape.

Fit: the webfold GUI and the TUIs. It would be a second QA producer beside `webfold-qa`, not a
replacement. `not run`.

## Antithesis deterministic simulation testing

Source: <https://sqlsync.dev/posts/antithesis-driven-testing/> (April 2025). `read`.

* A customer's account, with a disclosed relationship to the vendor. It describes Antithesis as a
  deterministic hypervisor with fault injection (network, node, thread-scheduling, clock), a test
  composer that mixes your test commands, and assertions used as *guidance* (`sometimes`, `always`,
  `reachable`, `unreachable`). The author reports three bugs found in the Graft storage engine, one in
  64 of 149,784 timelines (0.04%).
* The service is a commercial hosted platform: you package the system in Docker and Compose and run it
  there. **Sending any private repository to a third party is an owner decision**, not a default.
* What can be adopted without the platform is the discipline: stateful property tests with fault
  injection (Hegel concurrent state machines, `proptest-state-machine`) and `sometimes`-style
  assertions that prove a rare path was actually reached.

Fit: iotadb's durable faces, the saga executor and the event log are the storage and state-machine code
this style is aimed at. `not run`.

## Fluke

Source: <https://github.com/antithesishq/fluke>. `read`; the box probe is `measured`.

* A tracing-based Nix evaluation cache. It needs a **patched Lix**; it does not work with CppNix.
* `measured` 2026-11-22: the build box (10.0.63.10, Ubuntu 24.04.4) runs **Nix 2.35.6 (CppNix)**.
* Its own README calls it an internal tool, not a product; the repository has 2 commits.

Verdict: not adoptable on the current box. Revisit only if the fleet moves to Lix.

## Madness

Source: <https://github.com/antithesishq/madness>. `read`; the loader probe is `measured`.

* A NixOS module that provides a virtual ELF loader at the standard paths so one binary runs on NixOS
  and elsewhere. BSD-3-Clause. Last push 2025-09-04.
* `measured` 2026-11-22: the installed `webfold` and `webfold-mcp` use `/lib64/ld-linux-x86-64.so.2`,
  and the box is Ubuntu with Nix on top, not NixOS. There is no loader problem to solve today.

Verdict: not needed. It becomes relevant only if a NixOS host joins the fleet and runs our release
binaries.

## What this page does not do

It adds no gate and changes no `Cargo.toml`. The gates that would make these tools matter (a release
check, a doc-claim check, an installed-binary check) are tracked in the Operately task above, each with
a mutation control that must turn it red, per `AGENTS.md`.
