# What caretaker has, and what runs it

The map of caretaker's surface: every entry point, every scheduled job, every gate, and the page that
documents it. **If something is not on this page it is not wired** — and that is the reason the page
exists. Three facts about this repository are counter-intuitive enough that their absence has already
caused wrong conclusions:

* the release pipeline is a **box script + CronJob**, not a workflow, so searching
  `.github/workflows` finds no releaser;
* `caretaker-pins` and `caretaker-toolchain` are binaries of **`caretaker-datasource`**, a package whose
  name says "adapters";
* `caretakerctl` and `caretakerd` are crates without the `caretaker-` prefix, and `faultbox` is a binary
  of `caretaker-chaos`.

`scripts/check-features-map.sh` fails when a binary, script or page exists that this page does not
mention, so the map cannot drift silently again.

## Entry points

Twenty binaries in sixteen packages (two in `freighter/`, five in `roadrunner/`). "Runs it" is the only column that matters when deciding whether a
change will take effect anywhere.

| binary | package | what it does | runs it |
|---|---|---|---|
| `caretaker-pins` | `caretaker-datasource` | moves every stale `git` dependency pin to what its remote offers, aligns duplicates, refreshes the lock (`check`, `apply`, `sync`) | `fleet-update.sh` stage 1–2 (daily CronJob) |
| `caretaker-toolchain` | `caretaker-datasource` | makes every compiler pin agree (`rust-toolchain.toml`, Dockerfile, `flake.nix`, workflows) and raises MSRV to what the graph needs | `fleet-update.sh` stage 3 |
| `caretakers-bump` | `caretaker-bump` | conventional commits → semver bump + `Cargo.toml`/`Cargo.lock`/`CHANGELOG.md` + tag (`plan`, `apply`, `tag`), with the fail-closed registry guard over `.caretaker/release-targets.toml` (`RELEASE.md`) | `fleet-update.sh` stage 4; `semver.yml` gate; `release-on-main.yml` in the crates |
| `caretakerctl` | `caretakerctl` | the operator CLI: `inventory`, `ossf`, `verify --profile`, `toolchain`, `token` (the managed GitHub App installation-token slot, [`github-token-slot.md`](github-token-slot.md)), the `webfold-ml` model/dataset gate, the `model-check` everystate gate, the harness policy change path `policy check | sign | apply | show | load` (see below), and the remediation libraries `bump`, `drift`, `plan`, `merge` (each with `--dry-run`; see below) | a person, `caretakerctl verify` in CI profiles, and the `webfold-ml` gate on a PR; the `model-check` ci.yml job ships with the work for a maintainer to apply |
| `caretaker-gate` | `caretaker-gates` | one mechanical gate, run standalone (`build-box`, `profile`) | `caretakerctl verify`, the box |
| `cargo-slot` | `caretaker-gates` | the build lane: resource gate (disk, memory, swap churn, swap headroom), one flock slot, capped systemd scope; exit 75 = could not start | workers, the box; see the build-slot practice |
| `spbench` | `caretaker-spbench` | benchmark runner and statistics for wall-clock runs of external commands | a person / `caretaker-harness` |
| `caretaker-bindings` | `caretaker-bindings` | classifies a repository's schema-bearing types and checks it against the bindings standard | a person; see `bindings-standard.md` |
| `fleet-commit-guard` | `caretaker-fleetsec` | checks the signing policy, approved Git range and scoped publication evidence before push, then verifies the published objects ([commit-attestation.md](commit-attestation.md)) | managed worktrees and fleet publication hosts |
| `fleetsec` | `caretaker-fleetsec` | fleet security: canary credentials (`canary`), the owner-triggered kill switch (`kill`, `gate`), offline anomaly evaluation on SYNTHETIC traces (`anomaly-eval`); state in iotaDB; see `fleet-security-design.md` | a person; `box-run`, the git `pre-push` hook and the `gh` shim call `gate` once the owner enables them (design §8) |
| `caretaker-drift` | `caretaker-drift` | fleet drift audit: retired names, README identity, vendored copies | `.github/workflows/drift.yml` |
| `caretaker-reviewd` | `caretaker-reviewd` | isolated internal HTTP worker for code review | a service; see `CODE-REVIEW-SERVICE.md` |
| `caretakerd` | `caretakerd` | the daemon: webhooks, merge candidates, the reconciliation loop | a deployment |
| `faultbox`, `faultbox-seal-token` | `caretaker-chaos` | toxiproxy-shaped TCP chaos proxy with a REST control plane | a person / `caretaker-harness` |
| `freighter` | `freighter` (`freighter/crates/freighter`) | the registry server: a private Cargo registry and, with the `oci` feature and `service.oci.enabled`, an OCI distribution registry; `freighter sync` mirrors digest-pinned images | a deployment (`freighter/deploy/`, `freighter/nix/`, `freighter/docker/`); see below |
| `freighter-client` | `freighter-client` | a very basic Cargo registry client, for testing (feature `binary`) | a person |
| `lore-runner` | `lore-runner` (`roadrunner/bins/lore-runner`) | the runner daemon: leases jobs from the iotaDB queue, runs each in an executor (OCI, BuildKit, box-slot, microVM), reports the result | a deployment; `roadrunner/README.md` |
| `lore-submit` | `lore-runner` | submits a job to the queue and waits for its result | a person / CI |
| `m1-vsock-bridge` | `executor-microvm` (`roadrunner/crates/executor-microvm`) | relays a microVM guest's vsock connections to the caretaker endpoint | the microVM host |
| `pipeline-intake` | `pipeline-intake` (`roadrunner/crates/pipeline-intake`) | GitHub webhook intake: verify, build via lore-runner, test, deploy, probe, promote (feature `iotadb`) | a deployment |
| `cargo-remote` | `cargo-remote` (`roadrunner/crates/cargo-remote`) | runs a cargo command on a lore-runner (executor-microvm by default) at the local commit: builds the job spec, submits it, waits, and replays the result | a person / a build lane |

### `caretakerctl bump | drift | plan | merge`

The four remediation libraries (`caretaker-bump`, `caretaker-drift`, `caretaker-planner`, `caretaker-merge`)
are callable from the one operator binary, in `caretakerctl/src/remediate_cmd.rs`. That file holds no policy:
each subcommand is a call into its library, and `--dry-run` computes and prints without writing. `bump` and
`drift` share their library code with the `caretakers-bump` and `caretaker-drift` binaries above; those stay,
because `fleet-update.sh`, `semver.yml` and `drift.yml` call them. `merge` stops at "propose": it asks the
authorizer and, without `--dry-run`, builds a candidate. It has no path to the forge merge call, which is the
daemon's, behind a human approval. Offline `plan` takes `--versions-file`; without it `plan` asks crates.io.

### `caretakerctl policy check | sign | apply | show | load` (the harness policy artefact)

The owner floors of the agent harness as one reviewed, signed, versioned document, `policy/harness-policy.toml`
(Operately T3; [`policy.md`](policy.md) is the page). The schema is `caretaker-domain::harness_policy` (strict:
unknown keys, unknown variants, duplicate and missing keys are refused); the change path is the crate
`caretaker-harness-policy`, called from `caretakerctl/src/policy_cmd.rs`. A change is a pull request; `policy check`
is the pull-request stage; `policy sign` writes a `policy_apply` evidence record under a **stable** key
(`--signing-key-file`, no throwaway fallback) and asks the forge for the review proof: through `gh api` and the
repository's `origin`, the commit must be the merge commit of a **merged pull request approved by a login other
than its author**, whose head holds the artefact's blob (never the commit's text: a `(#N)` subject or a local merge
is refused), every list read to its last page; a forge that cannot be asked, or a page that cannot be read, refuses
too. The basis is in the signed record. `policy apply` re-asks,
verifies the signed record against `--keys-dir`, compares the bytes with the signed copy and installs them with a
receipt (one step per stage); `policy show --receipt` prints the digest chain, every link verified; `policy load
--digest` is the read API T4's hook will call and refuses by name (no applied record, unsigned or untrusted record,
broken chain, a copy altered by even one byte). Everything lands under the repository's `.caretaker/policy/`
(git-ignored). Exit codes: 0 did what it says, 2 REFUSED (recorded), 1 could not run. **Nothing consumes the
artefact yet**; the compiled-in tables in `telos-hook` still enforce. The repository's `Main` ruleset carries no
pull-request rule, so this proof is where that rule is enforced until the owner adds it ([`policy.md`](policy.md)).

The negative controls are unit tests in `caretaker-harness-policy/src/apply.rs` (so CI's `--lib` run executes
them): a direct push, a subject that claims `(#N)`, a local `--no-ff` merge and a merged pull request nobody but
its author approved are each refused at sign and at apply, the refusal a signed record; a forge that cannot be
asked is refused as `review-unverifiable`; a missing, blanked, untrusted or forged signature is refused at apply;
an altered copy (the applied one or the signed one) is named by byte offset at read-back, and at apply when the
signed record is for other bytes (an uncommitted edit after sign is `uncommitted-change`, from git's comparison);
an edited stream line breaks the chain. The CLI half drives the real binary with a stand-in `gh` on `PATH` in
`caretakerctl/tests/harness_policy.rs` (6 rows) and `caretakerctl/tests/harness_policy_forge.rs` (9 rows; the
review's G1: 0 of 6 against the binary at `5b7033a`, 6 of 6 after; its G3: 0 of 3 at `bd404e6`, 3 of 3 after).

### `caretakerctl webfold-ml`

The model/dataset gate, in `caretaker-ml` and called from `caretakerctl/src/ml_cmd.rs`. It reads
`webfold-ml.yaml` from the PR's head tree, profiles every changed data face (`index`, `corpus`,
`manifest`, `model-data`) at base and head with iotaDB's validation suite, and judges every
metric: drift at the pre-registered 0.25, per-metric at `.caretaker/webfold-ml-history.json`'s
recorded tolerance or the 2 % default, and the declaration's evals in their declared direction
when both runs' metrics are supplied. A regression is a caretaker `ReviewFinding`; the command
exits 1 when one is gated. Base and head are two directories (`--base-dir`/`--head-dir`) or two
revisions of one checkout (`--repo`/`--base`/`--head`). `README.md` has the short form.

Adding iotadb as a dependency raised the workspace MSRV to 1.94 (its `aim-core` needs it); the
toolchain pin is 1.99.

### `caretakerctl model-check` (everystate)

The model-check gate (Orca item 129), in `caretaker-verification/src/model_diagram` and called from
`caretakerctl/src/model_check_cmd.rs`. Caretaker's own state machines — the verify-gate evidence
lifecycle (`EvidenceStatus`), the merge-candidate lifecycle (`CandidateState`) and the shared
remediation lifecycle of `bump|drift|plan|merge` — are declared once as Rust data. From that one model
the module renders Mermaid `stateDiagram-v2` (emission conventions lifted from
its-brilliant/tla-diagram, Apache-2.0 — see NOTICE), Graphviz dot, and a TLA+ module + TLC config;
`caretakerctl model-check` feeds the spec to the **everystate** model checker (MIT, crates.io semver,
never a commit pin) and writes a receipt naming what was checked and the verdict. A violation or a
check error is a non-zero exit, never a prose warning. everystate allows one check per process, so
each machine is checked by a child process of the same binary (the hidden `__model-check-run`
subcommand). `--emit-only` writes the projections without checking (the CI dry-run face); `--spec`
checks an external module, which is the mutation-testing face. The projections are pure functions of
the model: two runs are byte-identical, receipts included (no timestamps). Hegel-style property tests
(the `hegeltest` crate, MIT) walk the machines' invariants in `caretaker-verification` and the
changelog guard's skip rules and semver monotonicity in `caretaker-bump`; they are unit tests, so
CI's `--lib` run executes them. CI runs the gate itself as the `model-check` job in `ci.yml` — the
job ships with this work for a maintainer to apply, since the agent token set holds no `workflow`
scope (the same bound the full-suite test switch documents above).

### Evidence signing key (`caretakers-bump`, `caretakerctl bump`)

A bump writes a signed evidence event to `evidence.jsonl` in the repo root and commits it in the release commit. Who signed it is in the receipt both CLIs print.

* **Configured key (verifiable):** `--signing-key-file` or `CARETAKERS_BUMP_SIGNING_KEY_FILE`, a file holding a 32-byte seed as 64 hex characters. Publish its public half with `caretakerctl evidence pubkey --signing-key-file F --keys-dir D` (writes `D/<key id>.pem`) and check a log with `caretakerctl evidence verify evidence.jsonl --keys-dir D`.
* **No key configured (not verifiable):** the event is signed by a key generated for that bump and thrown away. The receipt says so (`CANNOT be verified against any key`). This is still the default in the workflows.
* **Not written:** if the evidence file cannot be written the bump still completes, and the receipt says `evidence: NOT WRITTEN` with no signer, no key id and no verify instruction, because nothing was signed. Written-but-ignored-by-git evidence *was* signed, so its receipt names the signer.
* **The seed file must be owner-only.** A seed that group or other users can access (`mode & 0o077`) is refused with the mode named, before the file is read (`Signer::from_seed_file`, Unix only). 0400 and 0600 work.

**Known bound on the seed check.** The check is `metadata()` followed by `read_to_string()`: two lookups of the same path, not an `fstat` on the opened handle. Someone who can write to the seed's *directory* could replace the file between the two (a time-of-check to time-of-use race), so the mode that was checked is not guaranteed to be the mode of the bytes that were read. The check is real protection against a key left world-readable; it is not protection against an attacker who already controls the directory. **Mitigation: keep the seed in a directory only its owner can write** (for example mode 0700). Closing the gap in code means opening once and checking the handle; that is not done.

Not covered by any of this: key rotation, a registry of key ids, and the workflows still use the throwaway default (wiring the key in needs `.github/workflows` edits).

### What CI's test job runs, and what it does not

`.github/workflows/ci.yml` runs `cargo test --workspace --lib`. That runs **unit tests only**: anything under `tests/` is not run, and a crate with no library target (`caretakerctl`, which is a bin) is skipped altogether, including its own bin unit tests. A row that lives only there is green-by-absence in CI: "the tests pass" and "the tests ran" become different sentences.

Measured on the build box at `5146067` (origin/main), both runs green:

| command | test targets | passed | failed | ignored |
|---|---|---|---|---|
| `cargo test --workspace --lib` | 30 | 717 | 0 | 1 |
| `cargo test --workspace` | 108 | 1097 | 0 | 7 |

So the `--lib` form ran 717 of 1097 tests. The 78 targets it skipped are 380 tests: 34 integration-test
targets under `tests/`, 7 unit-test targets for `src/bin/*.rs`, 7 for `src/main.rs`, and all 30 doctest
targets.

**The gate is `scripts/check-full-suite.sh`.** It runs `cargo test --workspace` and then refuses a run in
which any class of target is missing — library unit tests, bin unit tests, `tests/` integration tests,
doctests — and refuses output whose started-target count does not reconcile with its summarised-target
count. It hard-codes no test count: a count is a number someone has to remember to raise. The `ci.yml`
`test` job still says `cargo test --workspace --lib` until a maintainer applies the one-line change
(`- run: scripts/check-full-suite.sh`); the `workflow` token scope is not held by the agents that
propose changes here, so that edit is not in the tree. Until it lands, the rows below are still
green-by-absence in CI.

What is done about it, for the evidence receipt and the mode guard: those rows' bodies live once in `caretaker-bump/tests/common/` and are called from both the integration test and `#[cfg(test)]` wrappers in `caretaker-bump/src/apply.rs`, so CI's `--lib` run executes them (the lib resolves `caretaker_bump::…` through `extern crate self`).

**What CI's `--lib` run does not run** (all of it runs under `scripts/check-full-suite.sh`):
- `caretakerctl/tests/remediate.rs` (33 rows) and the `caretakerctl` bin unit tests (5): the rows drive the real binary (`CARGO_BIN_EXE_caretakerctl` exists only in integration tests), so they cannot be moved into a unit test without re-implementing the process-level check;
- `caretaker-bump/tests/force_reason.rs` (4 rows): the same, for the `caretakers-bump` binary;
- `caretaker-merge/tests/isolation.rs` (8 rows), the proof that a merge candidate never touches the checkout it was pointed at. Not moved here; it could be moved the same way;
- `caretakerctl/tests/harness_policy.rs` (6 rows) and `caretakerctl/tests/harness_policy_forge.rs` (9 rows): the
  harness policy change path through the real binary. The negative controls themselves are unit tests in
  `caretaker-harness-policy` and do run under `--lib`;
- everything else under `tests/`, for example `caretaker-drift/tests/checks.rs` (24 rows). A drift test failed on `main` for a while without CI noticing, because CI never ran it.

Mode-dependent rows (a read-only file) cannot be built as uid 0. They print `SKIPPED <row>: file modes not enforced for uid 0: mode-dependent rows skipped` and, with `CARETAKER_REQUIRE_MODE_ROWS=1`, fail instead of passing hollow.

Two rows guard those controls themselves, so they cannot rot into a hollow green. `the_guard_really_prints_skipped_and_really_fails_when_required` re-runs a mode-dependent row in a child copy of the test binary with the decision forced to "not enforced" (`CARETAKER_TEST_FORCE_MODES_UNENFORCED`) and checks the child's real stderr and exit status, with and without `CARETAKER_REQUIRE_MODE_ROWS`: delete the `SKIPPED` line, or the env read, and it fails. `every_shared_row_has_a_wrapper_in_both_places` reads `caretaker-bump/tests/common/` and fails if any `row_` body lacks a `#[test]` wrapper in `tests/evidence_receipt.rs` or in `src/apply.rs` (the one CI's `--lib` runs), so the next row cannot be added without being run in CI. What no row can check: that the mode probe is right in a *root* job, since only a root job exercises it.

### `freighter` (the registry, `freighter/`)

The former `webfold-ai/freighter` (a fork of cloudflare/freighter), merged in with its history as 18 workspace members
that keep their own version (2.0.1), edition, licence and lints. What runs it:

| what | where | runs it |
|---|---|---|
| CI: feature matrix, clippy, tests, e2e on Postgres + S3, three-OS check, image build, semgrep | `.github/workflows/freighter.yml` (path-filtered to `freighter/**`, `Cargo.toml`, `Cargo.lock`) | pull requests and pushes to `main` |
| container image `ghcr.io/webfold-ai/freighter` | `.github/workflows/freighter-release.yml` | a `freighter-vX.Y.Z` tag (never a caretaker `vX.Y.Z` tag) |
| managed Nix build and staging proof | `freighter/nix/` (`package.nix`, `deploy/flake.nix`, `deploy/*.sh`) | a person on the build host; `freighter/nix/deploy/README.md` |
| systemd units: ingress socket, interim health probe | `freighter/deploy/systemd/` | a deployment; `freighter/deploy/README.md` |
| OCI conformance measurement (runner v1.1.1) | `freighter/nix/deploy/oci-conformance.sh` | a person; it measures, it never gates (exit 0 always: read the counts) |

Its release binary is built with `--profile freighter-release` (unwinding panics, debug info), not caretaker's
`release`. `release-plz.toml` marks every freighter crate `release = false`. Attribution and every change made to
upstream: `freighter/NOTICE`, `freighter/UPSTREAM.md`.

## The daily pipeline (`fleet-update`)

The one thing that changes the fleet without a person: CronJob `fleet-update` in namespace `caretaker`,
`17 4 * * *`, `concurrencyPolicy: Forbid`, image `Dockerfile.fleet-update`, entry point
`scripts/fleet-update-job.sh`.

| stage | writes | commits as |
|---|---|---|
| 1. `caretaker-pins apply --update-lock --commit` | pins in each manifest + the lockfile | `fix(deps): bump …` |
| 2. `caretaker-pins sync --commit` | the locked commit of branch-tracking pins, and `flake.nix` inputs | `build(deps): …` |
| 3. `caretaker-toolchain apply --commit` | every compiler pin | `chore(toolchain): …` |
| 4. `caretakers-bump plan` → `apply` | version, changelog, tag **on the review branch** | `release(<pkg>): bump X → Y [caretakers-bump]` |
| 5. `scripts/fleet-release.sh` | **a tag on the default branch**, and nothing else | — |

Stages 1–4 land on one branch, `caretaker/fleet-update`, and the job opens (or leaves open) a pull
request for it. **No stage writes a default branch.** Stage 5 is the exception that makes the loop
close: once the bump is merged, the version on `main` is a version nobody has tagged, so the release
pass tags the commit `main` declares. Without it the bump is merged and never released, `caretakers-bump
plan` counts from a tag that does not exist, and every dependent is left pinning a `rev`.

Two environment lists decide the scope:

* `FLEET_REPOS` — repositories the bot proposes pull requests against.
* `FLEET_RELEASE_REPOS` — repositories whose default branch should carry a tag. Tagging writes only the
  tag, so this can be the whole fleet.

Documentation: [`git-pins.md`](git-pins.md) (pins + bump), [`tag-ladder-2026-12.md`](tag-ladder-2026-12.md) (the 2026-12 ladder's evidence table), [`toolchain.md`](toolchain.md) (stage 3).

### The same release, without the box

Public repositories run `release-on-main.yml` instead: on push to `main`, `caretakers-bump plan` →
`apply --auto-push` → start `release.yml` for the new tag. Private repositories cannot use it — hosted
Actions is blocked for them org-wide — which is why the box carries the same logic as stages 4–5.

## Verification gates

`caretakerctl verify --profile <name>` runs mechanical gates; a gate that cannot establish its answer is
**failed**, never skipped. The gates and their failure conditions are listed once, in
[`AGENTS.md`](../AGENTS.md#mechanical-gates-caretakerctl-verify-caretaker-verificationgates) — read that
table rather than a copy of it here. Profiles: `rust-fast`, `rust-standard`, `rust-release` (opt-in),
`build-box`, `review-loop`, `security-audit`.

[`docs/practices/security-audit.md`](practices/security-audit.md) is the practice for running the
security audit; [`qa-checks.md`](qa-checks.md) is the QA checklist.

## Services

| service | page | what it is |
|---|---|---|
| `caretakerd` | [`architecture.md`](architecture.md), [`PLAN.md`](PLAN.md) | webhooks, merge candidates, the reconciliation loop |
| `caretakerd` runner git endpoint (`/git/v1`, off unless `CARETAKER_RUNNER_GIT_RESOLVE_URL` is set) | [`runner-git-endpoint.md`](runner-git-endpoint.md) | lease-authenticated git fetch and push for runners that hold no forge credential; Orca item 186 |
| `caretaker-reviewd` | [`CODE-REVIEW-SERVICE.md`](CODE-REVIEW-SERVICE.md) | isolated code and security review worker |
| `caretaker-dashboard` | [`PLAN.md`](PLAN.md) | axum pages over fleet inventory and dependencies |

## Scripts

| script | what | runs it |
|---|---|---|
| `fleet-update.sh` | stages 1–4 on one clone | `fleet-update-job.sh`, or a person |
| `fleet-release.sh` | stage 5: tag what the default branch declares | `fleet-update-job.sh`, or a person |
| `fleet-update-job.sh` | the CronJob entry point: clone, update, push the review branch, open the PR, release | the `fleet-update` CronJob |
| `release.sh` | cut this repository's release | a person, `release.yml` |
| `provision-build-box-sccache.sh` | wire the box to sccache | the box; see the sccache practice |
| `provision-build-box-blaze.sh` | install the pinned blaze release into `$TOOLS/bin`, sha256-checked, `--remove` to undo | the box, a developer machine; see the blaze practice |
| `check-features-map.sh` | fails when a binary, script or page is not named on this page | CI (`ci.yml`), a person |
| `check-full-suite.sh` | runs `cargo test --workspace` and fails when any class of test target (lib unit, bin unit, `tests/`, doctests) did not run | CI (`ci.yml`, once applied), a person |
| `check-ml-gate.sh` | runs caretaker-ml's tests in a workspace of the three crates it needs, because the root workspace cannot resolve on a hosted runner | CI (`ci.yml`), a person |
| `check-dep-sourcing.sh` | fail a manifest that depends on a path outside the repository (`DEP-1`) | CI, `caretakerctl verify` |
| `assert_evidence_jsonl_valid.sh` | validate the evidence stream | CI |
| `assert_policy_digest_stable.sh` | policy digests are unchanged | CI |
| `check-qa-migration.sh`, `qa-migration-smoke.sql` | the QA store migration | CI |
| `audit-fleet-basis.sh` | read-only fleet audit over the GitHub API: every repo of webfold-ai and Tasmanian-Cloud at its default branch — tags, lock tracked, first-party pin lines by crate and kind, retired-org URLs | a person, the release lane (its table is filed on the Operately task) |
| `test-fleet-update.sh`, `test-fleet-update-job.sh`, `test-fleet-release.sh` | end-to-end checks of the pipeline on throwaway repositories | a person, CI |

## Pages

[`architecture.md`](architecture.md) is the model to read first. Then:

| page | read it when |
|---|---|
| [`runner-git-endpoint.md`](runner-git-endpoint.md) | a runner must fetch or push git without a forge credential: the lease, the per-run ref namespace, the boundaries |
| [`entireio-feature-map.md`](entireio-feature-map.md) | comparing caretaker with Entire (a Git forge for agent and human collaboration): their components, our home for each, the gaps |
| [`research-product-publication-process.md`](research-product-publication-process.md) | publishing a research claim: which WF-RD-001 controls are mechanical (the `ResearchClaims` gate) and which are review controls |
| `architecture.md` — Architecture | first, always |
| `capability-map.md` — Capability map | deciding what caretaker owns |
| `PLAN.md` — plan + state | the roadmap behind the code |
| `roadmap.md` — Roadmap | what is next |
| `git-pins.md` — pins and versioning | a pin is stale, or a version needs releasing |
| `tag-ladder-2026-12.md` — the 2026-12 tag ladder | a rung's gate counts or a refusal is questioned | 
| `RELEASE.md` — release policy and registry guard | configuring `.caretaker/release-targets.toml`, interpreting a registry refusal, or healing a registry ahead of git history |
| `toolchain.md` — toolchain consistency | a compiler pin disagrees with the graph |
| `plan-format.md` — Plan format | emitting or consuming a planner plan |
| `security-policy.md` — Security policy | merge authority, principals, the floor |
| `COMPLIANCE.md` — compliance evidence | what an auditor is shown |
| `ossf-scorecard.md` — OpenSSF Scorecard | fleet scorecard state |
| `qa-checks.md` — QA checks | before a release |
| `bindings-standard.md` | language bindings across the fleet |
| `CODE-REVIEW-SERVICE.md` — review agent | the review worker |
| `invokr.md` — Invokr scheduling | scheduling |
| `forgemark-integration.md` | the Entire integration |
| `rust-implementation-spec.md` — Rust Implementation Standard | **normative** — writing Rust here |
| `ml-architecture-standard.md` — ML Architecture Decision Standard | **normative** — any model work |
| `spbench-web-gui-spec.md`, `spbench-third-party-notices.md` | the bench GUI and its notices |
| `throw-apeiron-at-it.md` — the operating model | deciding how to solve a workload |
| `autofa-and-the-failure-bank.md` — AutoFA | the failure bank |
| `harness-policy.md` — harness policy by deployment (pointer) | the agent harness's owner floors as a caretaker policy artefact: where the design lives (telos) and what M1 adds here |
| `policy.md` — the harness policy artefact | the schema of `policy/harness-policy.toml`, the change path (`policy check | sign | apply | show | load`), the receipt, the digest chain, the read API, and the limits |

## Practices

The rules to read *before* the matching work, not after.

| page | read it when |
|---|---|
| `goldfish-review-loop.md` | reviewing a design or a diff |
| `testing-engine.md`, `testing-toolkit.md` | adding or running tests |
| `property-and-ui-testing.md` | planning Hegel property tests, Lean models and Bombadil UI runs as gates (a plan, not wired) |
| `security-audit.md` | running the security audit |

## Known gaps

Recorded rather than hidden, because each one is a place the map would otherwise lie.

* **`caretaker-drift` has no page.** It is documented only by `.github/workflows/drift.yml`.
* **`caretaker-pins` and `caretaker-toolchain` live in `caretaker-datasource`.** They are the two stages
  of the daily pipeline and nothing about that package's name says so. Moving them to their own packages
  is the fix; until then this page is the only place it is written down.
* **The release tag was promised in two places and produced by none** until `fleet-release.sh` (PR #46).
  A job whose header describes a step is not a substitute for the step.
* **The practices table in `AGENTS.md` listed seven of ten pages** before this page existed.
