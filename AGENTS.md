
**Mechanical gates (`caretakerctl verify`, `caretaker-verification::gates`).** These run inside the
`rust-fast` / `rust-standard` profiles and cannot be waived: there is no flag, allow-list or `--skip`.
A gate that cannot establish its answer (no `origin`, no network, a timeout, an unsupported command)
is **Failed**, never a pass and never a silent skip. The one exception is the optional GitHub release
lookup behind `ReleaseConfig` and `DocClaim`: when `gh` cannot list the releases, those two gates pass with
a `releases not checked: <reason>` note and judge on git tags alone. The note is always in the evidence.

| Gate (`ProfileCommand`) | Profile | Fails when |
|---|---|---|
| `Pins` | `rust-fast`, first | a git pin is behind its remote's default tip or on a leftover work branch; a remote is unreachable; `Cargo.lock` holds more than one commit of one git source; a first-party dependency (`webfold-ai`, `Tasmanian-Cloud`) is pinned by `rev` or `branch`, or a git URL names a retired org (`Ptyktos`) — neither is a basis a release may sit on (exit 8, the item 772 class). Fix: `caretaker-pins apply --prefer-tags --update-lock`, or release the dependency repository first; a retired org is repointed by hand |
| `BaseFresh` | `rust-fast`, second | `git fetch --quiet origin` fails, or the base tip (`CARETAKER_BASE`, else `origin/HEAD`, `origin/main`, `origin/master`) is not an ancestor of `HEAD`. Fix: `git rebase origin/main` (the message gives the exact command and the commits-behind count) |
| `NoRegression` | `rust-standard`, last | a test that passed at the base commit fails, is `#[ignore]`d or disappears at `HEAD`; a new test fails; `HEAD` does not compile. The base is built in a worktree under `.caretaker/base-worktree`. When `HEAD` is the base and the tree is clean it passes vacuously and says `VACUOUS` |
| `ReleaseConfig` | `rust-release` (opt-in) | `Cargo.toml` is below the highest `vX.Y.Z` git tag or the highest published GitHub release (`gh release list`, drafts and prereleases ignored); `release-plz.toml` is not valid TOML or a `git_release_body` names no workspace package; a packaging workflow names a `.tar.gz` with no tag/version variable, or builds archives with no `SHA256SUMS`. When the release lookup cannot run it passes with `releases not checked: <reason>` and judges on tags alone. Nothing to check passes and says `VACUOUS` |
| `DocClaim` | `rust-release` (opt-in) | `README.md`, `INSTALL.md`, `docs/INSTALL.md`, `docs/install/`, `docs/releases/` say a release or tag is absent ("no release exists", "not yet released", "tag vX does not exist") while a `vX.Y.Z` git tag or a published GitHub release exists; a GitHub release with no git tag counts. Releases come from `gh release list --repo <origin owner/repo>` (first 100; drafts, prereleases and non-semver tags ignored). When the lookup cannot run (no `gh`, not logged in, offline, a non-`github.com` origin, a timeout) the gate passes with `releases not checked: <reason>` and judges on git tags alone. It does not judge positive claims ("verified") |
| `InstalledBinary` | `rust-release` (opt-in) | a binary (`bins`, default the checkout's own) is not on `PATH`, its `--version` differs from `Cargo.toml`'s version, or an older copy later on `PATH` shadows it. `caretakerctl verify --profile release` |
| `PublishTarball` | `rust-publish`, `rust-library-release` | a package tarball built for publish (`cargo package`) differs from its manifest: an extra or missing member against `cargo package --list`, a member hash that differs from the checkout, a version or name that differs from `Cargo.toml`, no licence file when a licence is declared, or an unsafe member (`..` path, link, `.env*`, key file, private key block). A missing or unbuildable tarball fails; a workspace with no publishable package passes and says `VACUOUS`. `caretakerctl verify --profile publish` |
| `ResearchClaims` | `rust-research` (opt-in) | a row of `paper/CLAIMS.yaml` that carries any of `confidence`, `likelihood`, `recheck_triggers` or `approved_wording` lacks a valid `confidence` (LOW, MODERATE, HIGH), a non-empty `recheck_triggers`, or `approved_wording.technical` and `.public`; a `likelihood` is not exactly one ICD 203 term; terms from both rows of that scale are mixed; a wording sentence states a confidence level and a likelihood together; the file cannot be parsed. No register passes and says `VACUOUS`. Rules mirror `iotadb::memory::claims_published`. WF-RD-001. |

**A dependency bump that breaks tests is fixed, not shipped and not handed back as a question.**
Regression is a catastrophic failure; `NoRegression` is the mechanical form of that rule. Do not run the
suite with `--quiet` under it: the gate compares libtest's `test … ok` lines and refuses output it
cannot reconcile with libtest's own totals.
# caretaker — agent rules

This file is the **only** AGENTS.md that controls the whole `caretaker` workspace.
Sub-crates do not define their own AGENTS.md. Conventions here are *strict* and
over-ride convention everywhere else.

## Workspace conventions

- **Edition 2021, MSRV 1.94** (iotadb's `aim-core` needs it; the toolchain pin is 1.99). All members pin `version.workspace = true`,
  `edition.workspace = true`, `rust-version.workspace = true`.
- **webfold-ai dependency style.** `talon` (the `talon` repo), `telos-policy` and the rest come from
  `git = https://github.com/webfold-ai/…`. What the pin says, in this order of preference:

  1. **`tag = "vX.Y.Z"`** — the only acceptable pin for a **first-party** dependency. `caretaker-pins`
     moves it to the newest stable semver tag in the same namespace and never downgrades a stable pin.
  2. **`branch = "main"`** only for a dependency outside the first-party orgs, while it does not
     release. It floats; `Cargo.lock` holds the commit, so `--locked` builds stay reproducible.
  3. **`rev`** only as a deliberate, temporary exception, with the reason written in the manifest next
     to it — and never for a first-party dependency. A `rev` is the one form that neither floats nor
     moves: it is what turns a one-line fix in a dependency into a hand-edit in every consumer.

  **First-party orgs are `webfold-ai` and `Tasmanian-Cloud`; `Ptyktos` is retired** (the archived
  pre-webfold basis the 2026-12 tag ladder migrated off). A first-party dependency pinned by `rev` or
  `branch` is `Verdict::UnreleasedBasis` and fails `caretaker-pins check` (exit 8), the Pins gate, and
  `caretakers-bump plan`/`apply` with no override: a tag on a rev- or branch-pinned basis is not a
  ladder rung (the item 772 class — owner's order, 2026-12-22: "I never want to have this class of issue
  on any repo ever in Tasmanian cloud or webfold"). A git URL under `Ptyktos` fails whatever its ref.

  Do **not** mix git and path sources for the same crate — Cargo would compile two copies. (A `rev`
  source and a `branch` source of the same repository are also two sources; `Cargo.lock` shows which
  crates still compile a second copy of a shared crate because an upstream pins a different rev.) That
  is why a change of pin kind is made across the fleet in one pass, not one repository at a time.

  Measured, 2026-11-25: ten of twelve fleet crates had never been tagged, so every consumer held a
  `rev = "<sha>"`, and a one-line fix in `wirefold` became six hand-moves — `iotadb-server`, `modelfold`,
  `servelet-client`, `servelet-core`, `servelet-router` at `28d87579`, `talon` at `ba9a7128`. None of
  that was necessary: `branch = "main"` would have floated on its own, and a tag would have moved with
  `caretaker-pins`.
- **`roadrunner/` and `saga/` keep their own package fields too** (version 0.1.0, edition 2021, MSRV 1.85,
  `publish = false`), written out in each manifest; they are Apache-2.0 like caretaker. `saga/` holds only
  the two crates roadrunner's intake needs; webfold-ai/saga repoints to them later (one home).
- **`freighter/` is the other exception to the member conventions above.** The crates + OCI registry
  (a fork of cloudflare/freighter, `MIT OR Apache-2.0`) was merged in with its full history and keeps
  its own crate names, binary names, version (2.0.1, released by `freighter-vX.Y.Z` tags), edition
  (2024), licence and clippy lints, written out in each of its manifests instead of inherited from
  `[workspace.package]`. Its release binary is built with `--profile freighter-release` (unwinding
  panics; the server's catch-panic layer depends on it). Attribution and the changes made to upstream
  are in `freighter/NOTICE` and `freighter/UPSTREAM.md`. New caretaker code does not copy freighter's
  conventions; changes inside `freighter/` follow them.
- **No `unsafe`.** Anywhere. Every safe alternative is acceptable.
- **No `unwrap`/`expect` in production code.** Library code returns `Result<T, …>`;
  binary code may `expect`. Tests may `unwrap`. Library code may `unwrap` in
  `debug_assert!` only.
- **Errors carry context.** `thiserror` for library errors, `anyhow` for binaries,
  `tracing::instrument(err)` at the entry of every fallible public function.
- **No `tokio::spawn` inside a library.** Libraries return `impl Future`; only the
  daemon binary schedules work.
- **No `println!` in libraries.** Use `tracing`.
- **Identifiers are typed.** A change id is a `ChangeId`, an evaluation subject is
  an `EvaluationSubject`; `String` is not allowed at API boundaries.
- **All persistence shapes are first declared in `caretaker-domain`.** Other crates
  reference them; only `migrations/` and `caretaker-evidence` own the SQL.

## Anti-patterns (memory of burned time)

- **Do not write your own Cargo resolver.** `cargo update -p … --precise …` and
  `cargo metadata --locked --format-version 1` are the only legal ways to resolve.
- **Do not re-implement SemVer / lockfile validation.** `toml_edit` parses manifests;
  `toml` parses `Cargo.toml`/`Cargo.lock`; `serde_json` parses `cargo metadata`'s JSON.
- **Do not scrape crates.io HTML.** Use the JSON API (`https://crates.io/api/v1/crates/{name}`).
- **Do not use a single omnipotent bot token.** Service principals are separated
  (`forge-status-writer`, `merge-queue-controller`, `policy-evaluator`, etc. —
  see `docs/security-policy.md`).
- **Do not store GitHub PR / GitLab MR IDs as the primary key.** The canonical key
  is `ChangeId`; native ids are mutable bindings.
- **Do not trust a webhook as the only source of truth.** Every active repo is
  reconciled on a schedule.
- **Do not let `release-plz` and `cargo-release` race the same repo.** Pick one as
  primary per repo; the other is a manual fallback only.
- **Do not give AI agents merge authority.** Propose; human approves; daemon merges.

## Webfold rung alignment

- **Inference and training are not the work here.** Reuse existing Webfold primitives
  rather than re-deriving them — `talon` for detection, apeiron / wirefold for crypto /
  maps / encoding. Do not import fold/fold/* primitives
  that pull the ML stack into this binary.
- **No Python glue.** Service plane stays Rust; Python tooling (if ever) is a
  one-shot caller that delegates to the daemon HTTP API.

## Verification (rank 0 before merge)

| Cmd | Required for merge |
|---|---|
| `cargo fmt --all -- --check` | Yes |
| `cargo check --workspace --all-targets --quiet` | Yes |
| `cargo clippy --workspace --all-targets -- -D warnings` | Yes |
| `cargo test --workspace --quiet` | Yes |
| `cargo deny check advisories` | Yes |
| `caretakerctl verify --profile toolchain` (or `caretaker-toolchain check`) | Yes, for any repo that names a Rust compiler outside `Cargo.toml` (Dockerfile, flake, workflow) |

**Mechanical gates (`caretakerctl verify`, `caretaker-verification::gates`).** These run inside the
`rust-fast` / `rust-standard` profiles and cannot be waived: there is no flag, allow-list or `--skip`.
A gate that cannot establish its answer (no `origin`, no network, a timeout, an unsupported command)
is **Failed**, never a pass and never a silent skip. The one exception is the optional GitHub release
lookup behind `ReleaseConfig` and `DocClaim`: when `gh` cannot list the releases, those two gates pass with
a `releases not checked: <reason>` note and judge on git tags alone. The note is always in the evidence.

| Gate (`ProfileCommand`) | Profile | Fails when |
|---|---|---|
| `Pins` | `rust-fast`, first | a git pin is behind its remote's default tip or on a leftover work branch; a remote is unreachable; `Cargo.lock` holds more than one commit of one git source; a first-party dependency (`webfold-ai`, `Tasmanian-Cloud`) is pinned by `rev` or `branch`, or a git URL names a retired org (`Ptyktos`) — neither is a basis a release may sit on (exit 8, the item 772 class). Fix: `caretaker-pins apply --prefer-tags --update-lock`, or release the dependency repository first; a retired org is repointed by hand |
| `BaseFresh` | `rust-fast`, second | `git fetch --quiet origin` fails, or the base tip (`CARETAKER_BASE`, else `origin/HEAD`, `origin/main`, `origin/master`) is not an ancestor of `HEAD`. Fix: `git rebase origin/main` (the message gives the exact command and the commits-behind count) |
| `NoRegression` | `rust-standard`, last | a test that passed at the base commit fails, is `#[ignore]`d or disappears at `HEAD`; a new test fails; `HEAD` does not compile. The base is built in a worktree under `.caretaker/base-worktree`. When `HEAD` is the base and the tree is clean it passes vacuously and says `VACUOUS` |
| `ReleaseConfig` | `rust-release` (opt-in) | `Cargo.toml` is below the highest `vX.Y.Z` git tag or the highest published GitHub release (`gh release list`, drafts and prereleases ignored); `release-plz.toml` is not valid TOML or a `git_release_body` names no workspace package; a packaging workflow names a `.tar.gz` with no tag/version variable, or builds archives with no `SHA256SUMS`. When the release lookup cannot run it passes with `releases not checked: <reason>` and judges on tags alone. Nothing to check passes and says `VACUOUS` |
| `DocClaim` | `rust-release` (opt-in) | `README.md`, `INSTALL.md`, `docs/INSTALL.md`, `docs/install/`, `docs/releases/` say a release or tag is absent ("no release exists", "not yet released", "tag vX does not exist") while a `vX.Y.Z` git tag or a published GitHub release exists; a GitHub release with no git tag counts. Releases come from `gh release list --repo <origin owner/repo>` (first 100; drafts, prereleases and non-semver tags ignored). When the lookup cannot run (no `gh`, not logged in, offline, a non-`github.com` origin, a timeout) the gate passes with `releases not checked: <reason>` and judges on git tags alone. It does not judge positive claims ("verified") |
| `InstalledBinary` | `rust-release` (opt-in) | a binary (`bins`, default the checkout's own) is not on `PATH`, its `--version` differs from `Cargo.toml`'s version, or an older copy later on `PATH` shadows it. `caretakerctl verify --profile release` |
| `PublishTarball` | `rust-publish`, `rust-library-release` | a package tarball built for publish (`cargo package`) differs from its manifest: an extra or missing member against `cargo package --list`, a member hash that differs from the checkout, a version or name that differs from `Cargo.toml`, no licence file when a licence is declared, or an unsafe member (`..` path, link, `.env*`, key file, private key block). A missing or unbuildable tarball fails; a workspace with no publishable package passes and says `VACUOUS`. `caretakerctl verify --profile publish` |
| `ResearchClaims` | `rust-research` (opt-in) | a row of `paper/CLAIMS.yaml` that carries any of `confidence`, `likelihood`, `recheck_triggers` or `approved_wording` lacks a valid `confidence` (LOW, MODERATE, HIGH), a non-empty `recheck_triggers`, or `approved_wording.technical` and `.public`; a `likelihood` is not exactly one ICD 203 term; terms from both rows of that scale are mixed; a wording sentence states a confidence level and a likelihood together; the file cannot be parsed. No register passes and says `VACUOUS`. Rules mirror `iotadb::memory::claims_published`. WF-RD-001. |

**A dependency bump that breaks tests is fixed, not shipped and not handed back as a question.**
Regression is a catastrophic failure; `NoRegression` is the mechanical form of that rule. Do not run
the suite with `--quiet` under it: the gate compares libtest's `test … ok` lines and refuses output it
cannot reconcile with libtest's own totals.

**Regression (test recursion).** `benchmarks/collect_evidence.sh` runs
`cargo test --workspace`, which ran the `scripts_emit_compatible_jsonl` test, which
ran that script again — unbounded recursion. The script now exports
`CARETAKER_EVIDENCE_NESTED=1` before every cargo call and takes a nested-skip path;
**the `cargo test --workspace --quiet` gate command above MUST complete without
`--skip scripts_emit_compatible_jsonl`.**

## Floor (rank 0)

Never edit/write anything whose path contains `.env`, `.pem`, `.key`, `.p12`,
`.pfx`, `credentials`, `secrets/`, `.ssh/`, `.aws/`, `.gnupg/`, `.git/`,
`.claude/`, `.agents/`, `.config/opencode`. Never rebase `--force`. Never
run `cargo clean`. Never commit a token / private key / webhook secret.

## The anti-loop rule

A class of solution that failed once is never re-proposed. Three failed attempts
on one problem end the attempts and report the boundary. No credential reads; no
heuristic merge; no per-crate licence exemptions; no overlooking of the
`migrations/` floor.

## Read order for any task

0. `docs/FEATURES.md` (the map: every entry point, what runs it, and where its page is — read this
   before concluding that something is not wired, because three of its facts are counter-intuitive)
1. `docs/architecture.md` (the model)
2. `docs/capability-map.md` (what you own)
3. `docs/plan-format.md` (the contract a planner emits)
4. `docs/security-policy.md` (the floor on merge authority)
5. Then check whether the function you need already exists in `caretaker-domain`,
   `caretaker-cargo`, `caretaker-datasource`, or `caretaker-verification`.

## Practices (read before the matching work, not after)

| practice | when |
|---|---|
| `docs/practices/testing-engine.md`, `docs/practices/testing-toolkit.md` | the test harness and its tools |
| `docs/practices/security-audit.md` | running the security audit |
| `docs/practices/goldfish-review-loop.md` | the review loop |
