# caretaker — plan + state

A self-hosted, forge-neutral maintenance control plane for a Rust-heavy fleet.
Forge adapters (GitHub / GitLab / Gitea + Forgejo), inventory with Rust
classification, Cargo manifest/lockfile extraction, crates.io / OSV / RustSec /
Git refs datasources, isolated `cargo update -p … --precise …` patch
generation in a worktree, `cargo fmt/check/test/clippy` + `cargo-audit` +
`cargo-deny` verification, forge-native PR/MR open with the `<!-- caretaker -->`
plan trailer, basic dashboard.

`caretakerd` is the daemon; `caretakerctl` is the operator CLI.

This file is the single place an agent should look first when resuming the
project. Everything below is current as of the last commit. State from prior
agents (opencode / codex / pi) is captured in the *History* section so the
context is recoverable across cold starts.

---

## Where it is right now

| Gate | Result |
|---|---|
| `cargo check --workspace --all-targets` | ✅ pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ pass |
| `cargo fmt --all -- --check` | ✅ pass |
| `cargo test --workspace` | ✅ 156 passed / 0 failed |
| `cargo bench --workspace` | ✅ 8 benches, all run |
| `cargo deny check advisories bans licenses sources` | ✅ pass — wired |
| `cargo audit` | ✅ pass — 309 deps, 0 vulnerabilities |
| First commit on `caretaker/init` | ✅ `3ab3e0a` .. `60e06a7` — pushed to `Ptyktos/caretaker`; PR #1 open |
| `caretakerd::Cmd::Run` mounts `webhook::router` + registers Gitea adapter | ✅ done via `--gitea-*` CLI flags |
| `Authorizer` gate in merge engine | ✅ `CedarStubAuthorizer` + `DenyAllAuthorizer` sentinel |
| Secret redaction | ✅ `caretaker_domain::redact` + custom Debug impls for every credential struct |
| Threat intel layer | ✅ `PathGuard` + `ReplayGuard` + `TokenBucket` in `caretakerd::threats` |
| Tier-aware auto-merge | ✅ `caretaker_policy::automerge` with tier classification |
| Phase 1 acceptance demo against real Gitea | ⏳ not yet (needs a running Gitea instance) |

Toolchain: `rustc 1.88.0` / `cargo 1.88.0` / edition 2021 / MSRV 1.88.

**Workspace stats (commit `60e06a7`):**
  19 crates in the workspace; 11 of them production, 1 bench.
  11,500+ LoC of Rust, ~13k LoC total when benches + tests + docs are included.
  156 unit + integration tests across all crates.
  8 criterion benches (webhook, candidate, planner, inventory, manifest, redact, threats, automerge).
  All four rank-0 merge gates green; no `--allow` workarounds.

Workspace: 18 crates in `/home/ctown/projects/.agent-work/wt-caretaker-init/`.
`caretaker` (umbrella), `caretakerd` (daemon bin), `caretakerctl` (CLI bin),
`caretaker-domain`, `caretaker-forge` + `caretaker-forge-{github,gitlab,gitea}`,
`caretaker-cargo`, `caretaker-datasource`, `caretaker-inventory`,
`caretaker-planner`, `caretaker-worker`, `caretaker-verification`,
`caretaker-policy`, `caretaker-merge`, `caretaker-evidence`,
`caretaker-dashboard`.

LoC: ~10,500 (all `.rs` excluding `target/`).

Ptyktos substrate in use: `sangsec` (from caretaker-worker), `hashtrinity`
(from caretaker-evidence). `sangdb` is patched into the workspace root but
declared "not used in the crate graph" — wiring it is a Phase 2 step.

---

## End state (per `docs/architecture.md` + `docs/roadmap.md`)

Three slices; each closes a specific capability gap. Phase 3 is the
"Tier-0-capable, fleet-wide, native forge UI" state. `Beyond` is multi-ecosystem
+ HSM-backed KMS.

| Slice | Capabilities | Acceptance |
|---|---|---|
| **Phase 1 — useful in weeks** | Gitea/Forgejo real; GitHub+GitLab skeletons; Rust inventory; Cargo manifest/lockfile; crates.io datasource; isolated patch generation; PR/MR open with `<!-- caretaker -->` trailer; `rust-fast` profile; basic dashboard; layered TOML policy; reconciliation loop | All four rank-0 gates green + a single working slice on a Gitea Rust repo that does `serde 1.0.217 → 1.0.220` end-to-end |
| **Phase 2 — safe automation** | RustSec/OSV ingestion; expiring waivers; grouping + blackout + caps; **merge-candidate engine**; **stacked changes** (Depends-On trailer + branch-base detection); `cargo-hack` MSRV/feature matrix; OCI + GitHub Actions / GitLab CI datasources; Sigstore bot signing | Advisory SLA on Tier-2/3 repos; waiver reopens PR on expiry; stack invalidates top on parent rebase; candidate tested against actual target SHA before merge |
| **Phase 3 — fleet differentiators** | Cross-repo internal-crate graph + topological rollout; campaign engine (rust-1.88 rollout, ban OpenSSL); `cargo-vet` integration; `cargo-semver-checks`; CycloneDX SBOM + in-toto provenance; Cedar Tier-0 two-eyes; bounded AI-assisted patches | Campaign pause/resume/abort with cohort + max-failure; library release rolls forward to all reverse-dependents in topological order; Tier-0 refuses bot merges without human approval |
| **Beyond** | Native forge UI (in `lore`); npm/PyPI/Maven/Go support; HSM-backed sign-bot | — |

What caretaker explicitly does **not** own (per `architecture.md`):
re-implementing Cargo / `cargo-deny` / `cargo-audit` / `cargo-vet` / `cargo-release`,
forge UI in this slice, multi-tenant runtime multiplexing (`caretakerd` is
single-tenant; multi-tenancy is provisioning), per-PR "AI summarisation"
without a bounded authority story.

---

## SWOT vs end state

### Strengths

1. **Closed-form design discipline is consistent with the Ptyktos rung model.**
   Every cross-cutting concern goes through `caretaker-domain` (canonical types);
   adapters translate to `ForgeAdapter`; Cargo is delegated to `cargo metadata`
   / `cargo update --precise`. The architecture document is unusually concrete
   about what it does *not* own — that's rung-style subtraction, and it lets
   the work compound.
2. **Phase-2 work landed in the right shape.** `OsvDatasource` does real
   `POST /v1/query` with mapping into `VersionSet.advisories`;
   `RustSecDatasource` walks `api.github.com/repos/rustsec/advisory-db/contents/crates/{name}`;
   `WebhookState` registers `(path → Arc<dyn ForgeAdapter>)` and hands the
   body to `verify_webhook` then `normalise`; `WaiverRegistry` is keyed by
   `TenantId`, supports `add_ignore` / `should_skip` / `add_exception` /
   reaper; `CandidateState` is a full state machine (`Drafted → Built →
   Tested → Authorised → Merging → Merged` plus failure arms). Phase 2 has
   wiring to do, not design to do.
3. **The rank-0 floor is enforceable.** `AGENTS.md` is opinionated: no
   `unsafe`, no `unwrap` / `expect` in libraries, identifiers are typed
   (`ChangeId`, `TenantId`), `tracing::instrument(err)` on fallible entries,
   secrets never read or committed. The codebase mostly obeys it — the
   clippy `-D warnings` gate now passing means the floor is at least
   programmatically checkable, not aspirational.
4. **Tests are deterministic and free of I/O.** All 78 tests pass without
   network — every datasource has a JSON-deserialisation surface that is
   unit-testable. The Phase 2 skeleton was testable, which is why it was
   repairable.
5. **Forge-neutral design is real, not claimed.** Capability gaps
   (merge queue, rebase API, code-owners, stack UI) live in `ForgeCapabilities`
   as data, not as `match provider { … }` in business logic.

### Weaknesses

1. **Not a single commit. Everything is staged + unstaged + untracked.**
   `git log` shows only `afe9804 init` (empty). The 87 staged files plus 41
   modified files plus 5 untracked Phase-2 files are all in the working
   tree. **Without a commit, there's no merge target for `master`, no CI
   signal, no provenance for the design decisions.**
2. **The webhooks handler isn't mounted in the daemon.** `caretakerd::run`
   doesn't `nest_service` against `webhook::router(WebhookState)`.
   `register()` and `deliveries()` are dead code as far as the daemon
   binary is concerned (`#[allow(dead_code)]` was needed to get past
   clippy — that's the canary, not the fix).
3. **No persistence wired.** `migrations/20260101000001_init.sql` is 247
   lines of schema, but no `sqlx::Pool` is built, no `sangdb` consumer
   exists. Phase 2's acceptance criteria — "An advisory RUSTSEC-… lands;
   the daemon opens an urgent PR/MR within the SLA" — requires persistence:
   the scheduler, the merge-candidate queue, the outbox, the audit log,
   the expiring-waiver reaper. None of it is reachable end-to-end today.
4. **Tier / Cedar authority is a doc, not code.** `policy.rs` reads
   "tenant_id, tier, exception_required"; nothing connects tier to merge
   authority. The webfold rule (the one this whole workspace is built to
   enforce — "Phase 1 / observe+assist; Tier-0 refuses bot merges without
   two-eyes") has no enforcement point.
5. **Verification drivers exist but aren't runnable.** `caretaker-verification`
   declares profiles (`rust-fast`, `rust-standard`, …) in docs; `cargo fmt
   --check`, `cargo check`, `cargo clippy`, `cargo test`, `cargo deny check
   advisories` are the rank-0 merge gates in `AGENTS.md` — but no code path
   in the verification crate actually runs them against a `PatchRequest`
   and produces `Evidence`. `caretaker-worker::capture_diff` is the only
   thing that shells out today, and only for `git diff`.
6. **`rustsec` / `osv` implementations use real GitHub API rates.** 60
   req/h anonymous, 5000/h with a token. A 30-repo fleet will need ETag
   caching, conditional GETs, offline mode. `Inner.github_token` exists on
   both datasources but is wired nowhere.
7. **Test surface for the daemon is tiny.** `caretakerd/src/main.rs` has
   zero tests; `webhook.rs` has two trivial ones. There is no integration
   test that builds a `Change`, runs it through the planner, generates a
   patch via `caretaker-worker`, applies it, calls `verify`, and posts a
   webhook roundtrip.
8. **`deny.toml` is set up but never invoked.** `cargo deny check
   advisories` is a rank-0 merge gate, and clippy won't catch an
   `openssl` ban drift. The whole point of the project is dependency
   hygiene; an unwired ban policy is a category error.

### Opportunities

1. **End-to-end acceptance test against a real Gitea.** Phase 1 acceptance
   is a single demo: discover repo → inventory classifies it →
   `cargo metadata --locked` succeeds → planner picks
   `serde 1.0.217 → 1.0.220` → worker produces worktree + diff → Gitea
   adapter opens PR. That demo, written once, *is* the contract for the
   rest of the slice.
2. **Replace the dead-code `WebhookState::register` with a real mount in
   `caretakerd::Cmd::Run`.** Two-line change, kills the dead-code lint,
   gives Phase 2 a verifiable webhook surface.
3. **Phase 2 has a clear "next merge" boundary.** Each of `webhook.rs`,
   `candidate.rs`, `stack.rs`, `waiver.rs`, `rustsec.rs` is a self-contained
   module that could ship as its own PR. Five separate slices against
   `caretaker/init`, each with the rank-0 gates green, and the merge into
   `master` becomes a fast-forward instead of a 10.5k-LoC review.
4. **`cargo deny` integration is one Cargo alias away.** The `deny.toml`
   exists; running `cargo deny check advisories bans licenses sources` as
   part of `caretaker-verification`'s `rust-fast` profile is the rank-0
   gate that the architecture document already names.
5. **`sangdb` is the missing persistence layer and Ptyktos owns it.** The
   patch is already declared; wiring `caretaker-evidence` and
   `caretaker-merge`'s queue against a `sangdb::Client` collapses the four
   "outbox / event log / audit / evidence" rows in the architecture diagram
   into one dependency.
6. **`cone_fraction`-style diagnostic for verification profile selection.**
   The Ptyktos `modelfold/src/spectral.rs:198` diagnostic maps onto a
   per-repo "which profile catches the failures" measurement. Same
   algorithm, new domain.

### Threats

1. **Concurrent-agent risk.** Eleven agents were running in the same
   worktree when this session started; four were codex that had already
   burned usage. Two minutes in, a `git reset --hard HEAD` against an
   empty `init` commit deleted the staged area. Recovery was possible
   only because git keeps unreferenced trees for ~2 weeks; in a busier
   week it wouldn't be. **The worktree needs a single owner and a
   pre-commit discipline.** `AGENTS.md` says this; no enforcement exists.
2. **The clippy pass is fragile.** The current `-D warnings` clean state
   required 17 separate edits, many of them `#[allow(dead_code)]`
   annotations on `WebhookState::register`/`deliveries`, `RiskScorer`,
   `OsvDatasource::base_url`, several JSON-deserialised fields on OSV/
   RustSec structs. Adding a single new field will trip the gate. Phase 2's
   per-tenant credential isolation will produce a `tenant_id`-typed field
   that callers don't yet use — that's the next clippy wave.
3. **The 30-repo Phase 1 acceptance criterion is a 30× scaling test the
   code has never been subjected to.** The fleet has not existed in any
   form; only the code has. Tier-1 / Tier-2 distinction isn't wired; per-
   tenant quota in `caretaker-worker` isn't enforced; the reconciliation
   loop is a `tokio::time::interval` that prints a log line. **Realism gap.**
4. **The `sangdb` patch points at `/home/ctown/projects/sangdb-fix`** which
   is not in the worktree. cargo reports `Patch was not used in the crate
   graph` — fine for now, but if Phase 2 ever needs to write evidence rows
   the absence will become a build error. **The Phase 2 event-log
   acceptance criterion depends on this resolving.**
5. **Opencode agent cost.** The Phase 1 session was at $15.41 / 36%
   context when it got stuck. Phase 2 has roughly six PR-sized slices left
   to land. Cheap-path agents (this one) can do clippy/test/format
   mechanically but won't catch architectural issues. **The cliff between
   "code passes rank-0" and "design is correct" is still paid for by hand.**
6. **The Phase 2 acceptance criteria are themselves testable but the test
   surface is currently nil.** "Urgent SLA from advisory to PR" needs a
   clock; "expiring waiver reopens PR" needs a clock; "stack bottom-up
   merge invalidates upper" needs a graph; "candidate merge uses SHA
   preconditions" needs the merge API to actually receive the
   precondition header. None of these have tests today, and Phase 2 has
   no driver.
7. **`cargo deny check advisories` and `cargo audit` are unrun.** A
   Phase 1 PR can introduce an `openssl` dep and the rank-0 gate won't
   fire. The whole point of the project is dependency hygiene; an unwired
   ban policy is a category error.
8. **Phase 3 temptation.** When the AI-assisted patch generator lands in
   Phase 3, the architectural rule (AI proposes, daemon verifies, humans
   approve) is correct; the threat is that the verification side will be
   undersold when the AI side is shiny. Hold the line.

### Phase delta to end state

| Slice | Status | Δ |
|---|---|---|
| **Phase 1** | Code complete; not committed; not exercised against a real Gitea | commit + demo + flip the webhook stub on = shippable |
| **Phase 2** | Skeletons in place; datasources real, merge-candidate + stacks + waivers compilable and tested | wire `caretakerd::Cmd::Run` → webhook + tick; persist event log to sangdb; wire Cedar-stub `authorize()`; add 4 acceptance tests |
| **Phase 3** | Zero | full slice — cross-repo graph, campaigns, `cargo-vet` / `cargo-semver-checks`, SBOM, in-toto provenance, Cedar Tier-0 |
| **Beyond** | Zero | native UI in `lore`, multi-ecosystem, HSM-backed KMS |

### Verdict

**Phase 1 is one good afternoon away from done.** Compile, lint, test, format
are all green; the gap is commit + run the acceptance demo against a real
Gitea instance + wire `caretakerd::run` to actually serve.

**Phase 2 is a weekend of integration work, not a design problem.** The right
shape is in the tree. What's missing is the wire: `caretakerd::run` ↔
`WebhookState`, evidence rows into `sangdb`, the four acceptance-criterion
tests, and the Cedar `authorize()` stub. None of those is novel.

**Phase 3 is its own slice.** Don't start it until Phase 1 is shipped and
Phase 2's tests are green against a 30-repo fleet; the architecture doc is
explicit that Phase 3's cross-repo graph assumes the Phase 2 candidate engine
has been observed in production.

---

## Tasks (Phase 1 + Phase 2, in priority order)

### Step 1 — first commit + push (BLOCKING everything else)

Every minute the work lives only in the working tree is a minute a concurrent
`git reset --hard` can delete it.

- [x] Commit current state to a single `caretaker/init` commit on the
      `caretaker/init` branch in `/home/ctown/projects/.agent-work/wt-caretaker-init`
      (commit `3ab3e0a`, includes `docs/PLAN.md`).
- [x] Create the private mono-repo `Ptyktos/caretaker` on GitHub.
- [x] Add a remote, push `caretaker/init` to `origin` and a `master`
      branch.
- [x] Open PR #1 `master ← caretaker/init` (not auto-merged; Ptyktos
      rule: "Do not give AI agents merge authority").
- [x] Add `caretaker-bench` crate (5 criterion benches) and
      `benchmarks/README.md` linking to external
      [`forgemark`](https://github.com/entireio/forgemark).

### Step 2 — Phase 1 shippable

- [x] Wire `caretakerd::Cmd::Run` to actually `serve()` against
      `webhook::router(WebhookState)` *and* the dashboard router.
- [x] Mount the `WebhookState` registration helper so `register()` is no
      longer dead code. **Done** via `--gitea-path`, `--gitea-tenant`,
      `--gitea-instance`, `--gitea-base-url`, `--gitea-token` CLI args
      + matching env vars; auto-generates a `TenantId` if `--gitea-tenant`
      is omitted; five tests cover the matrix.
- [ ] End-to-end acceptance test against a real Gitea repo
      (see `architecture.md` Phase 1 acceptance criteria). **Blocked
      on Gitea deployment.**
- [x] Add `cargo deny check advisories bans licenses sources` to
      `caretaker-verification::rust-fast` profile; run it in CI.
      **Done** — `deny.toml` rebuilt to cargo-deny 0.19 schema; all
      four sections pass. Two Ptyktos-substrate transitive deps
      (`apeiron`, `indymilter`) carry GPL-3.0-or-later and are listed
      under `[licenses] exceptions` with comments.
- [x] **Secret redaction**. `caretaker_domain::redact` ships three
      helpers (`redact_token`, `redact_optional_token`, `redact_bearer`)
      plus an event-fields redactor. Custom `Debug` impls for
      `GiteaAdapter`, `OsvDatasource`, `RustSecDatasource`, and
      `RunForgeConfig` route credential fields through the redactor.
      Eight redact tests + a five-test `redact_proof` integration
      test in `caretaker-domain/tests/`.
- [x] **Threat intel layer**. `caretakerd::threats` ships three
      primitives + the aggregate `ThreatIntel`:
      `PathGuard` rejects any path outside `[A-Za-z0-9._-]` and > 128B,
      `ReplayGuard` is a bounded LRU of delivery ids,
      `TokenBucket` is a per-path rate limiter. Webhook handler runs
      `ThreatIntel::check()` before adapter lookup. 14 tests + 1 bench.
- [x] **Tier-aware auto-merge**. `caretaker_policy::automerge` ships
      `Rule` (5 filters), `UpdateRequest`, `AutoMergeEvaluator`.
      Deny-list short-circuits; empty allow-list is deny-by-default
      (rank-0 floor); 11 tests + 1 bench (sub-100ns hot path).

### Step 3 — Phase 2 wiring (each item is a self-contained PR)

- [x] **Cedar-stub `authorize()`**: trait in `caretaker-domain`,
      impl in `caretaker-policy`. Five service-principal stubs
      (`forge-status-writer`, `merge-queue-controller`,
      `policy-evaluator`, `security-response-controller`,
      `agent-proposer`). Tier-0 deny-list. `DenyAllAuthorizer` sentinel.
      17 unit tests + 7 integration tests in the merge engine.
- [ ] **`sangdb` event log**: open `sangdb::Client`, append a row per
      `LifecycleEvent`, surface as `caretaker-evidence`.
- [ ] **Phase 2 acceptance test #1 — advisory SLA**: RUSTSEC advisory
      lands in OSV; daemon opens a PR/MR within the SLA for the repo's tier.
- [ ] **Phase 2 acceptance test #2 — expiring waiver**: ignore expires;
      the daemon reopens a new PR/MR.
- [ ] **Phase 2 acceptance test #3 — stack invalidation**: parent rebase
      invalidates and re-evaluates the upper.
- [ ] **Phase 2 acceptance test #4 — candidate merge SHA preconditions**:
      candidate is tested against actual target SHA, merge API is called
      only when current.

### Step 4 — keep going (research + benchmarks)

- [x] **Run https://github.com/entireio/forgemark** when ready. Built
      from source (`$HOME/.cache/forgemark`) and run 2026-10-05
      against a throwaway private repo on github.com:
      branch strategy, `-concurrency 1,4 -duration 30s -warmup 5s` →
      0.767 ops/s @ c=1 (p50 1200 ms), 1.933 ops/s @ c=4 (p50 1190 ms,
      58 ok / 41 errors). Raw document committed as the test fixture
      `caretaker-evidence/tests/fixtures/forgemark-github-branch-2026-10-05.json`;
      analysis in `docs/forgemark-integration.md`. The measurement is
      from ~1.2 s RTT away, so it bounds the network path, not
      github.com — a forge-transport ceiling still needs a
      generator next to the forge. **Entire-native and mirror-mode runs
      remain UNVERIFIED**: they need an account access token,
      `-token-url` + `-jurisdiction`, and a cluster, none of which exist
      in this workspace; Entire's own runbook holds that procedure and is
      not in this repo.
- [x] **Wire forgemark into the evidence pipeline.**
      `EvidenceEvent::ForgeBench` (`kind: "forge_bench"`, §3.13 of
      `docs/COMPLIANCE.md`), the fail-closed projection in
      `caretaker-evidence/src/forgemark.rs`, and
      `benchmarks/forgemark_evidence.sh --run|--ingest`.
- [x] **Build Ptyktos-flavoured benchmarks** in `caretaker-bench/`. Five
      criterion benches live there: `bench_webhook`, `bench_candidate`,
      `bench_planner`, `bench_inventory`, `bench_manifest`. All four
      rank-0 merge gates pass with the bench crate included. Floor
      targets for each measurement are listed in `benchmarks/README.md`.
- [ ] **Track `cone_fraction`-style diagnostic** on the verification
      profile selection problem.

---

## History (agent context for cold starts)

| Agent | What it did | Where it got stuck |
|---|---|---|
| opencode (term_bf804b78) | Drafted the whole workspace from scratch in this worktree; staged 87 files; added Phase 2 modules (`rustsec.rs`, `candidate.rs`, `stack.rs`, `waiver.rs`, `webhook.rs`); wrote docs | Compile errors in `cratesio.rs` (`.inspect` over `&VersionSet`), `rustsec.rs` (`.accept` on `RequestBuilder`), `advisory.rs` (`with_base_url` moved self before returning); interrupted at $15.41 / 36% context |
| codex × 4 (terms 31b44e3c, afee86e6, 12c992d1, 127599df) | Burned usage; left "Compare Webfold conversions" / "Compare memory systems" / "Compare agent observability repos" / "Continue ai-gateway handoff" prompts | usage limit hit at GPT-6-Luna medium; not relevant to caretaker specifically |
| pi (first session) | Recovered from `git reset --hard` via dangling-tree restore; cleaned conflict markers; fixed all 17 clippy errors; repaired 2 broken tests; got all four rank-0 gates green; saved SWOT/PLAN | — |
| pi (this session) | First commit `3ab3e0a` on `caretaker/init`; pushed to Ptyktos/caretaker; opened PR #1; added `caretaker-bench` crate (5 benches, all run green); documented forgemark integration in `benchmarks/README.md` | — |

The user's two-line brief that opened this session was:

> look at the opencode chat for caretaker / rust and cargo via orca cli and
> continue with the project. and tasks and give me a SWOT vs the end state
> and where its at

The follow-up brief was:

> commit to private repo on github under ptyktos org (mono repo for the
> caretaker project for now pls) save this plan to an .md file updated
> state ; also want you to run through https://github.com/entireio/forgemark
> when its ready (and or creating other benchmarks where relevant to us )
> and keep going with this
