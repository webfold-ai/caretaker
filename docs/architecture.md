# Architecture

`caretaker` is a self-hosted, forge-neutral maintenance control plane for a
Rust-heavy fleet. Its purpose is to copy the **capability model** of Renovate
and Dependabot — not their CI coupling, not their UI assumptions — and to own
the operations that those products do well only for one forge at a time.

The design is split into **durable substrate** and **policy-driven operation**:

- The substrate is the change lifecycle engine, the forge abstraction, the
  evidence model, and the merge-candidate engine. It is forge-agnostic and
  Cargo-grounded. Whatever you build on top of it is policy and presentation.
- The operation is the planner, the inventory, the verification drivers, the
  automerge rules, and the campaign engine. They consume the substrate.

```text
                          ┌────────────────────────┐
                          │ GitHub / GitLab /       │
                          │ Gitea / Forgejo / etc.  │
                          └───────────┬────────────┘
                                      │
                       webhooks + polling reconciliation
                                      │
                                      ▼
                ┌───────────────────────────────────────┐
                │ caretaker-forge                       │
                │   ForgeAdapter trait                  │
                │   per-provider adapter crate          │
                │   native-event → canonical event      │
                └───────────────┬───────────────────────┘
                                │
                                ▼
       ┌────────────────────────────────────────────────────────┐
       │ caretakerd  (daemon binary)                            │
       │  ┌──────────────────────────────────────────────────┐  │
       │  │  Change Lifecycle Engine                         │  │
       │  │   state machine across 6 axes                    │  │
       │  │   (lifecycle / evaluation / review / queue /     │  │
       │  │    policy / stack)                               │  │
       │  └──────────────────────────────────────────────────┘  │
       │     ▲              ▲              ▲                    │
       │     │              │              │                    │
       │  caretaker-    caretaker-     caretaker-               │
       │  planner       verification   policy                  │
       │     ▲              ▲                                    │
       │     │              │                                    │
       │  caretaker-    caretaker-                                │
       │  inventory     cargo                                     │
       │     ▲              ▲                                    │
       │     │              │                                    │
       │  caretaker-forge  caretaker-worker (sandboxed worktree)│
       │                     │        ▲                          │
       │                     │        │ depends on               │
       │                     │   ┌────┴─────────────────┐        │
       │                     │   │ caretaker-datasource │       │
       │                     │   │  crates.io / RustSec  │       │
       │                     │   └──────────────────────┘       │
       │                     │                                  │
       │                     └──→ caretaker-verification       │
       │                          cargo fmt/check/test/clippy   │
       │                          cargo-audit / cargo-deny      │
       │                                                        │
       │  caretaker-merge    caretaker-evidence    caretaker-dashboard
       └────────────────────────────────────────────────────────┘
                                │
                                ▼
                ┌─────────────────────────┐
                │ Postgres + object store │
                │ SQLx migrations         │
                │ Cedar / OPA / CUE       │
                └─────────────────────────┘
```

## What a *change* is

The substrate model is built on a single canonical object — the `Change`. A
GitHub pull request, a GitLab merge request, and a Gitea/Forgejo pull request
are all **projections** of a `Change`; they are not the source of truth.

The serializable `Change` contract, shared identifiers and common lifecycle states
come from `workfold` in `webfold-ai/workorder-types`, pinned to the stable
`v0.2.0` tag. `caretaker-domain` re-exports them through its existing module paths.
Caretaker continues to own evaluation subjects, authorization, evidence emission,
policy enforcement and merge execution. Sharing a record or state enum grants no
permission to perform an action.

```rust
pub struct Change {
    pub id: ChangeId,
    pub tenant_id: TenantId,
    pub repository: RepositoryRef,
    pub provider: ProviderRef,
    pub native: NativeChangeRef,
    pub kind: ChangeKind,
    pub source: SourceRevision,
    pub target: TargetRevision,
    pub author: PrincipalRef,
    pub origin: ChangeOrigin,
    pub lifecycle: LifecycleState,
    pub merge: MergeState,
    pub policy: PolicyState,
    pub dependencies: Vec<ChangeDependency>,
    pub labels: BTreeSet<String>,
    pub metadata: ChangeMetadata,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub revision: u64,
}
```

The lifecycle is **six orthogonal state dimensions**, not a single
`open → merged` boolean:

| Dimension   | States |
|-------------|--------|
| Lifecycle   | `Draft` / `Open` / `Closed` / `Merged` / `Superseded` / `Reverted` |
| Evaluation  | `Pending` / `Running` / `Passed` / `Failed` / `Expired` / `Cancelled` |
| Review      | `NotRequired` / `Pending` / `Satisfied` / `ChangesRequested` / `Dismissed` |
| Queue       | `NotQueued` / `Blocked` / `Eligible` / `Queued` / `CandidateBuilding` / `CandidatePassed` / `MergeAuthorized` / `Merging` / `MergeFailed` |
| Policy      | `Pending` / `Allow` / `Warn` / `Deny` / `ExceptionRequired` / `ExceptionGranted` / `Expired` |
| Stack       | (graph of `ChangeDependency` edges: branch-base, semantic, build-order, …) |

A change becomes **ready** only when every relevant dimension holds its current
value for the exact `EvaluationSubject`:

```text
head SHA + base SHA + patch digest + policy digest + profile digest
```

This is the *evaluation subject* and it is the unit of invalidation. If any
field changes, all derived evidence is treated as stale.

## Why six dimensions

Real-world automation breaks when state is collapsed into a single boolean
("is it ready?"). Two commits ago the PR was approved, but the base branch
moved an hour later; the merge-candidate was tested against a SHA that no
longer exists. We are not going to make that mistake.

## Forge abstraction

A `ForgeAdapter` translates provider APIs into the canonical surface. Every
native event is normalised into a `LifecycleEvent`. Adapters never contain
business policy.

```rust
#[async_trait]
pub trait ForgeAdapter: Send + Sync {
    fn provider_kind(&self) -> ProviderKind;
    async fn verify_webhook(&self, headers: &HeaderMap, body: &[u8]) -> Result<VerifiedWebhook>;
    async fn normalize_event(&self, webhook: VerifiedWebhook) -> Result<Vec<LifecycleEvent>>;
    async fn get_repository(&self, repo: NativeRepositoryRef) -> Result<RepositorySnapshot>;
    async fn get_change(&self, change: NativeChangeRef) -> Result<NativeChangeSnapshot>;
    async fn list_changes(&self, repo: NativeRepositoryRef, filter: ChangeFilter) -> Result<Vec<NativeChangeSnapshot>>;
    async fn create_branch(&self, repo: NativeRepositoryRef, branch: &str, from_sha: GitSha) -> Result<BranchRef>;
    async fn create_change(&self, input: CreateNativeChange) -> Result<NativeChangeRef>;
    async fn update_change(&self, change: NativeChangeRef, patch: UpdateNativeChange) -> Result<()>;
    async fn get_reviews(&self, change: NativeChangeRef) -> Result<Vec<NativeReview>>;
    async fn get_checks(&self, change: NativeChangeRef) -> Result<Vec<NativeCheck>>;
    async fn publish_status(&self, target: CommitOrChange, status: NativeStatus) -> Result<()>;
    async fn comment(&self, change: NativeChangeRef, body: String) -> Result<NativeCommentRef>;
    async fn rebase(&self, change: NativeChangeRef) -> Result<RebaseOutcome>;
    async fn merge(&self, change: NativeChangeRef, request: MergeRequest) -> Result<MergeOutcome>;
}
```

Capability gaps (some forges have a merge queue, others don't; some support
rebase APIs, others don't) are exposed as a `ForgeCapabilities` struct and
*stored as data*, not as `if github { ... }` branches in the business logic.

| Desired feature            | Native provider has it           | Fallback |
|----------------------------|---------------------------------|----------|
| Required policy check      | ruleset / check requirement     | External status + protected branch rule; otherwise the controller refuses merge |
| Native merge queue         | provider queue available        | Synthetic merge candidate + serialised executor |
| Rebase API                 | provider can rebase             | Local rebase, force-push bot branch with explicit authority |
| Code-owner enforcement     | native CODEOWNERS / approval    | Parse ownership files and maintain external approval state |
| Stack UI                   | native stack support            | Change-graph API + trailer in PR/MR body |
| Auto-merge                 | native auto-merge               | Controller performs conditional merge after candidate success |
| Approval reset             | native stale-review support     | Invalidate locally; require fresh external approval |

## Cargo is the resolver of record

`caretaker-cargo` never invents dep resolution. It shells out to:

```bash
cargo metadata --locked --format-version 1          # graph + lockfile
cargo update -p <crate> --precise <version>         # targeted bump
cargo check --workspace --all-targets --all-features
cargo tree --workspace --edges normal,build,dev
cargo audit                                          # via cargo-audit
cargo deny check advisories bans licenses sources    # via cargo-deny
```

It owns:

- Reading / parsing `Cargo.toml` and `Cargo.lock` via `toml` and `toml_edit`.
- Producing a minimal-diff patch by editing the precise declaration + running
  `cargo update -p … --precise …` inside an isolated worktree.
- Validating the lockfile and capturing the diff.
- Classifying dependency roles (runtime / build / dev / proc-macro / …).

The work happens in `caretaker-worker`, in ephemeral Git worktrees spawned from
immutable base SHAs. Each step is captured as `Evidence` with the tool's version,
config digest, inputs, outputs, and exit code.

## Sandboxed patch generation

A worker process:

1. Receives an `EvaluationSubject` (repository, base SHA, patch id, policy digest,
   profile digest).
2. Creates an ephemeral worktree from the exact base SHA.
3. Applies the manifest edit; runs `cargo update -p … --precise …`.
4. Runs the assigned verification profile (`cargo fmt`, `cargo check`, …).
5. Captures the diff, the verification outputs, the new lockfile digest, and
   the resulting commit SHA.
6. Emits `PatchGenerated` into the event log.

If any step fails the worktree is discarded; the patch is a "what could have
been" decision in the planner, not until the daemon has observed a green
candidate.

## Verification profiles

A profile is a versioned TOML bundle of commands + their expected evidence
types. Built-in profiles:

| Profile              | Commands |
|----------------------|----------|
| `rust-fast`          | `cargo fmt --all -- --check`, `cargo check --workspace --all-targets --all-features`, `cargo deny check advisories bans licenses sources` |
| `rust-standard`      | `rust-fast` + `cargo clippy --workspace --all-targets --all-features -- -D warnings` + `cargo test --workspace --all-features` |
| `rust-library-release` | `rust-standard` + `cargo semver-checks check-release` + `cargo package --allow-dirty` |

Each command is wrapped by `caretaker-verification` so the daemon captures
exit code, stdout, stderr, timing, the **policy digest at evaluation time**, and
a SHA-256 digest of the rendered command + inputs. Evidence is normal — not
provider-check-shaped — so two forges can produce identical evaluation logs.

## Cargo as source of truth = which commands?

| Tool                       | Purpose                                                      | Where |
|----------------------------|--------------------------------------------------------------|-------|
| `cargo update --precise`   | targeted bump                                                | worker |
| `cargo metadata --locked`  | the graph + lockfile                                         | worker |
| `cargo fmt --check`        | formatting                                                   | verification |
| `cargo check`              | type-check                                                   | verification |
| `cargo clippy`             | lint                                                         | verification |
| `cargo test`               | unit + integration                                           | verification |
| `cargo audit`              | RustSec advisories                                           | verification |
| `cargo deny`               | advisories / bans / licences / sources                       | verification |
| `cargo tree`               | direct/transitive paths for explainability + dashboard       | planner / dashboard |
| `cargo semver-checks`      | library API compatibility (release time)                     | later phase |
| `cargo vet`                | audit coverage                                               | later phase |
| `cargo hack`               | MSRV + feature matrix                                        | later phase |
| `cargo-cyclonedx` / SPDX   | SBOM                                                         | later phase |

`cargo-autodd` is reserved for the agent/developer assist path, never the
resolver or fleet truth. `cargo-outdated` is informational only — never a
verdict.

## Datasources

| Datasource           | Read                              | Phase |
|----------------------|-----------------------------------|-------|
| crates.io (JSON API) | latest + all-time versions        | 1     |
| crates.io (sparse)   | index metadata                    | 1     |
| Git refs             | tags / SHAs / release notes       | 1     |
| GitHub Releases API  | release notes + digest            | 1     |
| Gitea/Forgejo API    | release notes + digest            | 1     |
| GitLab Releases API  | release notes + digest            | 1     |
| OSV.dev              | advisories (multi-ecosystem)      | 2     |
| RustSec              | advisories (Rust-specific)        | 2     |
| GitHub Advisories    | cross-ecosystem advisories        | 2     |
| OCI registry         | image digests + tags              | 2     |
| Private Cargo registry | configured per tenant/repo      | 2     |
| CISA KEV             | known-exploited                   | 2 (for Tier-0 / Tier-1 only) |

Each datasource has:

- A typed client (bearer / basic / anonymous).
- ETag / conditional GET caching on a per-registry basis.
- TTLs, negative cache, per-registry quota, and offline mode.
- A per-tenant / per-repo credential scope (no global tokens).

## Update planning

A plan is a JSON document describing what *should* happen on a given base SHA,
not what *has* happened. The planner never starts a PR; the planner produces a
plan; the daemon turns a plan into a change.

```json
{
  "planId": "plan_01J...",
  "repository": "acme/telemetry-agent",
  "baseCommit": "4d3e...",
  "policyRevision": "sha256:...",
  "updates": [
    {
      "dependency": "serde",
      "source": "crates.io",
      "from": "1.0.217",
      "to": "1.0.220",
      "kind": "patch",
      "scope": "workspace.dependencies",
      "risk": "low",
      "reasons": ["outdated", "security-fix-available"],
      "requires": ["rust-fast", "cargo-deny"]
    }
  ]
}
```

Plans:

- Are explainable — every choice cites the rule that produced it.
- Are grouping-aware — multiple updates batch when their risk class agrees.
- Honour schedules, blackout windows, release age, advisory state, registry
  trust, and dependency role.
- Are capped — concurrency at the global / org / team / repo level.
- Have policy digests — same plan + same policy = same output.

See `docs/plan-format.md` for the contract.

## Merge-candidate engine

The merge candidate tests **what would land**, not the change's original head.

```text
target branch @ SHA A
queue contains prior change C → head SHA C'
change B → head SHA B'

candidate = candidate_merge(A + C' + B')  → SHA M
```

M is the candidate's identity. The verification profile runs against M, not
against B or C'. The merge API call includes head/base SHA preconditions to
prevent the case where the target branch moves between candidate-build and
merge-call. If the candidate goes stale, it is rebuilt — never merged on a
best-effort basis.

## Stacked changes

A stack is a DAG, not a GitHub-only UI feature.

```rust
pub struct ChangeDependency {
    pub upstream_change_id: ChangeId,
    pub relationship: DependencyKind,    // BranchBase, Semantic, BuildOrder, ReleaseOrder, Migration, ExplicitTrailer
    pub required_state: RequiredDependencyState,
}
```

Stack rules:

- A child cannot merge before its parent is merged or in the same passing candidate.
- Test bottom-up.
- On parent rebase / head change, invalidate descendants.
- After parent merges, automatically rebase / retarget children and re-evaluate.
- A stack can be atomically merged as one candidate where policy permits.

## Configuration and tenancy

Layered, versioned, immutable-when-loaded TOML bundles.

```text
Built-in safe defaults
        ↓
Global platform policy
        ↓
Tenant / organisation policy
        ↓
Team / repository-class policy
        ↓
Repository inherited policy
        ↓
Repository local extension
        ↓
One-time approved exception
```

Each layer has a `policy_revision` = `sha256:` digest. The daemon pins the
exact combination that produced every decision it took. Repos cannot override:

- Blocked registries.
- Mandatory security checks.
- Maximum PR concurrency.
- Retention / audit requirements.
- High-risk automerge exclusions.

Repos **can** override:

- Grouping preference.
- Schedule window.
- Reviewer routing.
- Optional manager enablement.

## Operational requirements

- **Three operation modes.**
  - `observe` — ingest events, no PR writes.
  - `assist` — propose PRs, comments, status; humans merge.
  - `authoritative` — own the queue, validate candidates, perform merges.

  Default at install is `observe` + `assist`; promotion to `authoritative` is
  cohort-by-cohort on policy approval.

- **Ephemeral sandboxes.** Read-only source checkout by default; full network
  egress allow-list (forge, registry, advisory, source mirror). Per-tenant
  quota. Content-addressed cache for Cargo registry index, git objects, cargo
  target artifacts, SBOMs. Resource caps: timeout, CPU/RAM/disk/network.

- **Per-forge credentials.** Apps / OAuth / service accounts scoped narrowly.
  Webhook signature validation + replay protection. Webhook signing-rotation
  recorded in the audit log.

- **Cedar authorisation.** Every merge, rebase, comment, status publish, and
  exception grant goes through a Cedar policy. Default service principals are
  separated: `forge-status-writer`, `merge-queue-controller`,
  `policy-evaluator`, `security-response-controller`, `agent-proposer`.

- **No omnipotent token.** One principal per concern, no overlap.

- **Append-only event log + outbox.** Every state transition + every command
  attempt + every reconciliation run + every provider snapshot is stored with
  SHA digests. Database state and message delivery stay consistent via the
  outbox pattern.

- **Webhook reconciliation.** Webhooks are inputs, not the only source of
  truth. Every active repo is reconciled on a schedule. Native operations
  without a webhook are detected and absorbed.

- **Secret redaction.** Logs and PR bodies must not contain tokens, basic-auth
  credentials, OIDC tokens, signing keys.

- **OpenTelemetry traces.** Every command publishes spans; every verification
  emits structured logs with timings.

## QA checks: data flow, principals, human-only decisions

`caretaker` is the lifecycle owner for three QA checks - visual regression,
accessibility (WCAG) audits and passive web-security scans. Producers
(`webfold-qa`, `webfold`, `talon-scan --web`) are **not linked**; their
versioned JSON is consumed (`docs/qa-checks.md`).

```text
CI report file ----------------\
                                +--> caretaker-verification::qa
configured producer (allowlist)-/       ingest -> QaRunReport (schema-versioned)
                                         gate   -> QaVerdict (policy + suppressions
                                                   + known baseline decisions)
                                              |
              +-------------------------------+---------------------------+
              v                               v                           v
 caretaker-domain::QaRepository   caretaker-forge::QaStatusPublisher   dashboard / caretakerctl
 -> caretaker-evidence (SQL)      forge-status-writer only             pending diffs, findings,
 qa_runs / qa_visual_results /    commit status per kind,              accept / reject (human)
 qa_baselines / qa_findings /     reconciled on a schedule
 qa_publications
```

Principals, using the existing separation (no new omnipotent token):

| Action | Who | Where enforced |
|---|---|---|
| Publish the QA status | `forge-status-writer` only | `QaStatusPublisher` calls the `Authorizer` before the adapter |
| Propose a baseline update | `agent-proposer` only; recorded as `proposed` with the proposer | `BaselinePolicy`, `CedarStubAuthorizer` allowlist |
| **Accept / reject a baseline** | **an authenticated human only** | `BaselinePolicy` (`policies/baseline.cedar`), `BaselineService`, `BaselineRecord::decided_by: HumanId`, DB `CHECK` + trigger |
| Promote accepted baselines when a change merges | the merge path; copies human decisions, decides nothing | `BaselineService::promote_on_merge` |

What is human-only: `baseline.accept` and `baseline.reject`. An agent's
proposal never changes what a pull request is compared against and never turns
a failing check green; only a human decision for the exact candidate screenshot
does. A producer's own "accepted" status (`--update-baselines`) is not a human
decision either.

Baseline selection: a pull request is compared against the baseline in effect at
its **merge-base** with the default branch, not the moving tip. Promoted
baselines record the default-branch commit they took effect at;
`QaRepository::baselines_as_of` picks the newest accepted one that is an
ancestor of the merge-base, and the gate treats a producer comparison against a
different baseline as an error (`visual.baseline_drift`).

Reconciliation: statuses are never published from webhooks alone.
`QaStatusPublisher::reconcile` compares the latest stored run with what was last
published per (repository, head, kind) and republishes anything missing (a
required check with no run is published `pending`), stale, failed, or older
than `max_age`. It is a library function; the daemon's reconciliation loop does
not call it yet because the daemon has no change/head enumeration or SQL-backed
store to drive it.

## What `caretaker` does *not* own

| Concern                | Owns                                 | Reuses |
|------------------------|--------------------------------------|--------|
| Cargo dependency resolve | Never | `cargo update` / `cargo metadata` |
| Rust advisories         | Map to package + path                | `RustSec`, `OSV`, `cargo-audit` |
| License / source / ban policy | Distribute per-repo + central eval | `cargo-deny` |
| Audit coverage          | Workflow + reporting                 | `cargo-vet` |
| Library SemVer          | Workflow + reporting                 | `cargo-semver-checks` |
| MSRV / feature matrix   | Workflow + reporting                 | `cargo-hack` |
| SBOM generation         | Schedule + store                     | `cyclonedx-rust-cargo` / SPDX tools |
| Branch / merge semantics | Adapter layer only                 | forge providers |
| k8s / terraform deps    | Not Phase 1                          | later |
| GitHub Actions, Docker  | Phase 2                              | later |
| Release publishing      | Not Phase 1                          | `release-plz` (default) / `cargo-release` (fallback) |
| Forge UI                | Not Phase 1                          | n/a |

## See also

- `docs/capability-map.md` — Renovate / Dependabot parity matrix + fleet differentiators.
- `docs/plan-format.md` — the planner contract.
- `docs/security-policy.md` — merge authority and Cedar principals.
- `docs/qa-checks.md` — QA report schemas, run modes, policy keys and limits.
- `docs/roadmap.md` — what lands in phase 2 / phase 3.
