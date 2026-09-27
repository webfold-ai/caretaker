# Roadmap

This file's phases describe the original dependency-update and release
automation roadmap. Caretaker's current primary product is the GitHub/GitLab
code and security review workflow; see `CODE-REVIEW-SERVICE.md` for its
implemented surfaces and explicit follow-on work. In particular, the old
Phase 1 adapter wording below predates the GitHub App/GitLab OAuth and PR/MR
review integrations and must not be read as their current implementation
status.

Three slices. Each closes a specific capability gap.

## Phase 1 — useful in weeks (this slice)

Delivery target: install on a 30-repository fleet, run in `observe` + `assist`
mode for two weeks, then promote compatible repos to `authoritative`.

### Capabilities

- Dependency-maintenance forge adapters: **Gitea + Forgejo** operational;
  GitHub/GitLab dependency-update lifecycle remains incomplete. The separate
  PR/MR code-review integration is described in `CODE-REVIEW-SERVICE.md`.
- Repository inventory + Rust classification (manifest detection + tag).
- Cargo `Cargo.toml` / `Cargo.lock` parsing + dependency extraction.
- crates.io datasource (versions + ETag caching).
- Isolated `cargo update -p … --precise …` patch generation.
- Open / update PRs/MRs with the `<!-- caretaker -->` plan trailer.
- Verification profile `rust-fast` (`cargo fmt`, `cargo check`,
  `cargo deny`).
- Dashboard (basic axum-rendered pages + JSON APIs).
- TOML policy bundles layered (built-in → global → tenant → repo-local).
- Reconciliation loop on a schedule (default 5 min, configurable).

### Out of scope

- Real RustSec / OSV ingestion (Phase 2).
- Real `cargo-vet` / `cargo-semver-checks` / `cargo-hack` (Phase 2/3).
- Merge-candidate queue (Phase 2 — `candidate_build` is implemented but
  not yet wired into a serialised executor).
- Stacks (Phase 2).
- Cross-repo internal crate graph (Phase 3).
- SBOM / Sigstore (Phase 3).

### Acceptance criteria

A working slice where, on a Gitea-managed Rust repo with `Cargo.toml` +
`Cargo.lock`:

1. `caretakerd run` discovers the repo via the Gitea adapter.
2. Inventory classifies it as `kind: rust-service` from `Cargo.toml` + lockfile.
3. `cargo metadata --locked --format-version 1` succeeds.
4. The dependency extractor reads the manifest and identifies a real patch
   candidate from crates.io (`serde 1.0.217 → 1.0.220`).
5. The worker produces an isolated worktree, runs `cargo update -p serde
   --precise 1.0.220`, runs `rust-fast`, captures the diff.
6. The Gitea adapter opens a PR/MR with the `<!-- caretaker -->` trailer,
   labels, and a human-readable summary.
7. On follow-up commits to the base branch, the daemon rebases the bot
   branch and re-runs `rust-fast`.
8. On an obsolete plan (new version ships), the older PR/MR is superseded
   cleanly.

### Verification

`cargo fmt --all -- --check`, `cargo check --workspace --all-targets
--quiet`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --quiet` — all green.

## Phase 2 — safe automation

Delivery target: enable `authoritative` mode on Tier-2 / Tier-3 repos for
the standard non-prod fleet.

### Capabilities

- RustSec + OSV advisory ingestion; urgent remediation flow outside the
  schedule.
- Expiring ignore / waiver workflow with automated re-opening.
- Grouping with schedule + blackout + concurrency caps wired to a per-tenant
  / per-team settings store.
- Merge-candidate engine wired to a serialised executor (one merge per
  repo at a time; protect against concurrent `cargo update` of the same
  lockfile).
- Stacked changes: `Depends-On:` trailer in PR/MR body, branch-base
  detection, bottom-up validation.
- `cargo-hack` MSRV + feature matrix integration.
- Image / OCI datasource, GitHub Actions / GitLab CI datasource.
- Bot-commit signing via Sigstore / Cosign key.

### Acceptance criteria

- An advisory RUSTSEC-… lands; the daemon opens an urgent PR/MR within the
  SLA for the repo's tier.
- An expiring waiver correctly invalidates a change and re-opens a new
  PR/MR when the waiver expires.
- Two pending updates for the same repo form a stack; merging the lower
  one invalidates and re-evaluates the upper one.
- A candidate merge is built locally and tested against the actual target
  SHA; the merge API is called only when the candidate is current.

## Phase 3 — fleet differentiators

Delivery target: production-grade, Tier-0-capable.

### Capabilities

- Cross-repo internal-crate graph + topological rollout plans.
- Campaign engine (rust-1.88 rollout, ban OpenSSL across the fleet,
  replace-private-registry).
- `cargo-vet` integration (import audits, expiring exemptions).
- `cargo-semver-checks` on every library release.
- SBOM (CycloneDX) + in-toto provenance on every release.
- Cedar policies expanded to merge authority on Tier-0 repos
  (two-eyes approval).
- AI-assisted migration patches (failure clustering, deprecated-API fixups,
  `cargo-deny` replacement mapping) — bounded, never merge authority.
- Fleet-wide dashboards: vulnerability-debt by tier, dependency-freshness
  percentile, automerge rate, repo-pr-noise-rate.

### Acceptance criteria

- A campaign "rust-1.88-rollout" can be defined, scheduled with cohort
  size + max-failure rate, paused, resumed, aborted; its postmortem
  report exports to the data warehouse.
- A shared-library release rolls forward to all reverse-dependents in
  topological order, gating on canary outcome.
- Tier-0 repos refuse merges from the bot unless a human approval event
  with the correct reviewer class is present.

## Beyond

- Native forge UI (and/or a UI in `lore`).
- Cluster-wide policy compliance reports across non-Rust ecosystems
  (npm, PyPI, Maven, Go proxy).
- Sign-bot integration with HSM-backed KMS for headless fleet mode.

## Anti-roadmap

These are explicitly out:

- Re-implementing Cargo / `cargo update`. We delegate.
- Re-implementing `cargo-deny` / `cargo-audit` / `cargo-vet`. We integrate.
- Building a forge UI in this slice. We add features through the daemon
  API + JSON / structured config; the UI is for later.
- Per-PR "AI summarisation" without a bounded authority story. AI proposes;
  the daemon verifies; humans approve.
- Multi-tenant deploys that share a single process. `caretakerd` is
  single-tenant; multi-tenancy is provisioning, not runtime multiplexing.
