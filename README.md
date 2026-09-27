# caretaker — forge-neutral maintenance control plane

A self-hosted, Rust-first maintenance service that copies the **capability model** of
Renovate and Dependabot — without inheriting their CI coupling or UI assumptions.

`caretaker` discovers dependencies across a forge fleet, proposes minimal patches,
validates them in isolated worktrees, manages the canonical **change** lifecycle,
merges safely under a versioned policy, and continuously reports fleet health.

- **Forge-neutral.** GitHub, GitLab, Gitea, Forgejo are all adapters behind one
  `ForgeAdapter` trait; `Change` is the canonical object, not a GitHub PR or GitLab MR.
- **Rust-native, Cargo-grounded.** `cargo update -p … --precise …` and `cargo metadata`
  are the resolver of record — we do not re-derive dependency resolution.
- **Event-sourced lifecycle.** Every open / rebase / merge / policy decision is an
  append-only event. A green check is valid only for the precise source SHA, base
  SHA, policy digest, and execution profile that produced it.
- **Layered tenancy.** Built-in defaults → global platform policy → tenant → team →
  repo-inherited → repo-local extension. Repos cannot override blocked registries,
  mandatory security checks, or high-risk automerge exclusions.

The daemon is `caretakerd`; the operator CLI is `caretakerctl`.

## Workspace layout

```text
caretaker/                       # workspace root (this file)
├── caretaker/                    # umbrella library (re-exports)
├── caretakerd/                   # daemon binary (axum + Tokio)
├── caretakerctl/                 # operator CLI (clap)
├── caretaker-domain/             # canonical types (Change, Evidence, EvaluationSubject)
├── caretaker-forge/              # ForgeAdapter trait + event normalisation
│   ├── caretaker-forge-github/   # GitHub adapter
│   ├── caretaker-forge-gitlab/   # GitLab adapter
│   └── caretaker-forge-gitea/    # Gitea + Forgejo (single binary surface)
├── caretaker-cargo/              # Cargo manifest/lockfile manager
├── caretaker-datasource/         # crates.io / private Cargo / RustSec / OSV / Git ref datasources
├── caretaker-inventory/          # repository discovery + Rust classification + tiering
├── caretaker-planner/            # update-planner (plan JSON, grouping, risk classification)
├── caretaker-worker/             # sandboxed patch generation worktree   (depends on sangsec)
├── caretaker-verification/       # cargo fmt/check/test/clippy + cargo-audit + cargo-deny drivers
├── caretaker-policy/             # layered TOML bundles, evaluation, exceptions
├── caretaker-merge/              # merge-candidate engine, queue, rebase, race control
├── caretaker-ossf/               # OpenSSF Scorecard compliance (templates + apply)
├── caretaker-evidence/           # evidence/artifact store client
├── caretaker-dashboard/          # web dashboard (axum)
├── migrations/                   # SQLx migrations
├── examples/                     # minimal TOML config + policy bundle
└── docs/                         # architecture, capability-map, plan-format, security-policy
```

## Build

```bash
cargo check --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --quiet
```

## Status

Phase-1 vertical slice:

1. Forge adapters — **Gitea/Forgejo** real; GitHub + GitLab skeleton.
2. Repository inventory + Rust classification.
3. Cargo manifest / lockfile extraction.
4. crates.io datasource (private registries stubbed).
5. Isolated `cargo update -p … --precise …` patch generation.
6. Open/update PRs/MRs with the `<!-- caretaker -->` plan trailer.
7. `cargo fmt`, `cargo check`, `cargo test`, `cargo clippy`.
8. `cargo-audit` and `cargo-deny` verification.
9. Basic dashboard + dependency-update policy.

Phases 2 and 3 land in follow-on slices (RustSec/OSV security pipeline, campaign
engine, `cargo-vet`, `cargo-semver-checks`, SBOM/provenance, stacked changes).

### OpenSSF Scorecard compliance (landed)

`caretaker-ossf` closes every content-checkable scorecard check fleet-wide:
pinned workflows, CodeQL + Hadolint, cargo-fuzz, keyless-signed releases with
SLSA provenance, GHCR publishing, and the full default-branch protection
ruleset — rendered per-repo from embedded templates and applied over any
forge adapter. See [docs/ossf-scorecard.md](docs/ossf-scorecard.md).

## Licence

Dual MIT / Apache-2.0.
