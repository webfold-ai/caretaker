# Capability map

A direct comparison of `caretaker` against Renovate and Dependabot, mapped to
the capability areas that matter for a 300-repository Rust fleet.

A dot indicates the capability is owned; `—` indicates it is upstream (so
`caretaker` integrates rather than re-implements); `★` indicates a feature
that is intentionally beyond Renovate/Dependabot in this slice.

## Repo / fleet

| Capability                                        | Renovate | Dependabot | caretaker |
|---------------------------------------------------|---------:|-----------:|----------:|
| Repo-by-repo config                               |        ● |          ● |          ● |
| Repository inventory + classification             |        — |          — |          ★ |
| Tier / criticality model                           |        — |          — |          ★ |
| Lifecycle (active / maintenance / frozen / archived) |      — |          — |          ★ |
| Bulk enrolment / staged rollout                    |        — |          — |          ★ |

## Discovery

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Parse manifests / lockfiles                      |        ● |          ● |          ● |
| Normalised dependency graph                      |        — |          — |          ★ |
| Private registry support                         |        ● |          — |          ● |
| Git-based dependency support                     |        ● |          ● |          ● |
| OCI / Docker registry support                    |        ● |          ● |       (2) |
| Pluggable managers (Cargo, npm, NuGet, …)        |        ● |          ● |          ● (Cargo first) |
| Cross-ecosystem dependency roles                 |       (●) |         (●) |          ★ |

## Update planning

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Patch / minor / major version selection           |        ● |          ● |          ● |
| Pin / digest / rollback / replace update types   |        ● |          ● |          ● |
| Grouping by dep name / semver / role / ecosystem |        ● |          ● |          ● |
| Grouping by team / service boundary              |        — |          — |          ★ |
| Concurrency caps at every scope                  |        ● |          ● |          ● |
| Schedule / blackout / cooldown                   |        ● |          ● |          ● |
| Risk-scored update plans (versioned, reviewable) |       (●) |         (●) |          ★ |
| Explainable plan decisions                       |        ● |          — |          ● |

## Patch generation

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Manifest + lockfile modifications                |        ● |          ● |          ● |
| Isolated worktree patch generation               |        — |          — |          ★ |
| Resolver-aware lockfile refresh                  |        ● |          ● |          ● (uses cargo) |
| Roll-back on resolution failure                  |        — |          — |          ★ |
| Dry-run plan preview                             |        ● |          ● |          ● |

## Forge / change lifecycle

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Open / refresh / rebase PRs/MRs                  |        ● |          ● |          ● |
| Update PR/MR body with machine-readable metadata |        — |          — |          ★ |
| Repository standards dashboard (Dependabot-style) |      ● |          ● |          ★ (fleet-wide) |
| Owner / code-owner / security reviewer routing   |        ● |          ● |          ● |
| Stack / dependency-graph orchestration           |       (●) |          — |          ★ |
| Forge-neutral canonical *change* object          |        — |          — |          ★ |
| Native branch / merge queue integration where available | (●) |          ● |          ★ |
| Synthetic merge candidate (fallback queue)       |        — |          — |          ★ |

## Security

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Vulnerability-triggered PRs/MRs                  |        ● |          ● |          ● |
| Grouped security updates                         |        ● |          ● |          ● |
| Tier-priority routing                            |        — |          — |          ★ |
| Expiring waivers                                 |        — |          — |          ★ |
| Auto-reopen on waiver expiry / fix availability  |        — |          — |          ★ |
| Direct / transitive reachability                 |        — |          — |          ★ |
| Regression guard (new update avoids introducing advisory) | — |   — |          ★ |

## Rust-specific (native)

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Cargo workspace + `[workspace.dependencies]`     |        ● |        (●) |          ● |
| `[patch]` / `[replace]` overrides                |        ● |          ● |          ● |
| Git / private-registry / path deps               |        ● |          ● |          ● |
| `cargo-deny` (advisories / bans / licences / sources) | (●) |          — |          ● |
| `cargo-audit` (RustSec)                          |       (●) |          — |          ● |
| `cargo-vet` (audit coverage)                     |        — |          — |          ● (2) |
| `cargo-semver-checks` (library API breaks)       |        — |          — |          ● (2) |
| `cargo-hack` (feature / MSRV matrix)             |        — |          — |          ● (2) |
| `cargo-machete` (unused deps)                    |        — |          — |          ● (2) |
| `cargo-geiger` (unsafe-code signal)              |        — |          — |          ● (2) |
| SBOM (CycloneDX / SPDX)                          |        — |          — |          ● (2) |

(2) = Phase 2 / Phase 3 in `docs/roadmap.md`.

## Configuration

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| JSON-schema validated config                      |        ● |          ● |          ● |
| Centralised preset / policy bundles               |        ● |       (●) |          ★ |
| Layered inheritance (built-in → global → tenant → team → repo) | (●) | (●) |          ★ |
| Repos *cannot* override floor (blocked registries, mandatory checks) | — | — |          ★ |
| Repos *can* override grouped config              |        ● |          ● |          ● |
| Versioned policy digest / pinned decisions       |        — |          — |          ★ |
| Rollout rings / staged cohorts                   |        — |          — |          ★ |
| Built-in standard profiles                        |        — |          — |          ★ |

## Visibility

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Per-repo dashboard                               |        ● |          ● |          ● |
| Fleet-wide inventory                              |       (●) |          — |          ★ |
| Update-debt dashboard                             |       (●) |          — |          ★ |
| Vulnerability-debt by owner / team / tier        |        — |          — |          ★ |
| Dependency-freshness percentile                  |        — |          — |          ★ |
| Merge / flake / automerge rate                   |        — |          — |          ★ |

## Auditability

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Per-PR decision log                              |        ● |          ● |          ● |
| Append-only event log (immutable per aggregate)  |        — |          — |          ★ |
| SHA-pinned policy digest at every decision       |        — |          — |          ★ |
| Provider-snapshot retention                      |        — |          — |          ★ |
| SIEM / data-warehouse export                     |        — |          — |          ★ |

## Cross-repository intelligence

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Internal crate / shared-library graph           |        — |          — |          ★ |
| Topological rollout plans                        |        — |          — |          ★ |
| Adoption-tracking per version                    |        — |          — |          ★ |
| Fleet-wide campaigns (toolchain / ban / migrate)|        — |          — |          ★ |

## Supply chain

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| SBOM (per release)                               |        — |          ● |          ● (2) |
| in-toto / SLSA provenance                        |        — |          ● |          ● (2) |
| Sigstore / Cosign signing                        |        — |          ● |          ● (2) |
| Strict Cargo registry / Git source policy        |       (●) |          — |          ★ |

## AI-assisted maintenance

| Capability                                       | Renovate | Dependabot | caretaker |
|--------------------------------------------------|---------:|-----------:|----------:|
| Failure clustering across dozens of CI runs      |        — |          — |          ★ |
| Cargo resolution fail explanation                |        — |          — |          ★ |
| Migration-patch proposal after major upgrade     |        — |          — |          ★ |
| `cargo-deny` replacement mapping                 |        — |          — |          ★ |
| Waiver draft (human approves + expires)          |        — |          — |          ★ |
| **No agent merge authority**                     |        — |          — |          ★ (refusal) |
