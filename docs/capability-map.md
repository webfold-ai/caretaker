# Capability map

`caretaker` is primarily a GitHub/GitLab code and security review agent. The
maintenance comparison below covers a secondary workflow: dependency and
release PRs reviewed and verified through the same caretaker pipeline.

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
| Language-bindings standard (versioned template, drift check) | — |      — |          ★ |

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

## Benchmarking, profiling and fault injection

Merged from `webfold-ai/spbench` and `webfold-ai/faultbox`, plus the capability of `EmbarkStudios/puffin` and
`EmbarkStudios/tiny-bench`. One home per capability; `caretaker-bench` keeps the criterion suites for caretaker's
own hot paths and everything that compares two samples goes through `caretaker-spbench::stats`.

| Capability | Where | Not here |
|---|---|---|
| Time an external command, store the run, compare with a base run (bootstrap CI, Welch t, change decision) | `caretaker-spbench` (`spbench run/compare/list/report`) | the bedrock web server and dashboard (`caretaker-dashboard` owns dashboards) |
| Regression alert (latest run vs the one before, over a threshold) | `spbench report`, `runner::regression_alerts` | GitHub check runs and PR comments (`caretaker-forge-github`) |
| In-code bench with a persisted baseline and a returned verdict (tiny-bench) | `caretaker_spbench::tinybench` | HTML reports (criterion, in `caretaker-bench`) |
| Repeated timing, timed iterators (tiny-bench timer) | `caretaker_spbench::tinybench::{time, time_times, TimedIterator}` | |
| Scopes, frames, merged scope trees, folded stacks, SVG flamegraph, HTTP viewer (puffin) | `caretaker-profile` | puffin's compressed byte stream and egui viewer |
| Loom / turmoil verdict recording | `spbench test --type loom\|turmoil` | the vendored loom and turmoil source trees (not referenced by anything) |
| TCP chaos proxy, toxics, toxiproxy-shaped REST | `caretaker-chaos` (`faultbox serve`) | |
| Docker, Proxmox VE, LXD, Kubernetes, Spin, arcbox, process, micro-sandbox faults | `caretaker_chaos::kinds` | wasmtime fuel helpers (a host-call budget replaces them) |
| Peer-mesh control plane over `transport::native` (dialkey auth, gossip) | `caretaker_chaos::overwatch::serve_stream` serves any stream | the `NativeEndpoint` binding: blocked on the toolchain, see the PR |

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
| Diff-pinned review runs + line-grounded findings |        — |          — |        (●) (3) |
| Deterministic + graph + specialist-model review  |        — |          — |        (●) (3) |
| Human disposition feedback / annotated fixes     |        — |          — |        (●) (3) |
| GitHub App / GitLab OAuth installation auth      |        — |          — |        (●) (3) |
| Failure clustering across dozens of CI runs      |        — |          — |          ★ |
| Cargo resolution fail explanation                |        — |          — |          ★ |
| Migration-patch proposal after major upgrade     |        — |          — |          ★ |
| `cargo-deny` replacement mapping                 |        — |          — |          ★ |
| Waiver draft (human approves + expires)          |        — |          — |          ★ |
| **No agent merge authority**                     |        — |          — |          ★ (refusal) |

(3) = review-domain contract, Syndesi CLI adapter, opt-in deterministic runner
using commit-pinned GitHub/GitLab archives and disposable synthetic Git trees,
proof-plan evaluator, bounded webhook intake, candidate/results queues, and a
per-change read API that labels stale runs as superseded are implemented. When
`CARETAKER_REVIEW_STATE_FILE` is set, candidate and completed-run snapshots are
atomically persisted and webhook acknowledgement waits for the write. GitLab OAuth consent
and callback support state + PKCE and atomically persist rotated tokens to a
protected operator-managed file. Durable jobs, secret-manager integration,
graph integration, and the remaining
named systems are staged.

## Code and security review

| Capability | Strix | Open Code Review | Code Review Graph / Entire | caretaker |
|---|---:|---:|---:|---:|
| GitHub PR and GitLab MR intake | ● | ● | — | ● (signature-verified adapters; bounded webhook queue) |
| Diff-pinned review runs and line-grounded findings | ● | ● | ● | ● (contract + opt-in Syndesi runner; pinned forge archives) |
| Forge-native summary and inline diff comments | ● | ● | — | ● (opt-in + changed-line checks + per-write authorization; max 10 inline findings per run) |
| Conduit-federated review inspection tools | — | ● | — | ● (authenticated read-only MCP endpoint and local-stdio bridge) |
| Durable review-queue recovery | — | ● | — | ● (optional atomic queue snapshots; webhook ack waits for persistence when configured) |
| Deterministic checks before model review | — | ● | — | ● (Syndesi runs deterministic review when configured) |
| Repository graph and change-impact context | ● | — | ● | ● (Syndesi graph; integration pending) |
| Security-tool policy and bounded investigation | ● | — | — | ● (optional Sangsec signature scan is wired to changed lines; Talon/Sangsec policy composition pending) |
| Specialist model review with configurable model and changed-line grounding | — | ● | — | ● (optional OpenAI-compatible gateway pass; per-finding model routing pending) |
| Review memory and accepted/rejected feedback | — | — | ● | ● (optional MemoryFold history recall for model context is wired; disposition capture and durable review-memory promotion pending) |
| Optional known-vulnerability localization | — | — | — | ● (Antares is an optional specialist) |
| Find → dedupe/critique → sandbox reproduce → patch → re-attack | Mantis | — | — | ● (workflow target; opt-in stages pending) |
| Evidence-based public API / MCP agent-readiness checks | — | Is Agentic / Ora | — | ● (optional relevant-change checks pending) |
| Repository-aware test-gap analysis and verified test proposals | code-testing-generator | — | — | ● (workflow target pending) |
| Lean-kernel proof route for supported Rust | Aeneas + Charon | — | — | ● (head-pinned plan validation; applicable plans keep runs inconclusive until sandbox execution exists) |
| SMT-LIB counterexample diagnostics | Z3 | — | — | ● (typed diagnostic route; runner pending; never proof alone) |
| Human disposition and requested patch proposals | ● | ● | — | ● (contract/workflow pending) |
| Agent merge authority | — | — | — | — (prohibited) |

`●` means the incumbent offers the capability. In caretaker's column, parenthetical
labels separate existing foundations from integrations still to build; they do
not claim an end-to-end review agent is live.

Mantis's upstream project warns that it can generate and execute unstable code
and demonstrates isolated security runs; caretaker should adopt its staged
evidence loop, not enable autonomous exploit/reproduction campaigns by default.
Is Agentic/Ora's public-surface checks are separate, read-only API/site
readiness evidence. They do not replace code security review or produce a
security certification.

## QA checks (visual regression, accessibility, web security)

caretaker owns the **lifecycle** of these checks (run or ingest, gate, record,
publish as a required forge check, baseline review). It does not render pages
or detect vulnerabilities: producers do (`webfold-qa`, `webfold`,
`sangsec-scan --web`) and caretaker consumes their versioned JSON. See
`docs/qa-checks.md`.

| Capability | Argos / Lost Pixel | caretaker |
|---|---:|---:|
| Baseline review with accept / reject per screenshot | ● | ● (human-only; `baseline.accept` / `baseline.reject` denied to every service principal and agent) |
| Content-addressed baselines keyed by name + viewport + theme + locale, per branch | ● | ● (BLAKE3; persisted in `qa_baselines`) |
| PR compared against the default-branch baseline at the merge-base | — | ★ (`promoted_sha` + `baselines_as_of`; drift between producer and record is an error) |
| Accepted baselines promoted when the change merges | ● | ● (copies human decisions only) |
| Required forge check with a link to the report | ● | ● (commit status per kind via `forge-status-writer`; GitHub, GitLab, Gitea/Forgejo) |
| Scheduled re-publication of missing / stale statuses | — | ★ (`QaStatusPublisher::reconcile`; library only, not yet driven by the daemon loop) |
| Agent may propose, never decide | — | ★ (`proposed` status with the proposing principal; a human still decides) |
| Optional governance gate before a decision (TeloS) | — | ● (`BaselineGate` trait; no telos dependency; unavailable gate denies) |
| WCAG findings with SC id / level / severity / selector gating a change | — | ● (threshold by severity and level; advisory findings opt in) |
| Passive web-security findings gating a change (`--fail-on`) | — | ● (JSON and SARIF 2.1.0 from `sangsec-scan --web`) |
| Suppressions that must carry a reason and an expiry | — | ★ (expired entries stop applying and are reported) |
| Run a configured producer safely | — | ★ (no shell, operator executable allowlist, argument-prefix allowlist, cleared environment, timeout, output caps) |
| Ingest a report CI already produced | ● | ● |
| Pending diffs, side-by-side metadata, findings via API and CLI | ● | ● (hashes and links, never image bytes; accept / reject need a human token) |
| Natural-language / LLM-driven end-to-end test authoring (Hercules) | — | — (out of scope; caretaker would ingest its JUnit-style results at most) |
| Hosted screenshot storage and image diff UI | ● | — (images stay in the producer's store / CI artifact; caretaker links to them) |

The Argos / Lost Pixel column summarises their public documentation and was not
re-measured here. caretaker cells describe what is implemented and tested in
this repository; items marked "library only" are not wired into the daemon.
