# caretaker — forge-native code review and maintenance agent

A self-hosted, Rust-first code and security review agent for GitHub pull requests
and GitLab merge requests. Dependency and release maintenance are secondary
workflows that reuse the same review, policy, and verification path.

`caretaker` grounds findings in the exact diff, repository checks, and policy;
it can propose changes for human review and continuously report repository and
maintenance health. Agents never approve or merge their own work.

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
├── caretaker-review/             # diff-pinned Syndesi review adapter + worker client
├── caretaker-reviewd/            # isolated internal review worker service
├── caretaker-dashboard/          # web dashboard (axum)
├── caretaker-spbench/            # benchmark runner + statistics + tiny-bench style baselines (was Ptyktos/spbench)
├── caretaker-profile/            # frame profiler: scopes, flamegraph, HTTP viewer (puffin capability)
├── caretaker-chaos/              # TCP chaos proxy + external-target fault kinds (was Ptyktos/faultbox)
├── migrations/                   # SQLx migrations
├── examples/                     # minimal TOML config + policy bundle
└── docs/                         # architecture, capability-map, plan-format, security-policy
```

Git dependency pins and per-change semver are handled by `caretaker-pins` and `caretakers-bump`,
chained by `scripts/fleet-update.sh`: see [`docs/git-pins.md`](docs/git-pins.md).

The code-review service boundary, incumbent capability map, and forge auth
integration status are in
[`docs/CODE-REVIEW-SERVICE.md`](docs/CODE-REVIEW-SERVICE.md). The review-run
and line-finding contract is in `caretaker-domain::review`. GitHub App token
minting, GitLab OAuth consent/refresh, and forge-archive Syndesi source
materialization are implemented; webhooks populate a diff-pinned in-memory
review queue exposed at `GET /api/v1/reviews/queue`. Set
`CARETAKER_REVIEW_STATE_FILE` for atomic, fsynced queue recovery; without it
review state is volatile. With
`CARETAKER_SYNDESI_EXECUTABLE` and
`CARETAKER_REVIEW_WORKSPACE_ROOT`, the daemon refreshes provider SHAs, creates
a bounded disposable source tree, and runs deterministic reviews with results
at
`GET /api/v1/reviews/results` and per change at
`GET /api/v1/reviews/changes/{change_id}`. The per-change view marks old runs
superseded when the diff advances. GitLab consent uses state + PKCE and
requires an HTTPS callback; rotated tokens can be stored in a protected operator-managed
file. Review-summary comments are opt-in: build `caretakerd` with
`--features telos-review`, configure `CARETAKER_TELOS_CEDAR_PATH`, and set
`CARETAKER_REVIEW_PUBLISH_COMMENTS=true`. Both Telos Cedar and the caretaker
forge-comment authorizer must allow publication; the decision is recorded in
the signed evidence stream. Inline finding comments are separately opt-in with
`CARETAKER_REVIEW_PUBLISH_INLINE_COMMENTS=true`; they require the same
authorization and are limited to ten changed-line comments per run. The optional Telos feature currently requires
Rust 1.89 because of its upstream Cedar dependency. An optional general model
pass can
be enabled with `CARETAKER_MODEL_GATEWAY_URL` and `CARETAKER_REVIEW_MODEL`,
using an operator-selected model through an OpenAI-compatible gateway; output
is size-limited and findings are restricted to changed lines. Add
`CARETAKER_REVIEW_SECURITY_MODEL` to route a second, security-specific pass
when deterministic findings indicate security risk. External
gateways also require `CARETAKER_MODEL_ALLOW_EXTERNAL_DATA=true`. Per-finding
model budgets and secret-manager-backed token storage remain staged work.
Optionally set `CARETAKER_TEST_GAP_MODEL` to route a separate test-gap pass.
It receives the bounded diff and a capped path-only inventory of likely test
files, reports only behavior gaps anchored to changed source lines, and does
not draft or run tests. Treat these as review suggestions, not coverage proof.
Security signatures can be added by configuring
`CARETAKER_SANGSEC_EXECUTABLE` with a `sangsec-scan` binary; optional
YARA/Sigma/Semgrep rules are loaded from `CARETAKER_SANGSEC_RULES_DIR`.
Optional MemoryFold retrieval uses the configured Ptyktos CLI against each
repository's existing `.ptyktos/memory.kvlog`; see the service guide for its
operator-managed repository-root layout. Conduit can federate the three
read-only review tools by running `caretakerd mcp-stdio` with the same
operator-managed MCP token as the daemon.

## Build

```bash
cargo check --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --quiet
```

## Status

Current foundations:

1. Forge adapters — **Gitea/Forgejo** real; GitHub and GitLab REST/webhook adapters, GitHub App token minting, and GitLab OAuth refresh-token path.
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

Apache-2.0. See `LICENSE` and `NOTICE`.

## Where the rest of the stack lives

This repository is one part of the Webfold stack. The parts you need are **not** here:

| what | where |
|---|---|
| **the evals** — one binary, 101 benchmarks, closed-form scoring, zero model calls in the judging path | [`webfold-ai/agent-evals`](https://github.com/webfold-ai/agent-evals) |
| **the gates** — the caretakers that refuse work (policy, provenance, scope) | [`Ptyktos/caretaker`](https://github.com/Ptyktos/caretaker) |
| **the store** — the substrate; new storage code belongs here | [`Ptyktos/sangdb`](https://github.com/Ptyktos/sangdb), [`webfold-ai/iotadb`](https://github.com/webfold-ai/iotadb) |
| **the training** — the distributed fleet and the Gram/RidgeFold shards | [`webfold-ai/webtrainer`](https://github.com/webfold-ai/webtrainer) |
| **the models** — the model crates and the checkpoint format | [`webfold-ai/modelfold`](https://github.com/webfold-ai/modelfold), [`Ptyktos/seed-format`](https://github.com/Ptyktos/seed-format) |
| **the serving** — the engine, the gateway and the admission guard | [`webfold-ai/peregrine-ng`](https://github.com/webfold-ai/peregrine-ng), [`webfold-ai/ai-gateway`](https://github.com/webfold-ai/ai-gateway), [`webfold-ai/guardfold`](https://github.com/webfold-ai/guardfold) |
| **the statistics** — the monoid, the Gram, the significance tests | [`Ptyktos/statfold`](https://github.com/Ptyktos/statfold) |
| **the product** — the engine, the API and the console | [`webfold-ai/webfold`](https://github.com/webfold-ai/webfold), [`webfold-ai/webfold-saas-api`](https://github.com/webfold-ai/webfold-saas-api), [`Ptyktos/ptyktos-webgui`](https://github.com/Ptyktos/ptyktos-webgui) |
| **the agent** — the coding agent the harness adapters are written for | [`Ptyktos/ptyktos-coding-agent`](https://github.com/Ptyktos/ptyktos-coding-agent) |

**The evals are the gate.** A change is measured by `agent-evals` (or by the benchmark
harness in this repository), never by a private script:

```sh
git clone https://github.com/webfold-ai/agent-evals && cd agent-evals
cargo build --release
./target/release/agent_evals list                    # every benchmark it knows
./target/release/agent_evals run <bench> --dataset=<file>.jsonl
```

If a benchmark you need does not exist there, add it there — not in a scratch
directory next to the code.

<!-- webfold-release:start -->
## What this is

**caretaker** is the self-hosted, Rust-first code and security review agent for
GitHub pull requests and GitLab merge requests, with dependency and release
maintenance reusing the same review, policy and verification path. Forge-neutral:
GitHub, GitLab, Gitea and Forgejo are adapters behind one `ForgeAdapter` trait.

## Quick start

```sh
cargo build --release
```

```sh
cargo run --release --bin caretakerd
```

## Status

Merged on `main`: the forge adapters, the event-sourced lifecycle (a green check is
valid only for the precise source SHA, base SHA, policy digest and execution
profile that produced it), the layered policy, the evidence store and the merge
candidate engine.

## Upstream and attribution

Ptyktos work (Apache-2.0). The `carol`/`cargo` resolvers, the RustSec and OSV
datasources and the OpenSSF Scorecard templates it drives keep their own licences
and are credited in `NOTICE`.

## Authors and attribution

- **Lucas 'Paperboy' Rose-Winters** — creator of the fold/machine-proof framework this
  repository's algebra and kernels are derived from; his work inspired and underpins it.
- **Clay Townsend** and **Liam Lloyd** — core of the pre-print and of the benchmark narrative.
- **Webfold AI** (Launceston, Tasmania, Australia) — platform integration, production
  services, release engineering, and the business framing.

## License

See `LICENSE` in this repository. Third-party datasets, models and upstreams keep their own
terms; the licence and the attribution for each are named above and in `NOTICE`.

## Part of

**Webfold AI** — an Australian AI lab based in Tasmania, Australia. <https://webfold.ai>
<!-- webfold-release:end -->
