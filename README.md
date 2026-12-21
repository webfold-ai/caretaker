# caretaker

![caretaker](assets/social-card.png)

A self-hosted source forge for agents, written in Rust. caretaker sits next to GitHub, GitLab, Gitea and Forgejo
and does the work around a change that a forge leaves to people: it reviews the exact diff, keeps Rust dependencies
and toolchains current, verifies a change with mechanical gates that cannot be waived, records every decision as
append-only evidence, and hosts the crates and container images the fleet builds from. Agents propose; a human
approves; the daemon merges.

## Status

In development; the version is the one in `Cargo.toml`. Released from this repository's tags. The Gitea and Forgejo adapters are the most complete;
the GitHub and GitLab adapters cover REST calls, webhooks, GitHub App tokens and the GitLab OAuth refresh flow.
The registry (`freighter/`) is versioned separately (2.0.1). No speed or quality figure is claimed in this README.

## What it holds

| Part | Crates | What it does |
| --- | --- | --- |
| Review | `caretaker-review`, `caretaker-reviewd` | Diff-pinned review: findings tied to changed lines, an optional model pass through an OpenAI-compatible gateway (suggestions, never proof). Review stamps (who approved what) have a record type that becomes Neutral evidence, and a ranking function for review routing; nothing produces or consumes them yet, and they can never satisfy a required review. |
| Bump | `caretaker-bump`, `caretaker-datasource` | Conventional commits to a semver bump, `Cargo.toml`/`Cargo.lock`/`CHANGELOG.md` and a tag, gated by an anonymous registry guard against Docker Hub, GHCR and crates.io (`docs/RELEASE.md`); git pins and toolchain pins moved to what their remotes offer (`caretaker-pins`, `caretaker-toolchain`). |
| Drift | `caretaker-drift` | Fleet audit: retired names, README identity, vendored copies, escaping path dependencies, missing licence or security policy. |
| Planner | `caretaker-planner` | Turns observed dependencies and data sources into versioned, explainable update plans. |
| Merge | `caretaker-merge`, `caretakerd` | One merge per repository at a time, candidate builds and race control. The forge merge call is the daemon's, behind a human approval. |
| Runner | `caretaker-runner`, `caretaker-worker` | Opt-in remote execution of verification jobs; sandboxed patch generation in an isolated work tree. |
| Evidence | `caretaker-evidence`, `caretaker-domain` | An append-only evidence stream. A green check counts only for the exact head, base, policy and profile that produced it. |
| Verify | `caretaker-verification`, `caretaker-gates`, `caretakerctl` | `caretakerctl verify --profile …`: fmt, check, clippy, test, deny, and the mechanical gates (`Pins`, `BaseFresh`, `NoRegression`, release, doc-claim, tarball, research-claims). A gate that cannot establish its answer fails. |
| Registry | `freighter/` (18 crates) | A private Cargo registry and an OCI distribution registry in one server, with `freighter sync` to mirror digest-pinned images, a proxy cache with admission lists, and an iotaDB blob backend. A fork of cloudflare/freighter. |

Also in the workspace: a policy engine (`caretaker-policy`), an OpenSSF Scorecard module (`caretaker-ossf`), a
model/dataset gate (`caretaker-ml`, `caretakerctl webfold-ml`), a benchmark runner (`caretaker-spbench`), a chaos
proxy (`caretaker-chaos`), a test harness (`caretaker-harness`) and fleet security controls (`caretaker-fleetsec`).
`docs/FEATURES.md` is the map of every entry point and what runs it.

## Quick start

```sh
cargo build --release --bin caretakerd --bin caretakerctl
cargo run --release --bin caretakerctl -- verify --workdir . --profile standard
cargo build -p freighter --no-default-features --features filesystem-index-backend,filesystem-auth-backend,oci
```

`caretakerctl verify` runs a verification profile on a local checkout without a daemon and exits non-zero when a
step fails. See `examples/` for a minimal config and policy bundle, `docs/architecture.md` and
`docs/CODE-REVIEW-SERVICE.md` for the daemon, and `freighter/README.md` and `freighter/deploy/README.md` for the
registry.

## Releases

Registry tags are created only by `caretakers-bump apply` (never hand-published ahead of or beside
git history). For every repository that declares targets in `.caretaker/release-targets.toml`,
both `plan` and `apply` anonymously read Docker Hub, GHCR and crates.io and fail closed if a
published version is ahead of git history (`registry-ahead-of-history`), if a published `vX.Y.Z`
tag has no matching remote git tag (`registry-tag-history-never-earned`), or if a registry cannot
be read (`registry-unverified`, which `apply` permits only with an explicit
`--allow-unverified-registry "<reason>"` recorded in the commit and signed evidence receipt).

A registry that is ahead of history is healed only by deleting the offending registry tag — by the
owner's hand or through the repository's own prune workflow — never by moving or fabricating a git
tag. The same guard covers `kind = "image"` targets (OCI images pushed to the private registry from
a 0400 credential slot the owner places once); see `docs/RELEASE.md` for the configuration schema,
rule table, image targets and recovery steps.

## Scope and non-goals

- It reviews and maintains code. It does not replace a human approver, and no agent merges its own work.
- Dependency updates support Cargo only.
- A model pass can be wrong. Treat its output as a prompt for a human reviewer.

## How this is built

caretaker is written, reviewed and operated mostly by AI agents, under a human owner. Measured on `main` at the
time of writing: 175 of 352 commits name an AI model as author or co-author in their git metadata; the rest carry
the owner's identity, which agents working on the owner's behalf also commit under. What that means in practice:

- **The agent rules are in the repository.** `AGENTS.md` is the single rule file for every agent working here: the
  workspace conventions, the verification table and the mechanical gates (`AGENTS.md`, "Verification" and
  "Mechanical gates"), and the floor on merge authority: "Do not give AI agents merge authority. Propose; human
  approves; daemon merges." (`AGENTS.md`, "Anti-patterns").
- **Work runs under telos.** Each agent task runs inside telos, the owner's agent harness: a per-task constraint list
  compiled from `AGENTS.md` and the task, tool calls checked against it before they run, and verification steps run
  after each change. The harness state lives outside this repository. Inside it, telos appears as an optional policy
  dependency of the daemon (`caretakerd/Cargo.toml:16`, `telos-review`; used at `caretakerd/src/main.rs:448-472`
  to gate publishing review comments), as the governance hook of the baseline authorizer
  (`caretaker-policy/src/baseline.rs:10-26`: `telos gate caretaker.baseline <payload>`, fail closed), and as a pinned
  git dependency by tag (`Cargo.toml`: `telos-policy` in `[workspace.dependencies]`, and the `smartstring` adapter from the
  telos repository in `[patch.crates-io]`).
- **Review is independent.** Changes are reviewed by agents other than their authors in fresh context, by the
  elephant/goldfish loop that `docs/practices/goldfish-review-loop.md` describes and `caretaker-gates/src/review_loop.rs`
  checks, before the owner decides.
- **Claims are checked mechanically.** The gates in `caretaker-verification/src/gates/` exist because prose rules are
  read and then deprioritised; every gate result is an evidence record (`caretaker-domain/src/evidence.rs`).
- **The fleet runs on it.** caretaker bumps, pins, verifies and audits the other repositories that the agents work on
  (`docs/FEATURES.md`, "Entry points"); `caretaker-runner` sends verification jobs to the fleet's remote runner;
  `caretaker-fleetsec` holds the owner-triggered kill switch and canary credentials for the agent fleet.
- **The registry was built the same way.** `freighter/docs/*-evidence/` holds the agents' recorded runs (drivers,
  transcripts, provenance) behind each registry phase in `freighter/UPSTREAM.md`.

The human role: the owner (TWN Group Pty Ltd) sets direction, makes the decisions the agents hand up, approves
changes, and merges under the owner's identity. Agents do not merge.

## Licence

Apache-2.0 for caretaker (see `LICENSE` and `NOTICE`). `freighter/` is `MIT OR Apache-2.0` with its own licence files
(`freighter/LICENSE-MIT`, `freighter/LICENSE-APACHE`).

## Attribution

caretaker includes or adapts work from other projects. `NOTICE` is authoritative; this table is the summary.

| Project | Licence | What we took | What we changed |
| --- | --- | --- | --- |
| [cloudflare/freighter](https://github.com/cloudflare/freighter) | MIT OR Apache-2.0 | The whole registry, as `freighter/`, with its history (forked at `a9bdb817`, upstream synced to `a305af30`). | OCI distribution surface, `freighter sync`, proxy cache and admission control, iotaDB blob backend, our own JWT auth backend, managed Nix deployment, systemd units; the per-pull-request table is in `freighter/UPSTREAM.md`. |
| [summcr/summ](https://github.com/summcr/summ) | Apache-2.0 | `summ-core`, `summ-meta`, `summ-registry`, `summ-storage`, `summ-server` (the `/v2` handlers) at `1b1604b9`, as `freighter-oci-summ-*`. | RocksDB engine behind a feature, a `BlobBackend` seam, `/v2` routes embeddable in freighter, denial and upstream error mappings; `freighter/UPSTREAM.md`. Upstream NOTICE kept in `freighter/NOTICE`. |
| [clowdhaus/ocync](https://github.com/clowdhaus/ocync) | Apache-2.0 | `ocync-distribution`, `ocync-sync` at `37474712`, as `freighter-oci-ocync-*`. | Non-FIPS default, size caps on manifests and tag pages, exact blob lengths, the timing-file environment hook removed; `freighter/UPSTREAM.md`. |
| [Trow-Registry/trow](https://github.com/Trow-Registry/trow) | Apache-2.0 | The idea of a proxy cache with admission lists; no code. | Written natively in `freighter-oci-proxy`. |
| [PostHog/stamphog](https://github.com/PostHog/stamphog) | MIT | The review-stamp signal at `f29ec510`: who approved what, the 20 approval emoji names, normalisation, stamp/withdrawal handling, the "stamps given" ranking. | Reimplemented in Rust (`caretaker-domain/src/stamp.rs`, `caretaker-review/src/routing.rs`) as an evidence record and an advisory review-routing input; no TypeScript, Convex app, Slack bot or leaderboard UI. Licence text: `caretaker-domain/LICENSE-stamphog`. |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | MIT | Report schema, attack-class checklists; validators ported to Rust. | `caretaker-gates`; port ledger in `caretaker-gates/tests/PORT-LEDGER.md`. |

`NOTICE` also credits the projects whose design or API shape is reimplemented without copying source (puffin,
tiny-bench, criterion.rs, proptest, fluke, toxiproxy, elephant-goldfish-model, drumsd, tla-diagram), and the
libraries used as dependencies that it names (testscript-rs, sccache, everystate, hegel).

## Security contact

See `SECURITY.md`. Report vulnerabilities privately; do not open a public issue.
