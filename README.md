# caretaker

![caretaker](assets/social-card.png)

A self-hosted Rust service that reviews pull requests and merge requests on GitHub, GitLab, Gitea and Forgejo, and keeps Rust dependencies up to date.

## Status

Version 0.4.0, in development. Not published on crates.io. The Gitea and Forgejo adapters are the most complete. The GitHub and GitLab adapters cover REST calls, webhooks, GitHub App tokens and the GitLab OAuth refresh flow. Later planned work includes a security-advisory pipeline, `cargo-vet`, `cargo-semver-checks`, SBOMs and stacked changes. The build commands below are the ones the previous README listed. They were not run for this README, so treat them as not verified here.

## What it does

`caretaker` reads the exact diff of a change, runs the repository's own checks, and applies a written policy. It then posts findings tied to changed lines. Dependency updates go through the same path: it makes the change with `cargo update -p ... --precise ...`, opens a pull request, and runs `cargo fmt`, `cargo check`, `cargo test`, `cargo clippy`, `cargo-audit` and `cargo-deny`. An agent never approves or merges its own work.

Each open, rebase, merge and policy decision is stored as an event that is only added to, never edited. A green check counts only for the exact source commit, base commit, policy and run profile that produced it. Policy is layered: built-in defaults, platform, tenant, team, and then the repository. A repository cannot override a blocked registry, a mandatory security check or an automerge exclusion.

Model-based review is optional. When you set `CARETAKER_MODEL_GATEWAY_URL` and `CARETAKER_REVIEW_MODEL`, a model reads the bounded diff through an OpenAI-compatible gateway. Its findings are limited to changed lines and are suggestions, not proof of correctness. Comment publishing is off until you turn it on.

The daemon is `caretakerd` (axum and Tokio). The operator command line is `caretakerctl`. The workspace also has a dashboard, a worker that builds patches in a sandboxed work tree, a policy engine, a merge queue, an OpenSSF Scorecard module, and a benchmark runner.

## Quick start

```sh
cargo build --release
cargo run --release --bin caretakerd
cargo run --release --bin caretakerctl -- verify --workdir . --profile standard
```

`caretakerctl verify` runs a verification profile (`fast` or `standard`) on a local checkout without a daemon, and exits non-zero if any step fails. Other `caretakerctl` commands are `info`, `inventory`, `policy`, `evidence`, `ossf` and `qa`. See `examples/` for a minimal TOML config and policy bundle, and `docs/architecture.md` and `docs/CODE-REVIEW-SERVICE.md` for setup details.

## The `webfold-ml` gate

A model or dataset repository declares what to evaluate in `webfold-ml.yaml`: a name, the
pipeline that produces the metrics, the path triggers, and the evals with their direction and
tolerance. `caretakerctl webfold-ml` is the gate a PR runs:

```sh
caretakerctl webfold-ml --repo . --base origin/main --head "$PR_HEAD"
caretakerctl webfold-ml --base-dir base/ --head-dir head/ --json
```

It profiles every changed `index`, `corpus`, `manifest` and `model-data` face at both revisions
with iotaDB's validation suite (`iotadb::validation`), compares the two profiles, and exits 1
when a metric moves past its tolerance. The drift threshold is pre-registered at 0.25;
per-metric tolerances come from `.caretaker/webfold-ml-history.json` where it records one, else
the 2 % default. A regression is a caretaker review finding: `--json` prints the report,
`--comment` prints the PR comment (one hidden marker, so a re-run updates one comment).

## Scope and non-goals

- It reviews and maintains code. It does not replace a human approver.
- Dependency updates support Cargo only.
- A model pass can be wrong. Treat its output as a prompt for a human reviewer.
- No speed or quality figure is claimed in this README.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.

## Attribution

`NOTICE` credits the third-party resolvers, advisory data sources and OpenSSF Scorecard templates that `caretaker` uses. They keep their own licences.

## Security contact

There is no `SECURITY.md` in this repository yet. Report vulnerabilities privately to the repository owners. Do not open a public issue.
