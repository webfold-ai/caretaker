# Changelog

All notable changes to `caretaker` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `caretaker-bindings`: the fleet's language-bindings standard. Classifies a repository
  (`facet`, `schemars`, `serde-only`, `no-types`), checks it against a versioned template
  (`etc/bindings-template.toml`, rules BND001..BND013), and plans or applies the manifest, generator
  examples, workflow and dev-dependencies that keep Python, TypeScript, Go and JSON Schema bindings in
  step with the Rust source. Rendered files are compared byte for byte, so a template change is
  drift in every repository that carries the old scaffold. See `docs/bindings-standard.md` and
  `docs/bindings-fleet-report.md`.
- Initial workspace skeleton: 18 crates forming the maintenance control plane
  substrate (caretakerd daemon, caretakerctl CLI, domain, forge trait + three
  adapters — GitHub / GitLab / Gitea+Forgejo — Cargo manager, datasource,
  inventory, planner, sandboxed worker, verification drivers, policy, merge
  engine, evidence store, web dashboard).
- Phase-1 vertical slice: full pipeline on Rust repositories through the
  Gitea/Forgejo adapter — discovery → Cargo.toml/lock extraction → crates.io
  version lookup → isolated `cargo update -p … --precise …` worktree →
  `cargo fmt/check/test/clippy` + `cargo-audit` + `cargo-deny` verification
  → forge-native PR/MR open with the `<!-- caretaker -->` plan trailer.
- Layered TOML policy bundles (built-in defaults → tenant → repo-local
  extension).
- ULID-based canonical identifiers (`ChangeId`, `PlanId`, `EvidenceId`,
  `EvaluationSubjectDigest`); hex-prefixed SHA-256 digests throughout.
- Append-only event log surface (`caretaker-domain::event`) — every state
  transition is recorded with actor, causation id, source/provider payload
  digest, and SHA-pinned SHA of the prior head SHA.

### Still to come (Phase 2)

- RustSec / OSV advisory ingestion pipeline + urgent remediation flow.
- Real `cargo-vet` and `cargo-semver-checks` integrations.
- Merge-candidate engine with synthetic merge + queue.
- Cross-repository internal crate graph (reverse-dependents, topological
  rollout plans).
- Cedar/OPA authorization on the merge action.
