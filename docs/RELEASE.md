# Release policy and the registry guard

## Rule: registry tags come only from `apply`

Published registry versions and container tags are created only from a release cut by
`caretakers-bump apply` (or `caretakerctl bump` without `--dry-run`). Do not hand-push a
versioned tag (`vX.Y.Z`, `X.Y.Z`, or a crate version) ahead of or beside git history.

Why this rule is enforced mechanically: if a higher tag (for example `v0.2.0`) is pushed to a
registry by hand while git history only earns `0.1.1`, consumers pulling the highest semver tag
receive an older, stale artefact while `latest` and `v0.1.1` move ahead. `caretaker-bump` reads
every configured release registry during both `plan` and `apply` and refuses to proceed while the
registry disagrees with git history.

## Configuring release targets

Each repository that publishes to an external registry commits `.caretaker/release-targets.toml`
at the repository root:

```toml
[[target]]
registry = "docker.io"
repository = "webfold/terredactal"

[[target]]
registry = "ghcr.io"
repository = "webfold-ai/freighter"
tag_prefix = "freighter-"

[[target]]
registry = "crates.io"
repository = "caretaker"

[[target]]
registry = "private"
registry_name = "freighter"
api = "cargo"          # or "oci"
repository = "pii-core"
```

Public registries are read anonymously. A private registry target names its registry
(`registry_name`) and the API surface it is read through (`api`: the Cargo sparse index or the
OCI distribution API). Its address is deployment configuration, never a repository file:
`CARETAKERS_BUMP_REGISTRY_<NAME>_INDEX_URL` (Cargo), `..._URL` (OCI) and `..._TOKEN_FILE` (the
path of a 0400 credential - a path, never a token value). A private target is fail-closed: an
unset endpoint or a 401/403 reports `registry-unverified` and names the credential slot; it is
never a pass.

| `registry` | Read endpoint |
|---|---|
| `docker.io` | Docker Hub public tags API (`GET /v2/repositories/<repo>/tags`) |
| `ghcr.io` | Anonymous pull token (`GET /token?service=ghcr.io&scope=repository:<repo>:pull`) + OCI `GET /v2/<repo>/tags/list` |
| `crates.io` | Public crate metadata (`GET /api/v1/crates/<crate>`) |
| `private` | The named registry: Cargo sparse index at `CARETAKERS_BUMP_REGISTRY_<NAME>_INDEX_URL`, or OCI `GET /v2/<repo>/tags/list` at `..._URL`; credential by file path in `..._TOKEN_FILE` |

`tag_prefix` is optional for multi-package repositories whose tags share a prefix (for example
`freighter-v2.0.1`). Repositories without `.caretaker/release-targets.toml` have no external
targets checked. An explicit `--release-targets <path>` or an invalid/unreadable config file fails
closed.

## Guard rules (fail-closed)

Both `caretakers-bump plan` and `caretakers-bump apply` (and `caretakerctl bump`) compare the
configured registries against the version git history earned and the git tags on the remote
(`git ls-remote --tags origin`, overridable with `--remote`):

| Rule | Condition | Named reason | `plan` | `apply` |
|---|---|---|---|---|
| (a) | A published semver version is strictly greater than the version git history earned | `registry-ahead-of-history` | Refused (non-zero exit) | Refused before any file is written; never waivable |
| (b) | A published `vX.Y.Z` tag (or `<tag_prefix>vX.Y.Z`) has no matching git tag on the remote | `registry-tag-history-never-earned` | Refused (non-zero exit) | Refused before any file is written; never waivable |
| (c) | A configured registry cannot be read (network error, HTTP 404 or other non-success status, timeout, or invalid response) | `registry-unverified` | Reports `registry-unverified` and exits non-zero (never a pass) | Refused unless `--allow-unverified-registry "<reason>"` is passed with a non-blank reason, which is recorded in the release commit body and signed `evidence.jsonl` receipt |

Forcing a bump (`--force <kind> --reason <why>`) does not raise the version checked against the
registry: the guard checks the version earned by git history before `--force`. An unverified
allowance (`--allow-unverified-registry`) applies only to Rule (c) and never waives Rule (a) or
Rule (b) on any target.

## Healing a registry that is ahead of history

When the guard refuses a release with `registry-ahead-of-history` or
`registry-tag-history-never-earned`:

1. **Delete the unearned tag in the registry** — either by the repository owner's hand in the
   registry UI/CLI or through the repository's own authenticated prune workflow (using the
   repository's secret, never an agent-held registry credential).
2. **Never move, delete, or fabricate a git tag** to match an unearned registry tag, and never
   force a semver bump to cover a hand-published tag. Git history is the source of truth; the
   registry conforms to git history, not the reverse.
3. Re-run `caretakers-bump plan` and confirm the output reports `registry: verified` before
   running `caretakers-bump apply`.
