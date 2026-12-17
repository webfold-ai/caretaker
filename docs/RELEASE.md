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

## Image targets (non-Cargo artifacts)

A target that publishes an OCI image carries `kind = "image"`. Everything else about it is the
same schema and the same guard: a published image tag ahead of the version git history earned is
`registry-ahead-of-history`, a published `vX.Y.Z` tag with no remote git tag is
`registry-tag-history-never-earned`, and an unreadable registry is `registry-unverified` (never a
pass). An image target on a private registry is read through the OCI distribution API, so it needs
`api = "oci"`; crates.io is refused for an image.

```toml
# webfold-ai/0security .caretaker/release-targets.toml
# (the repository path is the deployed image name: deploy/compose/docker-compose.yml,
#  deploy/helm/zero/values.yaml)
[[target]]
kind = "image"
registry = "private"
registry_name = "freighter"
api = "oci"
repository = "0sec-labs/0security"
```

```toml
# ai-gateway .caretaker/release-targets.toml
# (the repository path is the deployed image name: helm/values.yaml,
#  .github/workflows/docker.yml)
[[target]]
kind = "image"
registry = "private"
registry_name = "freighter"
api = "oci"
repository = "traceloop/hub"
```

An image target is only valid on the `private` registry (the push home); the registry's address
is deployment configuration.

The image is built at the reviewed head in the ephemeral build infrastructure and handed to the
bump as an OCI image layout directory (`caretakers-bump apply --image-layout <dir>`, or
`--image-build-command <cmd>` to produce it). A multi-platform build is an OCI image index: the
platform manifests and their config/layers are pushed by digest, then the index is tagged, and
every digest is recorded in the release commit body and the signed `evidence.jsonl` receipt.

### The order of the side effects

1. The registry guard reads the target's published tags **before any build**: a version git
   history did not earn is refused before the build is spent.
2. The slot is opened and the blobs and manifests are pushed **by digest**. No tag is written.
3. The release commit (carrying the digests) and the git tag are made.
4. Only then is the registry tag written, with the immutability check and a digest read-back.

So a failed push leaves no release commit and no tag, and a failed tag write leaves a complete
git release whose only missing piece is the tag - never a registry tag that git history has not
earned (which the unwaivable rule (b) would then refuse forever). Recover a failed tag write with
`caretakers-bump image-tag --repo <repo> --package <pkg> --version <X.Y.Z>`; the manifests are
already in the registry by digest. The recovery verifies before it writes: `refs/tags/v<version>`
must exist and dereference to a commit whose message is that release (subject and recorded digest
lines), the signed evidence must record the same image digests for the package and version, and
the layout's top digest and platform manifests must be exactly those recorded. Any mismatch is a
typed refusal (`ImageTagTagMissing`, `ImageTagCommitMismatch`, `ImageTagDigestMismatch`,
`ImageTagNoEvidence`) and nothing is tagged.

Residual: a HEAD-then-PUT on a tag is not atomic, so a concurrent push can move the tag between
the check and the write. No registry offers a conditional PUT; the read-back after the write
reports the mismatch instead of claiming success.

### The push credential slot

`apply` reads the push credential from a **0400 slot** on the caretaker host; the owner places it
once. It is never passed in argv, an environment value, a repository file or a log.

| what | where |
|---|---|
| slot path | `CARETAKERS_BUMP_REGISTRY_<NAME>_PUSH_TOKEN_FILE`, else `$CARETAKER_REGISTRY_SLOT_DIR/<name>.push-token`, else `$XDG_CONFIG_HOME/caretaker/registry/<name>.push-token` (`~/.config/caretaker/registry/<name>.push-token`) |
| required mode | exactly `0400` |
| required owner | the uid running `caretakers-bump` |
| required type | a regular file (a symlink is refused) |

Mode and owner are checked on Unix; the release path is Linux-only today because the effective
uid is read from `/proc/self/status` (elsewhere the owner cannot be verified and the slot fails
closed as `OwnerUnverifiable`).

The owner's one line (the token is pasted on stdin, so it never enters argv, the environment or
shell history; the path is the resolved slot - `$CARETAKER_REGISTRY_SLOT_DIR` and
`$XDG_CONFIG_HOME` are honoured when set):

```sh
install -d -m 0700 "${CARETAKER_REGISTRY_SLOT_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/caretaker/registry}" && install -m 0400 /dev/stdin "${CARETAKER_REGISTRY_SLOT_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/caretaker/registry}/freighter.push-token"
```

A missing slot, a wrong mode, a foreign owner, a symlink or an empty file is a typed
`CredentialSlotError` and the release stops before anything is built, written or pushed. There is
no prompt and no anonymous fallback for a push. A tag that already exists at a different digest is
refused (`TagImmutable`): an image tag is never moved.

## Crate targets (the `cargo publish` step at apply)

A target that publishes a Cargo crate carries `kind = "crate"` (the default; `kind = "cargo"` is
accepted as the old spelling). On the private registry it needs `api = "cargo"` and a bare crate
name in `repository`:

```toml
# wirefold .caretaker/release-targets.toml
[[target]]
kind = "crate"
registry = "private"
registry_name = "freighter"
api = "cargo"
repository = "wirefold_derive"

[[target]]
kind = "crate"
registry = "private"
registry_name = "freighter"
api = "cargo"
repository = "wirefold"
```

The order of the entries is the publish order: a dependency before its consumer.

At `apply`, each private Cargo crate target is published with `cargo publish --registry <name>`
**before** the release commit and git tag are made. The manifest is bumped to the release version
before the publish (cargo packages what is on disk), and the publisher refuses a manifest whose
version is not the release version before it runs cargo; the receipt's version is read from that
manifest at publish time. The crate name, version and the sha256 of the packaged `.crate` are
recorded in the release commit body (`crate <registry>/<name>@<version> sha256:...`) and in the
signed `evidence.jsonl` receipt, exactly like image digests. If the publish fails, the manifest,
lockfile, changelog and evidence are restored from the pre-write snapshot and no release commit or
tag exists.

**The uncommitted staged manifest (the chosen mechanism).** The staged manifest is uncommitted when
cargo runs, and cargo's package dirty check refuses that. `apply` grants a **narrow, typed
`--allow-dirty`** only when the dirty set is exactly the staged release manifest plus its expected
`Cargo.lock` / `Cargo.toml.orig` companions; any other dirty path is refused with
`UnexpectedDirty` before the publish. There is no blanket `--allow-dirty` and no `--allow-staged`.

### The publish credential

caretaker never reads the publish token. It requires cargo's credential provider to be configured
and hands cargo the provider's name:

| what | where |
|---|---|
| credential provider | `CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER` (e.g. `CARGO_REGISTRIES_FREIGHTER_CREDENTIAL_PROVIDER`), set in the runner image |
| registry index | `CARGO_REGISTRIES_<NAME>_INDEX`, from the same deployment configuration as `CARETAKERS_BUMP_REGISTRY_<NAME>_INDEX_URL` |

The provider runs in the runner image and supplies the token to cargo at request time. The token is
never in argv, a repository file, chat, or an environment value caretaker reads or prints. The
`..._TOKEN_FILE` credential in the table above is the guard's **read** credential, a separate path
from the publish provider.

### Fail-closed refusals

| condition | result |
|---|---|
| `CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER` is unset or empty | typed `MissingCredentialProvider`, refused **before any build or publish**, nothing written |
| the registry index is unset | typed `MissingIndex`, refused before any build or publish |
| the registry already holds the version being released (exact) | typed `AlreadyPublished`, refused before any upload: a published version is never moved |
| the registry holds a **higher** version | the unwaivable guard Rule (a) `registry-ahead-of-history`, refused before any upload (an unverified allowance never waives it) |
| a dirty path other than the staged release manifest (`Cargo.toml`, `Cargo.lock`, `Cargo.toml.orig`) | typed `UnexpectedDirty`, refused before the publish - never a blanket `--allow-dirty` |
| `cargo publish` fails | typed `PublishFailed`; since the publish runs before the commit, there is **no release commit and no tag** to unwind |

A crate cannot be unpublished, so a failure after a successful publish (for example in the commit
step) is reported as what it is; the receipt already names the published crate and digest.

### Publish order for the first real publishes

The first real publish is caretaker's `apply`, with **wirefold first** (`wirefold_derive`,
`wirefold_facet`, `segment`, then `wirefold`), then the consumers. **apeiron is not published at
v0.4.0** (it carries the item 631 regression): its first publish rides the **v0.4.1** apply from
item 634, and consumers re-pin to v0.4.1 only after that tag exists. The lockstep rule (item 426)
is otherwise unchanged: one source id per crate at every step, producer before consumer.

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
