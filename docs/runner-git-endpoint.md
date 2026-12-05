# Runner-facing git endpoint (Orca item 186)

Ephemeral agent and build runners **never hold a forge credential**. They fetch and push git through
`caretakerd`, which holds the forge credential, authenticates each run by a per-run Kleis lease, and
records every request in the evidence log. Code: `caretakerd/src/runner_git/` (transport, lease),
`caretaker-worker/src/runner_push.rs` (the push policy), `caretaker-evidence` (`RunnerGitEvent`, §3.14 of
`COMPLIANCE.md`).

## What existed, and what was missing

| piece | where | what it gives this design |
|---|---|---|
| daemon, `Router` merge | `caretakerd/src/main.rs` (`run`, the `app.merge(…)` chain) | the endpoint is one more merged router, off unless configured |
| `ForgeAdapter` | `caretaker-forge/src/lib.rs` | REST only (branches, changes, a `repository_archive` tarball per commit). **No git transport** |
| forge tokens | `RunForgeConfig` in `main.rs`, `caretaker-forge-*` | held by the adapters and used for API calls; nothing serves git with them |
| `caretaker-worker` | `PolicyTable`, `ToolRule` | `git` is read-only plus "the controlled push path" — the table named no push command, and no code implemented the path |
| review workspaces | `CARETAKER_REVIEW_WORKSPACE_ROOT` | operator-provisioned *checkouts* for review, not mirrors; stale by design |
| event log | `caretaker-evidence` (`EvidenceEvent`, `emit`) | the existing signed, append-only stream |

Missing: anything that speaks git smart-HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`) to a
runner. That is all this adds.

## Decisions

**Fetch is a stateless streaming proxy to the real forge**, with caretaker's own credential. Reasons:

* no code in the repo maintains a mirror, and "no new store" rules one out; the only local git state is
  the per-review checkout, which is neither fresh nor served over git;
* a proxy is always as fresh as the forge, adds no sync job that can fall behind, and needs no git
  subprocess (`reqwest` + `axum`, native Rust, nothing to spawn per request);
* it keeps the credential in one process: the forge sees a request from caretaker, never from a runner.

**Push goes through the same proxy, after a policy decision on the command list.** `receive-pack` carries
its ref commands in the first pkt-lines of the body, ahead of the pack. The daemon buffers the body (bounded),
parses the commands, asks `caretaker_worker::runner_push::authorize_push`, and only then forwards.
`PolicyTable::default()` now lists `upload-pack` and `receive-pack` under `git`; a table without them
refuses every push (`tool_policy`), so the `ToolRule` check is real, not decorative.

A runner may push **only new refs under `refs/heads/run/<work-order-id>/`**:

| refused | reason code |
|---|---|
| the default branch, any other branch, tags, notes, another run's namespace | `forbidden_ref` |
| a ref name with `..`, `@{`, a leading `.`, `.lock`, control or glob characters | `bad_ref_name` |
| deleting a ref | `delete` |
| updating an existing ref — which includes every force push | `update_or_force` |
| `push-options`, `push-cert`, `shallow` lines, more than 16 commands, a malformed list | `push_options`, `unsupported`, `too_many_commands`, `malformed` |
| a body over the limit (default 64 MiB; `Content-Length` is checked before reading) | `oversized` (413) |

*Why updates are refused rather than fast-forward-checked:* proving ancestry needs the objects, which the
proxy deliberately does not hold. Refusing every update makes "never force" structural instead of
best-effort, and a runner that wants another commit pushes another ref name
(`run/<wo>/attempt-2`). A fast-forward path would need a local object store — a later decision, not a
default.

## Authentication: one per-run Kleis lease

```text
runner ── Authorization: Bearer <key> ──▶ caretakerd ── POST {resolve} {"key": …} + service token ──▶ Kleis
                                              │  valid, tenant, keyId, ownerSub, scopes
                                              ▼
              exactly one `git:lease:<sha256(tenant NUL repo NUL work_order)>` scope, equal to the
              scope derived from the request path; resolved tenant == path tenant
```

* The resolve call is the existing Kleis wire (`iotadb@4a96b3a0`): `POST /v1/keys.resolve` with a service
  token, the response `{valid, tenant, ownerSub, keyId, scopes}`. The URL must be HTTPS or loopback and end
  in `/v1/keys.resolve`; the service token is read from a **file** under the same rule as
  `kleis::wire::read_secret_file` (regular file, mode 0600, ≤ 1 KiB, never echoed). It is reimplemented in
  `lease.rs` (about 20 lines) rather than imported, so caretaker takes no dependency on the iotadb tree.
* The scope construction is peregrine's `enrollment_scope` (`service/src/nodes.rs`) with the prefix
  `git:lease:` instead of `nodes:lease:`: a node lease can never be replayed as a git lease. The test
  `lease_scope_matches_the_documented_construction` pins a vector.
* **The issuer** (the orchestrator that admits a run) grants the scope with `POST /v1/keys.issue`; caretaker
  only verifies. Scopes are plain strings.
* A forge token presented as the bearer is just an unknown key: Kleis answers `valid:false`, the request is
  refused `401 invalid_key`. Basic credentials are refused `401 bad_bearer`. The runner's `Authorization`
  header is never forwarded.
* Lease for another repo, another run or another tenant, two lease scopes, or none → `403`
  (`lease_mismatch`, `ambiguous_lease`, `tenant_mismatch`, `no_lease`). A lease for a repository the
  operator did not list → `403 repo_not_allowed`.

Runner side, no credential in the URL:

```sh
git -c http.extraHeader="Authorization: Bearer $RUN_KEY" \
    clone https://caretaker.example/git/v1/<tenant>/<work-order>/<repo>
```

## Routes

```text
GET  /git/v1/:tenant/:work_order/:repo/info/refs?service=git-upload-pack|git-receive-pack
POST /git/v1/:tenant/:work_order/:repo/git-upload-pack
POST /git/v1/:tenant/:work_order/:repo/git-receive-pack
```

`tenant`, `work_order` and `repo` are identifiers (`[A-Za-z0-9_-]`, ≤ 64 bytes); anything else is `400`
before any lookup and is logged as `-`. The dumb protocol (no `service=`) is not served. `Git-Protocol` is
forwarded in the shape git sends it, so protocol v2 fetches work.

## Configuration (off unless `CARETAKER_RUNNER_GIT_RESOLVE_URL` is set)

| variable | meaning |
|---|---|
| `CARETAKER_RUNNER_GIT_RESOLVE_URL` | Kleis `…/v1/keys.resolve` |
| `CARETAKER_RUNNER_GIT_SERVICE_TOKEN_FILE` | file (0600) holding the resolve service token |
| `CARETAKER_RUNNER_GIT_UPSTREAMS` | `tenant/repo=https://forge/owner/repo.git`, comma separated: the allowlist; a repo not listed is unreachable |
| `CARETAKER_RUNNER_GIT_UPSTREAM_TOKEN_FILE` | file (0600) holding caretaker's own forge token (the same token the adapter holds) |
| `CARETAKER_RUNNER_GIT_UPSTREAM_USER` | HTTP basic user for that token, default `x-access-token` |
| `CARETAKER_RUNNER_GIT_MAX_PUSH_BYTES` | push body limit, default 64 MiB |

A partial or invalid configuration stops the daemon at start; it never serves less than was meant.

## Events

Every request — allowed, denied, unauthenticated — appends a `runner_git` event (`COMPLIANCE.md` §3.14):
tenant and principal from the lease, repository, work order, operation, the refs a push named
(sanitised, ≤ 200 bytes), outcome, a **fixed reason code**, status and request bytes. A push the forge
accepted but rejected per ref is recorded as `forge_ref_rejected`.

## Credential containment

* The forge credential is a `Basic` header marked sensitive, held in one struct whose `Debug` prints
  nothing; it is sent only on requests caretaker builds, to the configured upstream.
* Redirects are disabled on the upstream client: a forge answering `302` yields a generic `502`, never a
  second request carrying the credential (test `redirects_and_echoed_credentials_…`).
* Upstream errors are mapped to `502 caretaker: upstream error`; nothing the forge said reaches the runner
  on a failure. Upstream responses must carry the git content type, so an HTML login page is not relayed.
* A `receive-pack` response (a small report-status) is read whole and withheld if it contains the token.
* Reason codes in events and bodies are fixed strings; refs are sanitised. Tests assert the token (raw and
  base64) is absent from every response, header and event, and that the forge saw only caretaker's
  credential, never a runner's.

## Boundaries — what this does not do

* **Fetch is repository-level, not commit-set-level.** A lease names a repo; within it a runner can read
  anything the forge serves to caretaker's token. Restricting `want`s to a commit set needs ancestry from
  the objects the proxy does not hold; the forge enforces its own `want` rules.
* **Streamed fetch responses are not scanned** for the token (they are pack data from the forge, not text),
  and a failure after the first byte is not in the event (the event is written when streaming starts).
* **No rate limit or concurrency cap** per lease; Kleis's `429` is passed on, nothing else throttles.
* **No fast-forward updates** (above).
* The lease binds `(tenant, repo, work order)`; it does not by itself expire a run. Expiry is the Kleis key's
  lifetime.
