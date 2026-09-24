# Security policy

`caretaker` is a fleet-wide maintenance bot that holds credentials, opens
PRs, posts reviews, rebases branches, and (in `authoritative` mode) merges
code into repositories. The blast radius of a misconfiguration is large.
This document is the floor.

## Credentials — never one omnipotent token

The daemon runs *several* service principals. Each one has the smallest
scope that lets it do its job, and there is no overlap.

| Principal                       | Can do                                                 | Cannot do |
|---------------------------------|--------------------------------------------------------|-----------|
| `forge-status-writer`           | post commit statuses, post PR/MR comments              | create branches, open PRs/MRs, push |
| `merge-queue-controller`        | conditionally execute provider merge API               | open PRs/MRs, push to non-bot branches, sign content |
| `policy-evaluator`              | read policy bundles, write audit events                | forge write |
| `security-response-controller`  | open urgent PRs/MRs for security updates               | merge into protected branches |
| `agent-proposer`                | read, comment, draft (drafts only)                     | create PRs/MRs, push, comment "ready-for-review" |
| `release-planner`               | read, manage Release PRs                                | push to release branches, publish crates |
| `release-publisher` (later)     | run `cargo publish` / push tags                        | push to non-release branches, comment on PRs/MRs |

Tokens live in the platform's secret store (`/etc/caretaker/secrets.toml`
— never in `Cargo.toml`, never in the audit log, never in the PR body).
Each principal's token has its own rotation cadence.

## Cedar authorisation

Every mutating command — branch create, PR open, comment, status publish,
rebase, merge, exception grant — passes through a Cedar policy before the
adapter is invoked. A command that is silently allowed is a bug, not a
feature.

Default policies enforce:

- Tier-0 / Tier-1 repos require two-person review for any human-modified
  file; bots cannot bypass that.
- `merge-queue-controller` may only merge changes whose `PolicyDecision`
  is `Allow` or `ExceptionGranted` and whose `EvaluationState` is `Passed`
  for the current `EvaluationSubject` and whose `ReviewState` is
  `Satisfied` or `NotRequired`.
- `security-response-controller` may open PRs/MRs **and** push to bot-owned
  branches for security-only updates. It cannot merge into protected
  branches.
- `agent-proposer` may only set draft state; the `forge-status-writer`
  promotion to "ready-for-review" requires human approval captured as an
  `ApprovalGrant` event.

Cedar policies are stored in the policy bundle — they are versioned, signed,
and require two-eyes approval to change.

## Webhooks

- All webhooks are HMAC-signed (or provider-equivalent); the daemon refuses
  any event without a valid signature.
- Webhook delivery IDs are deduplicated; duplicates are dropped.
- Each webhook is replayed by checking the delivery id, the source event
  type, and the source SHA(s) it claims.
- Webhook handler retries are idempotent: every command carries an
  `idempotency_key` derived from `(changeId, headSha, baseSha,
  policyDigest)` and providers that support `If-Match` honour it; providers
  that don't are coordinated via the daemon's leader-lock pattern.

## Network egress

| Default allow      | Default deny |
|--------------------|--------------|
| forge webhooks     | outbound to anything else |
| forge REST API     |  |
| registry index     |  |
| advisory data      |  |
| public Cargo / crates.io |  |
| private Cargo registries (whitelisted per tenant) | |
| `git ls-remote` over HTTPS for Git-tag-based deps |  |

Sandboxes are read-only source checkouts. The only writes are inside the
ephemeral worktree.

## Secret handling

- Webhook secrets, OAuth tokens, registry credentials, signing keys live in
  `/etc/caretaker/secrets.toml` or the platform's HSM-backed KMS — never
  in the repository, never in `*.local.toml`, never in the audit log.
- PR/MR bodies, comments, and status messages pass through a redaction
  filter that strips bearer tokens, GitHub PATs (`gh*_` prefixes), basic-auth
  credentials, JWTs, and any string matching `${SECRET_*}`.
- Logs have a `redact-on-emit` policy: any value matching a known credential
  shape is replaced with `***` at log-flush time, not at query time.

## Required policies a repo cannot override

A repo that opts into maintenance may **never** relax:

- Blocked registries (configured globally).
- Required security checks for tier-0/tier-1 repos.
- The `cargo-deny` ban / source check (configurable content, mandatory
  presence).
- Maximum PR/MR concurrency (a tenant-wide cap).
- Audit retention minimums (one year for `Event` rows).
- Sign-bot identity on bot-authored commits.
- Merge authorization via Cedar.

A repo **may** override (configurable):

- Grouping preferences.
- Schedule window / blackout.
- Reviewer routing.
- Optional manager enablement (e.g., "enable image manager but ignore Dockerfile changes for paths under `docker/dev/`").
- Dependency-style preferences (`patch-only`, `minor-blocked-on-tier-2`, …).
- Approval-grant replay tolerance.

## Exceptions

Two kinds:

- **Exception grants** (`PolicyState::ExceptionGranted`). Time-bound, named
  approver, recorded with reason + ticket id + expiry. Valid only for the
  specific `EvaluationSubject`.
- **Ignore rules** (`caretaker-policy`'s `ignores`). Targeted at a package
  name + version range + reason + expiry. Recorded, auditable.

When an exception expires:

- The change is invalidated; any pending checks go to `Expired`.
- The dependency dashboard reports the now-unignored update.
- A new PR/MR is opened automatically when remediation becomes available.

## Cedar evaluation path

```text
command -> policy decision request { principal, action, resource, context }
        -> Cedar engine
        -> Allow | Deny
        -> audit event (decision + reasons)
        -> adapter invoke (only on Allow)
```

The Cedar engine is consulted *before* the adapter; the adapter never sees
a command that was denied. The audit event captures the decision and the
context (which rule, what tier, what expiry, which approver).

## Release authority

`release-plz` and `cargo-release` may never race the same repo. The tenant
policy designates one as primary. The other is a manual fallback that
requires `caretakerctl release override --reason …` followed by a
two-eyes approval event.

Registry publishing (`cargo publish`) requires:

- A `release-publisher` principal.
- A passing `rust-library-release` profile.
- A green `cargo-deny check`.
- A SBOM + provenance artifact bound to the same commit SHA.
- A waiver for the *only* case we publish without all green: emergency
  security backport, with a `waiver-…` event captured and an automatic
  post-publish verification window.
