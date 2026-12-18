# Security policy: required floor and current enforcement

This page is the security floor, **not a claim that every desired control is
deployed**. It was reconciled against the code at `origin/main` **89b7de5**
(`v0.5.0`) on 2026-12-16; each claim below names the code that implements it or
says plainly that nothing does yet. The companion
[swarm incident runbook](sre/swarm-incident-runbook.md) covers incident
response, and [fleet-security-design](fleet-security-design.md) covers the
canary/kill-switch design and its own gaps.

Required controls that are not enforced block activation; documenting a gap
does not waive it.

## Credentials and authority

Required: separate narrowly scoped service identities, no omnipotent bot token,
no agent merge authority, no secrets in repositories, logs, comments or
evidence. Authentication and permission are separate: a caller-provided
principal enum, name, tenant selector, inventory record or confirmation text is
proof of neither.

`caretaker-policy::CedarStubAuthorizer` (`caretaker-policy/src/authorize.rs:56`)
is an explicit `(Principal, Action)` allowlist, **not a Cedar interpreter and
not a credential verifier**:

| Principal | Allowed actions in the stub | Boundary |
|---|---|---|
| `forge-status-writer` | PublishStatus, Comment, Reopen | not branch writes or Merge |
| `merge-queue-controller` | BuildCandidate, ApproveForMerge, Merge, Rebase, Reopen | permission alone does not establish a tested or reviewed candidate |
| `policy-evaluator` | ApproveForMerge | not Merge or general forge write |
| `security-response-controller` | OpenOrUpdateChange, Comment, ApproveForMerge | not Merge anywhere; the stub does not check security-only content or tier |
| `agent-proposer` | OpenOrUpdateChange, Comment, ProposeBaseline | not Merge or baseline Accept/Reject; draft-only behaviour is not enforced by this allowlist |

Unlisted pairs deny and unknown principals return an error
(`authorize.rs:209`). The five allowlists are not disjoint: `Reopen` is granted
to both `forge-status-writer` (`:86`) and `merge-queue-controller` (`:101`).

A Tier-0 repository deny-list can block Merge (`authorize.rs:156-166`), but
`caretakerd::load_authorizer()` constructs the authorizer with an empty
deny-list (`caretakerd/src/main.rs:1771-1783`); its doc comment saying the
daemon starts on `DenyAllAuthorizer` does not describe the body. Separately,
`register_forge_adapter` does refuse to start when both strict Tier-0 mode and
an inventory are configured and a Tier-0 repo maps to credentialed forge paths
(`main.rs:1875-1935`); a missing inventory or disabled strict mode bypasses that
check. `AutoMergeEvaluator` applies deny rules first and denies an empty or
unmatched allow-list (`caretaker-policy/src/automerge.rs:133`). These are real
protections; none of them is authenticated two-person approval.

Release planner/publisher roles are operational requirements, not additional
allowlist entries demonstrated here. Credential separation, rotation and
production secret-manager provisioning belong to their own custodians; this page
does not certify a secret file, HSM, token lifecycle or deployed identity.

## Policy loading, signatures and approval

`PolicyBundle::parse_layer` parses TOML (`caretaker-policy/src/lib.rs:251`),
`stack` deep-merges layers and SHA-256 hashes the effective data (`:292`, merge
at `:321`), and `PolicyLoader::load_embedded` loads the embedded defaults
(`:410`), which `caretakerd validate-policy` invokes (`caretakerd/src/main.rs:252`).

A digest identifies content: **it is not a signature, authenticated provenance
or two-person approval**. No signer verification or approval quorum exists in
`caretaker-policy`. Later overlay layers can replace settings such as
`merge.require_signed_commits` (`lib.rs:384`), and no check protects a mandatory
tenant floor from local relaxation.

Required before authoritative activation: authenticated policy provenance,
reviewed changes with two independent authorized approvals where required,
immutable revision binding, non-relaxable floor checks, caller authentication
and a complete action-boundary composition.

## Actual authorization call sites

- `caretaker-domain::authorize::{is_allowed,evaluate}` (`caretaker-domain/src/authorize.rs:192,236`)
  call the injected authorizer and emit verdict evidence. `is_allowed` turns
  errors into false; `evaluate` returns errors and emits a denial. Callers must
  honour the result; calling `Authorizer::authorize` directly skips these
  wrappers.
- `caretaker-merge::CandidateEngine::{authorise,authorise_merge}`
  (`caretaker-merge/src/candidate.rs:382,425`) gate their actions on
  `ApproveForMerge` and `Merge`. The default engine is `DenyAll`. The caller
  must bind a real authenticated service identity, the current subject,
  evaluation/review state and the actual provider merge to these checks;
  `authorise` explicitly leaves green evaluation to its caller.
- `caretaker-forge::qa::QaStatusPublisher::push` (`caretaker-forge/src/qa.rs:193`)
  checks `ForgeStatusWriter`/`PublishStatus` before publishing and records
  publication state. The reusable function is not evidence of daemon
  scheduling or adoption.
- Baseline decisions use `BaselinePolicy`'s Rust evaluator
  (`caretaker-policy/src/baseline.rs:70`) mirroring the shipped
  `baseline.cedar`: humans may Accept/Reject, services never, only
  `AgentProposer` proposes. `BaselineService` re-checks before the store
  mutation. The dashboard QA API maps an operator-configured token hash to a
  `HumanId`; an arbitrary `DecisionActor::Human` passed to a library is not an
  authentication ceremony.
- `BaselineGate` (`baseline.rs:133`) is an optional additional governance
  trait. A gate's Deny/Unavailable tightens denial; no gate means baseline
  policy alone. Nothing there links Telos (`baseline.rs:13`). There **is** a
  separate optional Telos review-comment integration (`caretakerd/src/main.rs:448-471,603`,
  feature `telos-review`) requiring both Telos authorization and Comment
  permission; it is not baseline governance or universal mutation
  authorization.

There is no demonstrated universal Cedar interception of branch creation,
rebase, exceptions, provider APIs or arbitrary external commands. Native
provider credentials, branch protection and server-side policy remain
essential; client wrappers can be bypassed.

## Evidence

`caretaker-evidence::Signer` (`caretaker-evidence/src/lib.rs:240`) signs and
verifies ML-DSA-87 (FIPS 204) evidence, and `caretakerd::install_evidence_sink`
(`caretakerd/src/main.rs:2259`) usually generates a startup signer and installs
JSONL sinks; trust in that key still needs an authenticated registry or
provenance. Evidence can be disabled with `NullSink`, and a file-open failure
falls back to stdout. Emission is not a transactional durable append on every
mutation. A valid event signature is neither owner permission nor a signed
policy bundle, and it cannot prove that missing events do not exist.

## Webhooks and retries

The `caretakerd::webhook::receive` route (`caretakerd/src/webhook.rs`) performs
path/rate/delivery-id checks, registered adapter and tenant lookup, adapter
signature verification (per adapter: Gitea `caretaker-forge-gitea/src/lib.rs:249`,
GitHub `caretaker-forge-github/src/lib.rs:272`, GitLab
`caretaker-forge-gitlab/src/lib.rs:265`) and normalization before queue intake.
A bad signature is unauthorized; absent adapter/tenant and an unavailable queue
fail explicitly. Delivery IDs are deduplicated by a bounded in-process window
(`caretakerd/src/threats.rs:40-93`, used at `webhook.rs:129`).

Do not overstate replay/idempotency: the GitHub HMAC covers the body, not a
timestamp, and a captured signed body under a fresh delivery id is accepted by
the existing negative-path test. There is no generic per-command idempotency
key or leader-lock scheme for every mutation.

## Egress, sandboxing and redaction

Required egress is an explicit allowlist for approved forge, registry and
advisory services with tenant scope. No fleet-wide egress firewall exists in
this repository, and no every-command read-only sandbox is certified by this
page.

Redaction: never publish bearer tokens, signing keys, credentials,
credential-shaped canaries or raw incident payloads. **ENFORCED as a global
redact-on-emit policy**, not a per-publisher layer: every evidence record (the
signed stream in `caretaker-evidence` and the `Evidence` rows a verification
profile returns), release note, SBOM, registry metadata payload,
`caretakerctl`/`caretakerd` log line and doc-claim finding passes the ONE
function, `redact_text` / `redact_json_text`, defined once in
`caretaker-redact` and surfaced as `caretaker-domain::redact` (the evidence and
registry seams depend on `caretaker-redact` directly because depending on the
domain crate from evidence would be a cycle). That function composes the shared
secret core (`conduit-redact`, vendored verbatim from telos main at a pinned
commit: credential and DSN rules, URL userinfo, provider token shapes) with
terredactal's deterministic PII detector; no seam carries a pattern list of its
own. The `redact_token` / `redact_bearer`
field masks remain for `Debug` impls only: they expose a suffix (and all
characters of short inputs) and are not payload scrubbers. The policy is pinned
by tests, one per seam: `the_sink_redacts_a_token_a_userinfo_url_and_a_bearer_header`,
`a_release_note_does_not_carry_a_synthetic_secret`,
`an_sbom_fragment_is_redacted_and_its_hashes_survive`,
`a_published_annotation_map_carries_no_synthetic_secret`,
`the_writer_redacts_across_a_split_write_and_keeps_clean_lines`,
`a_doc_claim_finding_does_not_carry_a_synthetic_secret`, with
`two_hundred_non_secret_shapes_pass_untouched` as the false-positive control.
Incident evidence is handed over as allowlisted metadata, never by copying raw
logs.

## Fleet containment: source safety is not scoped permission

`caretaker-fleetsec`'s consumer denies unknown, absent, malformed, auth-refused
or stale release state by default (`caretaker-fleetsec/src/consumer.rs:114`), but
the caller chooses the error policy: `consumer::check` with `OnError::Allow`
(what `box-run` uses) lets an unreadable store proceed when no engaged state is
cached, and `caretaker-fleetsec/tests/consumers.rs:24` is named for exactly
that. `killswitch::gate` is the fail-safe deny; it is not the consumer. Client
hooks are bypassable through `no-verify` or direct provider/SSH calls. The
global canary registry has no native tenant/worker permission binding, and
RESP/file-reference possession is not owner or worker authorization. The
current switch has public-text `OwnerAuthority` (`killswitch.rs:100`),
non-atomic engage/release (`:238,:244`) and no native restore contract;
production engage/release is unsupported by the
[runbook](sre/swarm-incident-runbook.md).

## Required floors, exceptions and release authority

Required but not universally implemented by the stub or loader: non-relaxable
mandatory checks, tier-appropriate independent review, maximum concurrency,
approved registry/egress scope, retention, signed bot provenance,
exact-subject merge permission and expiration/revocation handling. Repo
grouping, schedules, optional managers and reviewer routing may be configurable
only within those floors.

Waiver code supports in-memory tenant ignore and exception records with
expiration evaluation and reaping (`caretaker-policy/src/waiver.rs:120-200`).
It does not establish authenticated issuance, durable storage, approval quorum
or a scheduled dashboard/new-PR reaction to expiry. An exception never
authorizes bypassing missing authority.

Use one release controller per repository; never race release-plz and
cargo-release. Publishing requires an authorized scoped identity, current
checks, reviewed SBOM/provenance and an explicit exception policy where
applicable. There is no `caretakerctl release override` command today, and no
universal signed approval-event workflow: the registry guard in
`caretaker-bump/src/registry.rs:821,885` is the implemented release protection.
No release or merge authority is granted to agents by this document or by the
incident runbook.
