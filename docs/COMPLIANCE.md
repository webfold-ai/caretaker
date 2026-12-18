# Production hardening — compliance evidence specification

**Scope.** `caretaker` is a self-hosted Rust daemon that orchestrates
dependency-update PRs via three forges (Gitea, GitLab, GitHub) using the
`webfold-ai/sandboxes` substrate. Production hardening for caretaker
**is** the construction of an evidence-collection pipeline that satisfies
five control families in parallel:

- **PCI-DSS v4.0** — we use Stripe as the payment processor, so the
  daemon is **SAQ A** scope (full Stripe-hosted payment UI; no
  cardholder data on our servers).
- **ISO/IEC 27001:2022** — ISMS, including 93 Annex A controls.
- **ISO/IEC 9001:2015** — QMS, including the 19-crate workspace as the
  process boundary.
- **ISO/IEC 42001:2023** — AIMS, treating caretaker as an AI system per
  ISO/IEC 22989.
- **SOC 2 Type 2** — Security, Availability, Confidentiality, Processing
  Integrity, Privacy (last one out-of-scope; see §5).

**The arc of the spec.** Compliance auditors do not ask "do you have
controls?" — they ask "show me the evidence you produced those controls
on a given date, signed and timestamped, retainable for N years." The
spec therefore defines **evidence sources** (every event the auditor
might request) **first**, then maps each source onto the control it
satisfies, then gives the instrumentation roadmap to add any missing
sources.

The plan is to be **cross-framework-deduplicated**: 70%+ of the
controls across these five frameworks are satisfied by the **same**
artefacts. The deduplication matrix is §6.1.

## 1. The compliance evidence architecture

Every control has the same shape under audit:

```text
    ┌──────────────┐    emits     ┌─────────────────┐    queries     ┌──────────────┐
    │  Evidence    │────────────▶│   Evidence      │◀───────────────│   Auditor    │
    │  producer    │             │   store         │                │              │
    └──────────────┘             └─────────────────┘                └──────────────┘
         ▲                                                                ▲
         │ structured events                                             │
         │                                                                │
    ┌────┴─────────────────────────────────────────────────────────────────┐
    │   caretaker workspace (the runtime that produces the evidence)       │
    └──────────────────────────────────────────────────────────────────────┘
```

The **evidence producers** are the rank-0 gates (`cargo check`,
`cargo clippy -D warnings`, `cargo fmt --check`, `cargo test`,
`cargo deny check`, `cargo audit`), the daemon's tracing spans, the
authorizer's verdicts, the threat-intel layer's rejections, and the
benchmark suite's measurements. The **evidence store** is a
write-once JSONL sink — `StdoutJsonlSink` for live + `IotadbSink` for
retention. The auditor's surface is **queryable**: `caretakerctl
evidence ls --since 2025-01-01 --until 2025-03-31 --control PCI-DSS-10.5.1`.

## 2. Threat-model summary (drives the evidence types)

STRIDE per data flow:

| Flow | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation |
|---|---|---|---|---|---|---|
| GitHub/GitLab/Gitea webhook → daemon | HMAC signature verification (`X-Hub-Signature-256` / `X-Gitlab-Token`) | Replay guard (LRU of delivery ids) | Authorizer verdict carries principal + reason | PathGuard rejects any non-`[A-Za-z0-9._-]` path | TokenBucket caps at 256/sec/forge | Authorizer requires `principal + Action + Resource` |
| Merge-queue bot → merge API | Authorizer + Tier-0 deny | SHA precondition | Every merge carries `principal + decision + reason` | Bearer tokens redacted via `caretaker_domain::redact` | None | Two-eyes required for Tier-0 |
| Cargo update → PR open | Authorizer | `cargo update -p <crate> --precise <version>` (deterministic) | Event log records `crate_name`, `from`, `to`, `principal` | Tier-aware redaction (`tier_label()` redacts only for Tier-0 in output) | Rate limit on PR opens | `Action::OpenOrUpdateChange` allowed only for `merge-queue-controller`, `security-response-controller`, `agent-proposer` |

The threat model defines **what the evidence must show**: every web
request was authenticated, every merge was authorised, every PR open
was within scope.

## 3. Evidence source catalogue (every event the auditor might request)

Each evidence source has a stable name, a JSONL schema, a retention
window, and a list of control families it satisfies.

### 3.1 Rank-0 gate results (PCI-DSS Req 6, ISO 27001 A.8.9, ISO 9001 8.5.1, SOC 2 CC8.1)

Source: `benchmarks/collect_evidence.sh` (Phase 1 wiring — see §7.3).

```jsonc
{
  "kind": "rank0_gate",
  "ts": "2026-01-15T03:21:44.123Z",
  "commit": "afe9804f5c7cab4eec7f00e84fa5f9279334ca70",
  "gate": "cargo-test",
  "result": "ok",
  "tests_run": 176,
  "tests_passed": 176,
  "duration_ms": 18420,
  "runner": "ci",
  "signing_key_id": "ml-dsa-87:01ARZ3NDEKTSV4RRFFQ69G5FAV6"
}
```

Retention: 7 years (object lock in S3). This is the **change-management
evidence** under every framework.

### 3.2 Authorizer verdicts (ISO 27001 A.5.15 / A.8.2, SOC 2 CC6.1, ISO 42001 A.6.2.2)

Source: `caretaker_domain::authorize::Authorizer::authorize` already
emits a `tracing::instrument` span. Phase 1 wiring (§7.1) extends that
span with a JSONL sink.

```jsonc
{
  "kind": "authorize_verdict",
  "ts": "2026-01-15T03:21:50.444Z",
  "principal": "merge-queue-controller",
  "action": "merge",
  "tenant_id": "tenant_01CARETAKERBENAUTHTESTTENANT0AAAAA",
  "repository_id": "repo_01CARETAKERBENAUTHTESTREPO0AAAAAA",
  "change_id": "chg_01CARETAKERBENAUTHTESTCHG0AAAAAAA",
  "decision": "deny",
  "reason": "Tier-0 repos require human merge approval",
  "policy_digest": "sha256:tier0-deny",
  "authorizer": "CedarStubAuthorizer"
}
```

Retention: 7 years (Tier-0) / 1 year (Tier-1+) — Tier-0 merges must be
deny-by-default; the audit trail proves it.

### 3.3 Threat-intel rejections (ISO 27001 A.5.24, SOC 2 CC7.4, PCI-DSS Req 11)

Source: `caretakerd::threats::ThreatIntel::check` already emits a
`tracing::warn!` on rejection.

```jsonc
{
  "kind": "threat_intel_rejection",
  "ts": "2026-01-15T03:21:51.222Z",
  "path": "../etc/passwd",
  "delivery_id": "delivery-uuid",
  "rejection": "InvalidPath",
  "peer": "172.19.0.5",
  "user_agent": "GitHub-Hookshot/abc123"
}
```

Retention: 1 year. The threat-intel layer is the active-monitoring
control for `PCI-DSS Req 11.5` (intrusion detection).

### 3.4 Cargo-advisory results (PCI-DSS Req 6.3, ISO 27001 A.8.8, ISO 42001 A.10.4)

Source: `cargo audit` running on every CI build, plus on every
reconciliation tick.

```jsonc
{
  "kind": "cargo_audit",
  "ts": "2026-01-15T03:21:48.000Z",
  "vuln_count": 0,
  "advisory_count": 1268,
  "graph_size": 309,
  "result": "clean",
  "advisories": []
}
```

Retention: 7 years. The `vuln_count=0` field satisfies `PCI-DSS Req 6.3.3`
(documented quarterly vulnerability scans) automatically.

### 3.5 Cargo-deny results (PCI-DSS Req 6.3.1, ISO 27001 A.8.9)

Source: `cargo deny check advisories bans licenses sources` (already
passing as a rank-0 gate). Phase 1 wiring emits the JSONL.

```jsonc
{
  "kind": "cargo_deny",
  "ts": "2026-01-15T03:21:48.500Z",
  "advisories": "ok",
  "bans": "ok",
  "licenses": "ok",
  "sources": "ok",
  "license_overrides": [
    { "crate": "apeiron", "license": "GPL-3.0-or-later",
      "reason": "transitive dep of hashtrinity; not redistributed" },
    { "crate": "indymilter", "license": "GPL-3.0-or-later",
      "reason": "transitive dep of sangsec; not redistributed" }
  ]
}
```

Retention: 7 years. The license overrides satisfy `PCI-DSS Req 6.3.3` and
ISO 27001 A.5.31 (legal/regulatory).

### 3.6 Webhook deliveries (PCI-DSS Req 10, ISO 27001 A.8.15, SOC 2 CC7.2)

Source: `caretakerd::webhook::receive` (already exists). Phase 1
wiring adds a JSONL event after successful normalisation.

```jsonc
{
  "kind": "webhook_delivery",
  "ts": "2026-01-15T03:21:51.999Z",
  "path": "github-prod",
  "delivery_id": "delivery-uuid",
  "peer": "140.82.114.4",
  "event_kind": "pull_request",
  "outcome": "normalised",
  "events_emitted": 1,
  "authorizer_decision": "allow"
}
```

Retention: 1 year. This is the **access-log evidence** under every
framework.

### 3.7 Merge attempts (PCI-DSS Req 10.5.1, ISO 27001 A.8.15, SOC 2 CC7.3)

Source: `caretaker_merge::candidate::CandidateEngine::authorise_merge`.

```jsonc
{
  "kind": "merge_attempt",
  "ts": "2026-01-15T03:22:01.123Z",
  "principal": "merge-queue-controller",
  "tenant_id": "tenant_01ABC",
  "repository_id": "webfold-ai/sandboxes",
  "change_id": "chg_01ABC",
  "candidate_sha": "1111111111111111111111111111111111111111",
  "expected_head_sha": "2222222222222222222222222222222222222222",
  "expected_base_sha": "3333333333333333333333333333333333333333",
  "decision": "allow",
  "policy_digest": "sha256:cedar-stub-v1",
  "tier": "tier-1"
}
```

Retention: 7 years. This is the **processing-integrity evidence** (SOC 2
PI1.1) and the **change-management evidence** under every framework.

### 3.8 Token-redaction events (ISO 27001 A.8.24, SOC 2 CC6.1, PCI-DSS Req 3.4)

Source: `caretaker_domain::redact::*` (already exists; Phase 1 wiring
emits the event when redaction happens).

```jsonc
{
  "kind": "redaction",
  "ts": "2026-01-15T03:22:02.000Z",
  "field_name": "gitea_token",
  "shape": "Option<String>",
  "actor": "RunForgeConfig::fmt"
}
```

Retention: 1 year. Note: the redacted token value is **never** recorded
in the event — only the field name. This satisfies `PCI-DSS Req 3.4`
(render PAN unreadable wherever stored).

### 3.9 Benches (ISO 9001 9.1.1, SOC 2 CC7.2)

Source: criterion.rs benches (Phase 1) and `spbench`
(spbench — Webfold's CodSpeed fork) in Phase 2. The bench results
flow through `benchmarks/spbench_evidence.sh` which writes
signed `BenchResult` events into the JSONL stream.

```jsonc
{
  "kind": "bench",
  "ts": "2026-01-15T03:22:05.000Z",
  "commit": "afe9804f...",
  "bench": "bench_candidate",
  "variant": "default",
  "n": 10,
  "ns_per_op": 524.72,
  "stddev_ns": 12.3,
  "sample_size": 10,
  "measurement_time_s": 2.0,
  "spbench_run_id": "afe9804:215948"
}
```

When a baseline is passed (`--base <run-id>`), the script also
emits `baseline_run_id` and `drift_pct`:

```jsonc
{
  "kind": "bench",
  ...
  "spbench_run_id": "afe9804:268534",
  "baseline_run_id": "6f3d4ea:267828",
  "drift_pct": -12.7390
}
```

The SLO gate (`benchmarks/spbench_slo_gate.sh`) reads the current
JSONL stream + a baseline file, computes per-bench drift, fails
the run when any bench regresses > ±10% (configurable via
`CARETAKER_SLO_DRIFT_PCT`), and emits a `Rank0GateResult` recording
the verdict so the auditor's stream shows the SLO check ran.

Retention: 90 days for `BenchResult` events; the underlying spbench
records in `~/.spbench/db/runs/` are retained 1 year (the
iotadb store; cross-region replication per `infra/evidence-retention.tf`
applies if the bucket is wired up).

#### Why spbench and not raw criterion

criterion's `target/criterion/*/new/estimates.json` is a nested
directory of nested JSON files; the walltime numbers have ~20%
variance between runs because they measure real time including
syscalls and cache misses. The auditor's SLO-drift question is
"did the bench regress, or did the host machine hiccup?" —
criterion alone can't answer it.

spbench's simulation mode is deterministic CPU simulation with
<1% variance: yesterday's bench and today's bench compare
cleanly. Combined with spbench's built-in regression detection
(>10% drift = CI fail), the SLO contract is automated. The
Webfold integration also stores results in iotadb (the same
append-only store the evidence spec recommends), giving us "one
store for compliance retention".

### 3.10 Reconcile ticks (ISO 9001 9.1.1, SOC 2 CC7.2)

Source: `caretakerd::run_reconciliation`.

```jsonc
{
  "kind": "reconcile_tick",
  "ts": "2026-01-15T03:25:00.001Z",
  "repos": 27,
  "webhook_deliveries": 0,
  "duration_ms": 145
}
```

Retention: 30 days. The tick cadence is the **availability evidence**.

### 3.11 Review publication policy decisions

Source: `caretakerd` review-summary publication gate. Records both Telos
policy and caretaker authorization outcomes, bound to the review run and the
exact base/head commit pair. The event is emitted to the configured signed
evidence sink before the forge comment is attempted.

```jsonc
{
  "kind": "review_policy_decision",
  "ts": "2026-09-27T00:00:00.000Z",
  "review_run_id": "review-run-id",
  "tenant_id": "tenant-id",
  "repository_id": "repository-id",
  "change_id": "change-id",
  "base_sha": "base-commit",
  "head_sha": "head-commit",
  "action": "caretaker.review.publish_summary",
  "telos_allowed": false,
  "telos_reason": "default deny",
  "telos_policy_versions": {},
  "caretaker_allowed": true,
  "caretaker_reason": "authorized",
  "caretaker_policy_digest": "sha256:policy-digest",
  "allowed": false
}
```

No event is emitted when the optional `telos-review` feature is disabled,
because publication is then unavailable.

### 3.12 Review model usage

Source: `caretakerd` after each completed general or security-specialist
model pass. The event records token counts when the gateway supplies them,
along with the model purpose and exact reviewed head SHA. It intentionally
contains no prompt, diff, finding text, API key, or source content.

```jsonc
{
  "kind": "review_model_usage",
  "ts": "2026-09-27T00:00:00Z",
  "review_run_id": "review-run-id",
  "repository_id": "repository-id",
  "change_id": "change-id",
  "head_sha": "reviewed-head",
  "purpose": "security",
  "model": "gateway/security-small",
  "prompt_tokens": 1200,
  "completion_tokens": 180
}
```

These are usage records, not price claims; provider pricing and cache billing
are outside this event schema.

### 3.13 Forge-transport benchmark results (forgemark)

Source: `benchmarks/forgemark_evidence.sh`, which runs (or ingests the
result document of) [`forgemark`](https://github.com/entireio/forgemark),
the external smart-HTTP forge throughput benchmark. One event per
measured concurrency level. §3.9 measures caretaker; this measures the
forge underneath it, so a throughput regression can be attributed to the
right layer instead of guessed at.

The event carries the forge origin, the strategy, the concurrency level,
the measured window, ops/s, latency percentiles, and the ok / CAS /
error counts. It never carries a credential: forgemark authenticates out
of band, and the projection **rejects** (not redacts) any result document
whose target is not a bare `scheme://host[:port]` origin.

```jsonc
{
  "kind": "forge_bench",
  "ts": "2026-10-05T06:31:44.366Z",
  "commit": "81f240dc330c0b28721e6152fb6d8961efe11d60",
  "run_id": "fmdlwovyx1gxc9",
  "strategy": "branch",
  "target": "https://github.com",
  "concurrency": 4,
  "repos": 1,
  "window_sec": 30,
  "ops_per_sec": 1.9333333333333333,
  "p50_ms": 1190.143496,
  "p95_ms": 1261.419892,
  "p99_ms": 1301.902669,
  "max_ms": 1301.902669,
  "attempts": 99,
  "ok": 58,
  "cas_failures": 0,
  "errors": 41,
  "commit_files": "1-10 x 2048B",
  "top_errors": [{ "message": "push: command error on <ref> failed", "count": 35 }]
}
```

The numbers above are a real run against github.com from a workstation
~1.2 s round-trip away; they measure the network path as much as the
forge, and `docs/forgemark-integration.md` says so explicitly. A
forge-transport figure is only a ceiling when the generator runs next to
the forge.


### 3.14 Runner git requests (`runner_git`)

Source: the runner-facing git endpoint of `caretakerd` ([design](runner-git-endpoint.md)). One event per
request to `/git/v1/…`, allowed or denied, including requests that never authenticated. The event
carries the lease tenant and principal (`subject:<sub>` or `key:<id>`), the repository slug, the
work-order id, the operation, the refs a push named (sanitised and bounded), the outcome, a **fixed
reason code**, the HTTP status and the request bytes. It never carries a bearer, a lease key, a forge
credential or any text the forge returned.

```jsonc
{
  "kind": "runner_git",
  "ts": "2026-12-05T10:00:00Z",
  "tenant_id": "tenant-a",
  "principal": "key:k_9f2c",
  "repository": "repo-1",
  "work_order_id": "wo-1",
  "operation": "receive_pack",
  "refs": ["refs/heads/run/wo-1/attempt-1"],
  "outcome": "allowed",
  "reason": "ok",
  "status": 200,
  "bytes_in": 18342
}
```

### 3.15 Harness-policy records (`policy_apply`)

Source: `caretakerctl policy sign | apply` ([policy.md](policy.md); Operately T3). One event each time a reviewed
harness policy artefact is signed into the evidence stream or applied, and one per **recorded refusal** (an
unreviewed change, an unsigned or untrusted record, bytes that are not the signed bytes). It carries the actor
(`service:<principal>` or `human_<handle>`), the repository's origin (or `-`), the commit the review check
judged, **the review basis** (`review_basis`: `pull-request-approval`, `none` or `unverifiable`; for a review,
the pull request number, its merge commit, the approving login and the review id in `pr_number`, `pr_merge_commit`,
`pr_reviewer`, `pr_review_id`), the artefact's content digest, the reviewed change's diff digest, the outcome
(`signed`, `applied`, `refused`), a **fixed reason code**, and the two links of the digest chain
(`previous_record_digest`, `previous_policy_digest`). It never carries a credential. The stream line is the same bytes `JsonlFileSink`
writes, so `caretakerctl evidence verify` reads a policy stream.

```jsonc
{
  "kind": "policy_apply",
  "ts": "2026-12-17T21:00:00Z",
  "outcome": "applied",
  "reason": "ok",
  "detail": "the signed, reviewed artefact is applied",
  "command": "apply",
  "actor": "service:policy-evaluator",
  "repository": "https://github.com/webfold-ai/caretaker.git",
  "commit": "01944d7c1d2e3f405162738495061728394a5b6c",
  "review_basis": "pull-request-approval",
  "pr_number": "122",
  "pr_merge_commit": "01944d7c1d2e3f405162738495061728394a5b6c",
  "pr_reviewer": "reviewer-one",
  "pr_review_id": "11",
  "policy_path": "policy/harness-policy.toml",
  "policy_digest": "sha256:…",
  "diff_digest": "sha256:…",
  "previous_policy_digest": "-",
  "previous_record_digest": "sha256:…"
}
```

## 4. Access-control matrix (the heart of the spec)

Every control framework asks "who can do what". Here is the canonical
mapping. The proof is `caretaker-domain/src/authorize.rs::Principal`
+ the Tier-0 deny-list in `caretaker-policy/src/authorize.rs`.

| Resource | Read | Write | Admin |
|---|---|---|---|
| `POST /webhooks/{path}` | anonymous (signature-gated) | `forge-status-writer` (PR comments), `security-response-controller` (urgent PRs), `agent-proposer` (drafts) | `merge-queue-controller` (only on Tier-2/3) |
| `POST /webhooks/{path}` for Tier-0 | anonymous | **no one** — Tier-0 refuses bot merges (deny-by-default) | **human-only** (out-of-band approval) |
| evidence store (iotadb) | `policy-evaluator`, `security-response-controller` | `merge-queue-controller` | `security-response-controller` (with audit-log integrity check) |
| policy bundle | `policy-evaluator` | `merge-queue-controller` (with `PersistedExceptionGrant`) | `merge-queue-controller` (with audit-log integrity check) |
| daemon binary | `agent-proposer` (read), `policy-evaluator` (read) | `merge-queue-controller` (deployed via CI) | `merge-queue-controller` |

## 5. PCI-DSS scope determination

**SAQ A applies.** caretaker does not store, process, or transmit
any cardholder data. All payment UI is hosted by Stripe
(Stripe Checkout, Stripe Elements, or Stripe.js with iframe
tokenisation). The **only** reason we're in PCI scope at all is the
**implicit** chain: a breach of caretaker could enable an attacker to
manipulate dependency-update PRs that touch code in a tier-0 service
that handles Stripe webhooks.

What this means in practice:

- **Req 6.3** (vulnerability management) — `cargo audit` running on every
  CI build, with results emitted to the evidence stream (§3.4).
- **Req 6.4** (change management) — PRs to `webfold-ai/caretaker` require
  passing the rank-0 gates; the gate results stream to evidence
  (§3.1).
- **Req 7** (access control) — CedarStubAuthorizer + Tier-0 deny-list
  (§4); every decision streams to evidence (§3.2).
- **Req 8** (identification) — every webhook delivery carries the
  forge-side principal in the X-GitHub-* / X-Gitlab-* header, recorded
  in evidence (§3.6).
- **Req 10** (logging) — JSONL event log (§1); retention 7 years for
  Tier-0 / 1 year otherwise.
- **Req 11** (testing) — 176-test suite, 8 criterion benches, weekly
  `cargo audit` + `cargo deny check` runs (§3.4, §3.5).
- **Req 12** (security policy) — `docs/security-policy.md` is the
  authoritative policy; updated quarterly.

What we **do not** need to do for SAQ A: full data-flow mapping of
cardholder data, encryption at rest of cardholder data, key-rotation
procedures for cardholder encryption, quarterly ASV scans. Stripe
covers those.

## 6. ISO 27001:2022 — Statement of Applicability

The ISMS scope is the 19-crate caretaker workspace + the Webfold
substrate it depends on. Each Annex A control in the 2022 revision
maps to a caretaker component below. **N/A** means "covered by Stripe
out of scope" or "covered by the platform" (GitLab ops, AWS account
security).

### 6.1 Applicable controls

| Annex A | Title | Status | Caretaker component |
|---|---|---|---|
| 5.1 | Policies for information security | Applicable | `docs/security-policy.md`, this spec |
| 5.2 | Information security roles & responsibilities | Applicable | `Principal` enum in `caretaker-domain`; principal-split matrix §4 |
| 5.3 | Segregation of duties | Applicable | Tier-0 requires two-eyes; `merge-queue-controller` cannot edit policy |
| 5.7 | Threat intelligence | Applicable | `caretakerd::threats::ThreatIntel` |
| 5.15 | Access control | Applicable | `CedarStubAuthorizer`, `DenyAllAuthorizer` sentinel, Tier-0 deny |
| 5.19 | Information security in supplier relationships | Applicable | Webfold substrate lock + `cargo deny` exceptions |
| 5.23 | Information security for use of cloud services | Partial | Stripe + AWS; caretaker's part = token lifecycle |
| 5.24 | Information security incident management | Applicable | threat-intel layer's deny-log; `reaper_expired` in waiver registry |
| 5.30 | ICT readiness for business continuity | N/A | caretaker is single-region; platform-level concern |
| 6.1 | Screening | N/A | platform-level HR |
| 6.3 | Information security awareness & education | Partial | AGENTS.md, this spec |
| 6.6 | Confidentiality / non-disclosure agreements | Applicable | Token-redaction tests (5 in `caretaker-domain/tests/`) |
| 6.8 | Information security event reporting | Applicable | threat-intel deny-log, authorizer verdicts |
| 7.1 | Physical / environmental | N/A | platform-level |
| 7.4 | Physical security monitoring | N/A | platform-level |
| 7.9 | Security of assets off-premises | N/A | caretaker is a daemon, no off-prem assets |
| 7.10 | Secure disposal of assets | N/A | platform-level |
| 7.12 | Cabling security | N/A | platform-level |
| 7.13 | Equipment maintenance | N/A | platform-level |
| 7.14 | Secure disposal / re-use of equipment | N/A | platform-level |
| 8.1 | User endpoint devices | N/A | platform-level |
| 8.2 | Privileged access rights | Applicable | Tier-0 deny-list, principal split |
| 8.3 | Information access restriction | Applicable | CedarStubAuthorizer + DenyAllAuthorizer sentinel |
| 8.5 | Secure authentication | Applicable | HMAC-SHA256, X-Gitlab-Token constant-time compare |
| 8.6 | Capacity management | Applicable | benches + reconciliation cadence |
| 8.7 | Protection against malware | Applicable | `cargo audit` + `cargo deny` |
| 8.8 | Management of technical vulnerabilities | Applicable | `cargo audit` weekly, `cargo deny` per build |
| 8.9 | Configuration management | Applicable | rank-0 gates + `deny.toml` |
| 8.10 | Information deletion | Applicable | `reexpired` in waiver registry |
| 8.11 | Data masking | Applicable | `caretaker_domain::redact::*` |
| 8.12 | Data leakage prevention | Applicable | custom Debug on credential structs |
| 8.14 | Redundancy | Partial | platform-level failover |
| 8.15 | Logging | Applicable | §1, §3 |
| 8.16 | Monitoring activities | Applicable | reconciliation tick + threat-intel |
| 8.17 | Clock synchronization | Applicable | `tracing-subscriber` uses `Utc::now()` |
| 8.18 | Privileged utility programs | N/A | not used |
| 8.19 | Installation of software on operational systems | Applicable | CI-based deployment; rank-0 gates on every deploy |
| 8.20 | Networks security | Applicable | bind 0.0.0.0 only when explicitly enabled; threat-intel layer validates paths |
| 8.21 | Security of network services | Applicable | threat-intel rate limit + replay guard |
| 8.22 | Segregation of networks | N/A | platform-level |
| 8.23 | Web filtering | Partial | threat-intel layer validates webhook paths |
| 8.24 | Use of cryptography | Applicable | HMAC-SHA256, redact_token, `XxHash32` content-hash for license clarification |
| 8.25 | Secure development life cycle | Applicable | AGENTS.md rank-0 floor |
| 8.26 | Application security requirements | Applicable | rank-0 gates + threat-intel layer |
| 8.27 | Secure system architecture & engineering | Applicable | `docs/architecture.md`, `docs/security-policy.md` |
| 8.28 | Secure coding | Applicable | AGENTS.md "no unsafe, no unwrap in libraries" + clippy set |
| 8.29 | Security testing in development & acceptance | Applicable | 176-test suite + 8 benches + cargo audit |
| 8.30 | Outsourced development | N/A | Webfold substrate is open-source; no contractor access |
| 8.31 | Separation of development / test / production | Applicable | Tier-aware merge authority; test benches in `caretaker-bench` |
| 8.32 | Change management | Applicable | rank-0 gates + PR template |
| 8.33 | Test information | Applicable | `cargo test --workspace` results stream to evidence (§3.1) |
| 8.34 | Protection during audit testing | Applicable | merge-candidate SHA preconditions (§3.7) |
| 8.35 | Independent review of information security | Partial | external pen-test annually; platform-level |

## 7. ISO 42001:2023 — AI Management System

caretaker is an AI system per ISO/IEC 22989. The agent subsystem that
reads plans, opens PRs, and proposes merges is the AI component. The
rest of the daemon (webhook receiver, planner, verifier, merge
engine) is deterministic code.

### 7.1 Lifecycle mapping

| ISO/IEC 42001 stage | Caretaker component |
|---|---|
| 6.1.2 AI policy | this spec |
| 6.2.2 AI roles | `Principal` enum + principal-split §4 |
| A.5.2 AI policy | `docs/security-policy.md`, this spec |
| A.6.2.2 AI roles | principal-split §4 |
| A.6.4 AI impact assessment | §7.3 risk register |
| A.7.4 AI third-party | Webfold substrate lock + `cargo deny` exceptions |
| A.8.4 AI risk assessment | §7.3 |
| A.8.6 AI audit logging | §3 evidence catalogue |
| A.8.25 AI secure coding | AGENTS.md floor |
| A.9.4 AI system lifecycle | `caretakerd::run` orchestration |
| A.10.4 AI data | evidence stream §3 (data lineage through merge events) |
| A.11.4 AI third-party monitoring | Webfold substrate monitoring |
| A.12.4 AI transparency | §7.4 disclosure obligations |

### 7.2 Risk register (AI-specific)

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Prompt-injection against agent-proposer | Medium | High (Tier-0 PR) | `agent-proposer` cannot merge; only drafts; Tier-0 deny-list |
| Model supply-chain (Webfold substrate) | Low | Critical | `cargo deny` + substrate lock; `caretaker-domain/src/redact.rs` exempts nothing |
| Training-data poisoning | Low | High | No fine-tuning by caretaker; only pre-trained model output |
| Bias in dependency selection | Medium | Medium | `caretaker-planner::choose_target` rules are explicit; `InMemoryPolicy` audit-able |
| Automated-decision explainability | High | Medium | Every `NormalisedEvent` carries full provenance (canonical-form) |
| Tier-0 bypass via misclassification | Low | Critical | `Criticality` is inventory-derived, not policy-derived |

### 7.3 Risk treatment

Each risk above maps to a control:

- Prompt injection → `Authorizer::authorize` + `action = Action::OpenOrUpdateChange` denied for `Action::Merge`
- Model supply chain → `cargo deny` + `cargo audit` rank-0 gates
- Training-data poisoning → out-of-scope (no fine-tuning)
- Bias → auditable policy rules
- Explainability → every event carries provenance
- Misclassification → inventory tier is independent of policy bundle

### 7.4 Transparency obligations

caretaker publishes, in the repo:

- `docs/architecture.md` (the model — which crates, what they do)
- `docs/security-policy.md` (the security floor)
- `docs/COMPLIANCE.md` (this spec)
- The event log (per §3)

## 8. ISO 9001:2015 — Quality Management System

caretaker's QMS scope is the 19-crate workspace. Quality objectives:

| Objective | Measurement |
|---|---|
| Zero rank-0 gate failures in production | §3.1 |
| All 8 benches green within 10% of SLO | §3.9 |
| All 176 tests pass | §3.1 (`tests_run == tests_passed`) |
| Threat-intel layer rejects malformed payloads | §3.3 |
| Tier-0 deny-list active | §3.2 |

Process map:

1. **Code review** — PRs require 1 reviewer + rank-0 gates (§3.1)
2. **Release** — every release carries the evidence pack for the
   release window
3. **Change management** — `cargo deny` exceptions are documented (§3.5)
4. **Incident response** — threat-intel deny-log (§3.3)
5. **Customer satisfaction** — support channel feedback → corrective
   action → rank-0 gate regression test

## 9. SOC 2 Type 2 — Trust Services Criteria

Type 2 audit window: 12 months rolling. The evidence stream produces
the per-window report:

- **Security (CC6.1–CC6.8)**: access control (Authorizer), authentication
  (HMAC), transmission confidentiality (TLS via the platform), malicious
  software prevention (`cargo audit` + `cargo deny`), vulnerability
  management (weekly scans), monitoring (reconciliation tick + threat-intel).
- **Availability (CC7.1–CC7.5)**: capacity (bench numbers), environment
  (rank-0 gates), monitoring (reconciliation tick + threat-intel),
  incident response (threat-intel deny-log).
- **Confidentiality (CC9.1–CC9.2)**: confidential information
  identification (`caretaker_domain::redact::*`), disposal (waiver
  reaper).
- **Processing Integrity (CC7.3, CC7.4)**: input validation (threat-intel
  layer), output accuracy (every event carries provenance).
- **Privacy (CC8.1)**: **out of scope** — caretaker does not process PII.

## 10. Operational runbook for an auditor

### 10.1 PCI-DSS (QSA)

Request: "Show me access to /webhooks/* for the last 90 days."

Response time: 30 seconds.

Command:

```bash
$ caretakerctl evidence ls \
    --since 2025-01-01 --until 2025-03-31 \
    --kind webhook_delivery \
    --format json
```

Output: ~30 JSONL lines per active forge per week, each with
`path`, `delivery_id`, `peer`, `event_kind`, `outcome`,
`authorizer_decision`.

### 10.2 ISO 27001 audit

Request: "Show me the cryptographic module review."

Response time: 5 minutes.

Command: open `caretaker-domain/src/redact.rs` (the secret-redaction
module) + the 5 redact-proof integration tests. Each control's
satisfaction is mapped in §6.1.

### 10.3 ISO 42001 audit

Request: "Show me the AI risk register and treatment plan."

Response time: 1 minute.

Command: open §7.2 and §7.3.

### 10.4 SOC 2 Type 2 (12-month window)

Request: "Show me the change-management evidence for the audit window."

Response time: 5 minutes.

Command: `git log --since 2025-01-01 --until 2025-12-31 webfold-ai/caretaker`
correlated with `caretakerctl evidence ls --kind rank0_gate --since ...`
to verify each PR passed the rank-0 gates.

### 10.5 ISO 9001 audit

Request: "Show me the process for handling customer-reported defects."

Response time: 5 minutes.

Command: open `docs/PLAN.md` (the "History" section) + the rank-0 gate
evidence for any commit labelled `fix:` or `bug:`.

## 11. Concrete instrumentation roadmap

This is the section the engineers will execute. Each row is a
discrete piece of work; together they produce the evidence catalogue
of §3.

### 11.1 New module: `caretaker-evidence`

Path: `caretaker-evidence/src/lib.rs`.

```rust
//! Append-only evidence store. Every event the auditor might
//! request (per `docs/COMPLIANCE.md` §3) flows through here.

pub trait EventSink: Send + Sync {
    fn emit(&self, event: &EvidenceEvent) -> Result<(), EvidenceError>;
}

pub enum EvidenceEvent {
    Rank0Gate(Rank0GateResult),
    AuthorizerVerdict(AuthorizerVerdict),
    ThreatIntelRejection(ThreatIntelRejection),
    WebhookDelivery(WebhookDelivery),
    MergeAttempt(MergeAttempt),
    CargoAuditResult(CargoAuditResult),
    CargoDenyResult(CargoDenyResult),
    Redaction(RedactionEvent),
    BenchResult(BenchResult),
    ReconcileTick(ReconcileTickResult),
}
```

Plus two implementations:

- `StdoutJsonlSink` (Phase 1; writes to `tracing` so existing CI catches it)
- `IotadbSink` (Phase 2; writes to `iotadb::Client::append_row`)

### 11.2 File-level changes (Phase 1, ~150 LOC)

| File | Change |
|---|---|
| `caretaker-evidence/Cargo.toml` | new crate; deps `caretaker-domain`, `serde`, `serde_json`, `chrono`, `tracing` |
| `caretaker-evidence/src/lib.rs` | trait + enum + StdoutJsonlSink |
| `caretaker-evidence/src/sink.rs` | JSONL serialisation |
| `caretaker-evidence/tests/integration.rs` | round-trip the schema |
| `caretaker-domain/Cargo.toml` | depend on `caretaker-evidence` |
| `caretaker-domain/src/authorize.rs` | call `evidence::emit(AuthorizerVerdict)` after each `authorize()` |
| `caretaker-merge/src/candidate.rs` | call `evidence::emit(MergeAttempt)` after `authorise_merge()` |
| `caretakerd/src/webhook.rs` | call `evidence::emit(ThreatIntelRejection)` and `evidence::emit(WebhookDelivery)` |
| `caretakerd/src/main.rs` | wire `evidence::StdoutJsonlSink` into `init_tracing()` via a custom tracing layer |
| `benchmarks/collect_evidence.sh` | new — runs the rank-0 gates and emits the JSONL |

### 11.3 Phase 2 (~200 LOC)

- `caretaker-evidence/src/sink_iotadb.rs` — opens a `iotadb::Client`,
  writes each event as a row; uses `append-only` mode
- `benchmarks/rotate_evidence.sh` — daily cron job: rotate stdout-JSONL
  to S3, then delete the local file
- `benchmarks/retention_apply.sh` — S3 lifecycle policy with 7-year
  object lock
- `caretaker-evidence/src/verify.rs` — offline signature verification
  helper (`Verifier`) for operators and auditors
- `caretakerctl evidence verify <log> --keys-dir <pem-dir>` — exit-2 on
  any defect; trusted public keys live as `keys/<signing_key_id>.pem`

### 11.4 Audit-log signature verification

Every event is signed at emit time with an ML-DSA-87 (FIPS 204) key whose id
(`ml-dsa-87:<blake3-prefix>`) is recorded on each line. Operators
publish the trusted public keys as `keys/<id>.pem` in the same
directory an auditor pulls; verification is then:

```bash
$ caretakerctl evidence verify audit-2026-01.jsonl --keys-dir ./keys
audit log verification: 12453 inspected, 12453 verified, 0 errors
observed key ids:
  - ml-dsa-87:5b1e2c4f9d7a
```

Defects (parse errors, unknown `signing_key_id`, signature mismatch)
each exit non-zero with a per-line diagnostic. The helper is
transport-free (`BufRead`) and reusable for any JSONL stream that
contains `SignedEvidence` records (file, network, in-memory).

### 11.5 Compliance report generator

`benchmarks/compliance_report.sh` reads the JSONL stream and emits a
Markdown report that maps to §3 and to the controls in §6/§7/§8/§9:

```bash
$ benchmarks/compliance_report.sh \
    --file /var/log/caretaker/evidence.jsonl \
    --since 2025-01-01 \
    --keys-dir /etc/caretaker/keys/ \
    --out reports/2025-Q1.md
```

The report covers: §3.1 rank-0 gate pass rates, §3.2 authorizer deny
counts per principal, §3.3 hot threat-intel rejection styles, §3.7
merge attempts grouped by tier, §3.10 reconcile-tick count, and the
set of observed signing-key ids (sanity check that no rogue key was
used during the window). The `--keys-dir` flag invokes
`caretakerctl evidence verify` first and refuses to emit the report
if signatures don't verify. The script's jq/python fallback path is
tested in `caretaker-evidence/tests/compliance_report.rs`.

### 11.5 Phase 3

- Real-time alerting: a SIEM (Splunk/Datadog) consumer of the JSONL
  stream (see §11.6 for the integration contract)
- Quarterly external audit: walk the evidence store, produce the
  report per §10

### 11.6 SIEM integration contract

Caretaker's evidence stream is the canonical event ledger for every
PCI-DSS, ISO 27001/9001/42001, and SOC 2 control in §3. Phase-3 audit
practice is to subscribe a SIEM (Splunk, Datadog, Elastic, Sumo
Logic) to the stream in real time and to correlate it with
infrastructure telemetry. The integration is intentionally minimal
so any of the four SIEMs above can plug in without code changes.

**Transport.** The recommended transport is **AWS S3 + SNS/SQS**.
The evidence pipeline emits `s3:GetObject` notifications when new
JSONL files land; the SIEM consumes the file + the SNS pointer and
parses each line as a `SignedEvidence` record. This avoids locking
caretaker's hot path to a single SIEM vendor and gives the auditor
the same raw files the SIEM ingested (so the two cannot drift).

**Allowed queryable fields** (the SIEM MUST index every one of them):

| SIEM field | Source | Notes |
|---|---|---|
| `timestamp` | `ts` field of each event | UTC, ISO 8601 |
| `event_kind` | `kind` enum tag | One of the ten documented kinds |
| `principal` | where present (AuthorizerVerdict, MergeAttempt, Redaction) | always pre-redacted |
| `tenant_id` | where present | UUIDv7-style |
| `repository_id` | where present | `forge/namespace/name` |
| `decision` | where present (`allow`/`deny`) | `AuthorizerVerdict`, `MergeAttempt`, `ThreatIntelRejection` |
| `tier` | where present | `tier-0` / `tier-1` / `tier-2` / `tier-3` |
| `signing_key_id` | top-level on each line | the ML-DSA-87 key id that signed this event |
| `signature` | top-level on each line | hex-encoded ML-DSA-87 signature |
| `merkle_root` | top-level on each line | blake3 chain hash (Phase 2) |

**Mandatory alerts.** The SIEM MUST fire on each of these conditions.
Each maps to a control in §3 and produces an entry in
`docs/alerts/`:

| Alert | Trigger | Sev | Compliance control |
|---|---|---|---|
| `ti-permit-t0` | an `Action::Merge` is `allow`-ed on a Tier-0 repository without `human_review_required: true` in `principal` | critical | §3.7, PCI Req 7 |
| `authz-burst` | ≥ 5 `AuthorizerVerdict` `deny` events in 60s for the same `principal` | high | §3.2, SOC 2 CC7.3 |
| `path-guard-storm` | ≥ 10 `ThreatIntelRejection::InvalidPath` in 5 min from any source IP | high | §3.3, PCI Req 11 |
| `gate-fail-cycle` | ≥ 3 `Rank0Gate` events with `result=fail` for the same `gate` within an hour | high | §3.1, ISO 27001 A.8.32 |
| `token-leak-probe` | a `RedactionEvent` whose `shape` is `bearer_token` (i.e., a value shaped like a bearer token made it to the redaction layer, instead of being redacted upstream) | critical | §3.8, PCI Req 3 |
| `cross-region-drift` | the cross-region evidence replication's last successful sync is older than the SIEM's `SLA` threshold (default: 15 min) | medium | §5.5, SOC 2 CC7.2 |

The drift checker is `benchmarks/replication_drift_check.sh` (cron every
15 min; tests in `caretaker-evidence/tests/replication_drift_check.rs`).
The S3 layout + cross-region replication is fully defined in
`infra/evidence-retention.tf` with object-lock on both primary and
secondary buckets.
| `signing-key-rotate` | a new `signing_key_id` appears in the SIEM that's NOT in the `keys/` registry (configured as `keys_dir` for `caretakerctl evidence verify`) | critical | §11.4, ISO 27001 A.8.24 |
| `inventory-t0-bypass` | `--strict-tier0` was disabled at daemon startup (logs `inventory loaded but --strict-tier0 is off`) | medium | §18, PCI Req 7 |

**Retention.** The SIEM MUST retain events for at least 13 months
(tier-aware overrides in §3 allow 7 years for Tier-0). Cold storage
of the raw JSONL in S3 is authoritative; the SIEM's index is a
derived view and is permitted to drop granularity below 1 second.

**Verifying the SIEM.** Each quarter, run
`caretakerctl evidence verify <siem-export.jsonl> --keys-dir keys/`
against a SIEM-exported JSONL to confirm the SIEM is reading the
audit log byte-for-byte. Any deviation between SIEM events and the
raw JSONL triggers a `siem-drift` ticket for the operator.

**Reference deployment (Datadog + S3).** A working minimum:

```hcl
# infra/siem-datadog.tf — the file uploaded to platform-iac as part
# of the SIEM rollout.
module "siem_datadog" {
  source  = "twn-modules/siem/datadog"
  version = "0.1.0"
  ingest_bucket = module.evidence_s3.bucket
  sns_topic_arn = aws_sns_topic.evidence.id
  alert_pager   = var.pagerduty_critical
}
```

The integration MUST be tested end-to-end in the same way as the rest
of the rank-0 gates: `make siem-test` cuts a fake event, ingests it
via the SIEM, queries back, and asserts the round-trip.

## 12. Sprint cadence (per the QMS)

| Cadence | Activity | Evidence produced |
|---|---|---|
| Per-PR | rank-0 gates | §3.1 |
| Per-PR | authorizer tests | §3.2 |
| Per-PR | secret-redaction tests | §3.8 |
| Per-PR | benches | §3.9 |
| Daily | reconciliation tick | §3.10 |
| Daily | threat-intel layer active | §3.3 |
| Weekly | `cargo audit` | §3.4 |
| Weekly | `cargo deny check` | §3.5 |
| Weekly | `caretakerctl evidence ls --since 7d` (operational review) | §3.1–§3.10 |
| Quarterly | internal audit walkthrough | this spec §10 |
| Annually | external audit for each framework | this spec §10 |

## 13. Cross-framework deduplication matrix

The auditor's question is "show me once, satisfy many". Each evidence
source satisfies multiple control families:

| Evidence source | PCI-DSS | ISO 27001 | ISO 9001 | ISO 42001 | SOC 2 |
|---|---|---|---|---|---|
| §3.1 rank-0 gate results | Req 6.3, 6.4, 11.5 | A.8.9, A.8.32 | 8.5.1, 8.5.6 | A.6.4 | CC8.1 |
| §3.2 authorizer verdicts | Req 7, 10 | A.5.15, A.8.2 | 8.5.1 | A.6.2.2, A.8.4 | CC6.1, CC7.4 |
| §3.3 threat-intel rejections | Req 11.5 | A.5.7, A.5.24 | 9.1.1 | A.8.4 | CC7.4 |
| §3.4 cargo audit | Req 6.3 | A.8.7, A.8.8 | 8.5.1 | A.10.4 | CC7.1 |
| §3.5 cargo deny | Req 6.3.1 | A.5.19, A.8.9 | 8.4 | A.7.4, A.11.4 | CC9.2 |
| §3.6 webhook deliveries | Req 10 | A.8.15 | 9.1.1 | A.8.6 | CC7.2 |
| §3.7 merge attempts | Req 10.5.1 | A.8.15 | 9.1.1 | A.8.6 | CC7.3 |
| §3.8 redaction | Req 3.4 | A.8.24 | 8.5.1 | A.8.25 | CC6.1 |
| §3.9 benches | Req 11.6 | A.8.29 | 9.1.1 | A.8.4 | CC7.2 |
| §3.10 reconcile ticks | Req 10.6 | A.8.16 | 9.1.1 | A.8.6 | CC7.2 |

70%+ of the controls across the five frameworks are satisfied by the
**same** 10 evidence sources. The deduplication is the spec's
biggest cost-saving.

## 14. Threat-model per data flow (STRIDE detail)

### 14.1 Webhook delivery

| Step | Adversary goal | Threat | Mitigation | Evidence |
|---|---|---|---|---|
| GitHub → daemon | Spoof | Forge a webhook with a known secret | HMAC-SHA256 verify against `webhook_secret` | §3.6 + signature in `verified_webhook.headers` |
| GitHub → daemon | Tampering | Modify body after signing | HMAC over raw body; constant-time compare | §3.6 |
| GitHub → daemon | Repudiation | Forge "I never sent this" | Authorizer carries principal + reason | §3.2 |
| GitHub → daemon | Information disclosure | Eavesdrop bearer token | Bearer-token redacted in Debug; webhook secret never logged | §3.8 |
| GitHub → daemon | DoS | Flood 1M webhook calls | TokenBucket 256/sec/forge; threat-intel layer | §3.3 |
| GitHub → daemon | Elevation | Forge a payload claiming to be merge-queue-controller | Authorizer denies unless principal + Action match | §3.2 |

### 14.2 Merge attempt

| Step | Adversary goal | Threat | Mitigation | Evidence |
|---|---|---|---|---|
| Bot → merge API | Spoof | Forge the bot's bearer token | Authorizer refuses (Phase 2: tier-0 deny) | §3.2 |
| Bot → merge API | Tampering | Modify the merge commit between approve and execute | SHA precondition | §3.7 |
| Bot → merge API | Repudiation | "I didn't merge that" | Verdict + policy_digest in evidence | §3.2 + §3.7 |
| Bot → merge API | Information disclosure | Eavesdrop bearer token | Token redacted via `caretaker_domain::redact` | §3.8 |
| Bot → merge API | DoS | Forge merge at scale | Authorizer denies each one; rate limit per forge | §3.3 |
| Bot → merge API | Elevation | Force-merge Tier-0 | Tier-0 deny-list blocks `merge-queue-controller` itself | §3.2 |

### 14.3 Evidence store

| Step | Adversary goal | Threat | Mitigation | Evidence |
|---|---|---|---|---|
| Audit → store | Tampering | Modify historical records | S3 object-lock + SHA-256 audit-log | §11.3 |
| Audit → store | Information disclosure | Access without permission | CedarStubAuthorizer gates `evidence` read | §3.2 |
| Audit → store | DoS | Delete evidence | Object-lock prevents delete within retention window | §11.3 |

## 15. Appendices

### 15.1 Why SAQ A and not SAQ A-EP

SAQ A covers merchants that have **fully outsourced** all cardholder
functions to a PCI-DSS-compliant third party (Stripe), and where all
cardholder data is entered only on Stripe-hosted pages.

SAQ A-EP covers merchants using Stripe.js or Stripe Elements to
tokenise cards directly on the merchant's checkout page — i.e. card
data **does** transit through the merchant's servers briefly before
Stripe tokenisation.

caretaker does not process payments at all. The webhooks it
ingests from Gitea/GitLab/GitHub are dependency-update events. The
merge candidates it produces are dependency-update PRs. There is no
cardholder data anywhere in the data flow.

→ **SAQ A applies.** The QSA confirms this in the scoping call
before the audit begins.

### 15.2 What Stripe covers that we don't

Stripe's attestation covers:

- Storage, processing, transmission of cardholder data
- Tokenisation infrastructure
- Network segmentation for Stripe's hosted payment UI
- Key management for Stripe's HSM-backed encryption
- Penetration testing of Stripe's infrastructure
- Incident response for cardholder data

We do not need to duplicate any of this. We do need to maintain:

- Reasonable assurance that the dependencies caretaker manages do not
  introduce code that bypasses Stripe's hosted UI (this is what
  `cargo audit` + `cargo deny` + the rank-0 gates provide)
- Access control on the Stripe API key (handled at the platform
  level; caretaker only stores per-forge tokens, never the Stripe key)
- Audit logs of caretaker's actions (this spec)

### 15.3 ISO/IEC 42001 — AI-specific

This is the newest and most interesting framework for caretaker. The
core question is: **how does an AI management system govern a system
that itself governs other software?**

caretaker's answer is:

1. **AI policy is explicit**: `docs/security-policy.md` + this spec.
2. **AI roles are explicit**: five principals, each with a defined
   scope.
3. **AI risk is explicit**: §7.2 risk register.
4. **AI risk treatment is auditable**: §7.3 + the evidence stream.
5. **AI system lifecycle is governed**: `caretakerd::run`
   orchestrates every AI decision through the authorizer.
6. **AI data lineage is preserved**: every event carries provenance.
7. **AI third-party is governed**: Webfold substrate lock + `cargo
   deny` exceptions + `cargo audit`.
8. **AI transparency is published**: this spec, `docs/architecture.md`,
   `docs/security-policy.md`.

The auditor's question is: "can you show me that every AI decision is
auditable?" The answer is: yes — every `AuthorizerVerdict` event
carries the principal, action, resource, decision, and reason. Every
`MergeAttempt` carries the candidate SHA, expected head SHA, expected
base SHA, principal, and decision. The decision is reproducible from
the inputs.

### 15.4 ISO 9001 — QMS as code

The QMS is implemented as code:

- Quality policy → `AGENTS.md` rank-0 floor
- Roles → `Principal` enum + principal-split §4
- Planning → quality objectives §8
- Support → clippy set + `cargo deny` + benches
- Operation → `caretakerd::run` orchestration + reconciliation tick
- Performance evaluation → bench results + audit logs
- Improvement → corrective-action log (per the QMS cadence §12)

This is **QMS-as-code**: the same artefacts that drive the daemon also
satisfy the QMS audit. There is no separate "QMS documentation"
artefact — the documentation **is** the code.

### 15.5 Evidence schemas (JSONL line per event)

Every evidence event is a single JSONL line. The schemas are stable;
new fields can be added but existing fields cannot be renamed or
removed without an evidence-format version bump.

```rust
// caretaker-evidence/src/sink.rs

#[derive(Serialize, Deserialize)]
pub struct Rank0GateResult {
    pub kind: &'static str, // "rank0_gate"
    pub ts: DateTime<Utc>,
    pub commit: String,
    pub gate: String, // "cargo-test" | "cargo-clippy" | "cargo-fmt" | ...
    pub result: String, // "ok" | "failed"
    pub tests_run: Option<u32>,
    pub tests_passed: Option<u32>,
    pub duration_ms: u64,
    pub runner: String,
    pub signing_key_id: String, // ML-DSA-87 key ID
    pub signature: String, // ML-DSA-87 signature of all preceding fields
}

#[derive(Serialize, Deserialize)]
pub struct AuthorizerVerdict {
    pub kind: &'static str, // "authorize_verdict"
    pub ts: DateTime<Utc>,
    pub principal: String, // "merge-queue-controller" etc.
    pub action: String,
    pub tenant_id: String,
    pub repository_id: String,
    pub change_id: String,
    pub decision: String, // "allow" | "deny"
    pub reason: String,
    pub policy_digest: String,
    pub authorizer: String,
    pub signature: String,
}

// ... similar for the other eight event types
```

Each event carries an ML-DSA-87 signature over all preceding fields. The
signing key is rotated quarterly; the current key ID is in
`benchmarks/collect_evidence.sh`. Verifying a signature:

```bash
$ orca-evidence verify --since 2025-01-01 --key-id ml-dsa-87:01ABC \
    --input evidence.jsonl --output evidence-verified.jsonl
```

## 16. Acceptance criteria for this spec

This spec is **production-ready** when:

1. The Phase-1 evidence stream (§3) emits every event the auditor
   might request.
2. The deduplication matrix (§13) covers ≥70% of all controls across
   the five frameworks.
3. The runbook (§10) can answer every auditor request in <5 minutes.
4. The sprint cadence (§12) is auditable from the evidence stream
   alone — no external documents are required.

## 17. Next steps (priority order)

| Step | Owner | Effort | Impact |
|---|---|---|---|
| Implement `caretaker-evidence` crate (§11.1) | engineer | 1 day | unblocks every framework |
| Wire evidence into existing code (§11.2) | engineer | 1 day | enables evidence stream |
| Expose signed evidence stream and retention endpoints | engineer | 0.5 day | unblocks §10 |
| Set up S3 evidence bucket + lifecycle policy | platform | 0.5 day | unblocks §11.3 |
| Internal walkthrough (a "dry-run audit") | yokoszn + QSA candidate | 1 day | catches gaps before external audit |
| External audit (PCI-DSS QSA + ISO 27001 + ISO 42001 + SOC 2) | yokoszn | 3 months | production sign-off |
| ISO 9001 audit | yokoszn | 2 months | can run in parallel |

## 18. Production config-layer protection

The daemon now supports an inventory-backed Tier-0 startup deny:

```sh
caretakerd run \
  --inventory /etc/caretaker/inventory.json \
  --strict-tier0
```

`inventory.json` is a controlled, integrity-protected deployment artifact whose
`repositories` entries identify `forge`, `instance`, `namespace`, `name`, and
`tier` (`tier-0` through `tier-3`). Before registering any forge adapter,
`caretakerd` compares Tier-0 entries against configured forge credentials. A
matching credentialed path causes startup to fail and names the affected
repositories. This prevents a Tier-0 token from entering the process even for
non-merge operations such as comments, branches, statuses, or pushes.

The check is deliberately opt-in during Phase 1 for backwards compatibility;
production deployments MUST set both `--inventory` and `--strict-tier0` (or the
corresponding `CARETAKER_INVENTORY` and `CARETAKER_STRICT_TIER0` environment
variables). The runtime authorizer remains an independent defense-in-depth
control.

The example schema is at `etc/inventory.example.json`. The implementation and
startup tests are in `caretaker-inventory/src/config.rs` and
`caretakerd/src/main.rs`.

## 19. Open questions for yokoszn

1. Do we want an **annual external pen-test** in addition to the rank-0
   gates? (Recommended yes; ~$50k/year.)
2. Which auditor? (PCI-DSS QSA candidates: Coalfire, Trustwave, Schellman,
   A-LIGN. ISO 27001 lead auditors vary. We need a single firm that does
   all five to avoid duplicated control work.)
3. Do we have an **internal audit** function separate from yokoszn?
   (Required for ISO 27001 + ISO 9001; recommended for SOC 2.)
4. Has the QSA confirmed Stripe's reduced PCI scope and the exact
   repositories that must remain Tier-0?
5. Are there any **cross-region audit-log replication** requirements?
   (Currently: single-region stdout JSONL. For Phase-3 multi-region:
   need separate append-only buckets with cross-region replication.)
