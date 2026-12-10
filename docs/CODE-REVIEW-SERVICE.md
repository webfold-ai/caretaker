# Caretaker code and security review agent

## Product boundary

Caretaker's primary product is a code review and security review agent for
GitHub pull requests and GitLab merge requests. Each review is pinned to an
immutable `(repository, base_sha, head_sha)` and combines deterministic
analysis, repository graph context, prior review decisions, and task-specific
model specialists. The current runner publishes one summary comment only when
the `telos-review` feature and `CARETAKER_REVIEW_PUBLISH_COMMENTS=true` are
enabled and both policy gates allow it. Inline diff comments also require
`CARETAKER_REVIEW_PUBLISH_INLINE_COMMENTS=true`, changed-line evidence, and a
separate Telos decision per finding; no more than ten are posted per run.
Requested fixes remain follow-on work and require human approval. No agent
gets merge authority.

The service is intentionally small. `caretaker` owns forge installations,
canonical changes, policy, and the final authorized write to GitHub or
GitLab. An optional `caretaker-reviewd` worker owns deterministic review
execution; bounded patch proposals remain follow-on work. Dependency and release maintenance stays a secondary caretaker
workflow and can reuse the same review/check pipeline for its generated PRs.

Local execution remains the default. For split deployment, configure the
daemon with `CARETAKER_REVIEW_WORKSPACE_ROOT`,
`CARETAKER_REVIEW_WORKER_URL`, and `CARETAKER_REVIEW_WORKER_TOKEN`; configure
the worker with the same workspace root, `CARETAKER_REVIEW_WORKER_TOKEN`, and
`CARETAKER_SYNDESI_EXECUTABLE`. Do not set
`CARETAKER_SYNDESI_EXECUTABLE` on the daemon in split mode. The worker uses
`CARETAKER_REVIEW_WORKER_BIND` (default `127.0.0.1:7879`) and serves
`GET /healthz` and authenticated `POST /v1/reviews`.

The shared review contract is in `caretaker-domain::review`. A review run is
pinned to both diff SHAs; each finding has a validated repository-relative
path, line range, origin, fingerprint, and a disposition that can later be
updated from reviewer feedback. A head change supersedes the run. “No findings”
is a completed run; provider or analyzer failure is a separate state.

The `caretaker-review` crate has a Syndesi adapter that invokes the configured
`gateway` executable with local analyzer commit ids while recording the exact
forge base/head SHAs in `ReviewRun`. The daemon refreshes the PR/MR through its
registered forge adapter, downloads archives for the immutable SHAs, and
materializes them in a disposable workspace under
`CARETAKER_REVIEW_WORKSPACE_ROOT`. In split mode, both processes must mount
that root at the same path; the worker rejects paths outside its canonical
root. Its bearer token must be loaded from a secret manager and the worker
should bind only to a private service network. Archive extraction rejects links, special
files, traversal paths, Git metadata paths, more than 50,000 entries, or more
than 512 MiB expanded data. It creates synthetic local commits because the
provider archive does not include the original Git objects. Syndesi runs its
deterministic review rules. When `CARETAKER_SANGSEC_EXECUTABLE` points to an
operator-configured `sangsec-scan` binary, Sangsec adds source-signature findings only for
added or modified lines from the same synthetic commit pair; an optional
`CARETAKER_SANGSEC_RULES_DIR` adds operator-managed YARA/Sigma/Semgrep rules.
Matched pattern text is omitted from findings. The optional model pass is disabled by default.
Successful runs are retained in memory and exposed at
`GET /api/v1/reviews/results`. Queue persistence is optional; inline diff-comment
publication is opt-in. Summary
comment publication is opt-in, requires the `telos-review` feature and a
Telos Cedar policy file, and passes both the Telos policy and the
`ForgeStatusWriter` / `Comment` authorization gate. Each decision is written
to the signed evidence stream with the exact repository, change, base SHA,
head SHA, review run, and caretaker policy digest. The optional upstream Cedar
dependency requires Rust 1.89; the workspace's declared MSRV is now 1.94
(iotadb's `aim-core` needs it) and its toolchain pin is 1.99.

It also has a typed proof-plan validator and receipt evaluator. The
`docs/agents/proof-verifier.md` specialist currently activates when a change
contains `.caretaker/proof-plan.json`. If there is no plan, the pinned diff's
changed paths are checked for Lean, SMT-LIB, Coq, and proof-directory files;
such changes are `Unproven` and leave the run `Inconclusive`. During review,
the service reads an explicit plan from the exact head archive, validates its
Rust source, Lean proof file, Lake project, and provider head SHA, then records
the formal-verification status on the run. A Z3-only plan can execute an SMT-LIB
diagnostic in a bubblewrap/prlimit sandbox when the three proof executable
paths are configured; SAT is only a counterexample candidate, while UNSAT or
unknown never proves the Rust obligation. Charon → Aeneas → Lean execution is
not wired yet, so those plans remain `Unproven` and leave the run
`Inconclusive`; plan-author-supplied receipts cannot mark them proven.
`NotApplicable` only means no proof-related path was detected in the changed
file set. The Rust proof executor, pinned toolchain availability, and
proof-producing project annotations remain follow-on work.

## Compose the existing systems

| Review capability | Owner / integration |
|---|---|
| PR/MR intake, diff refs, comments, check results | caretaker GitHub App / GitLab adapter and canonical change lifecycle |
| Diff and source review; deterministic line findings | Syndesi `code_review` invoked by `caretaker-review`; do not fork its rule engine |
| Callers, tests, impact radius, code navigation | Syndesi code graph / MCP; do not create a second graph |
| Security investigation and vulnerability checks | Sangsec/Talon policy and authorized security tools; scope findings to the reviewed repository and pinned SHA |
| Known-vulnerability localization | Optional Antares specialist when configured; it is one analyzer, not the product or the only security path |
| Vulnerability lifecycle | Mantis is a useful workflow reference: history/threat context → dedupe/critique → sandboxed reproduction → patch → re-attack → calibrated report; compose those stages behind caretaker/Sangsec policy instead of importing its Python/ADK harness |
| Agent-facing API and web-surface checks | On relevant changes, verify the repo's advertised HTTP/API/OAuth/MCP contracts with evidence; an optional Is Agentic-style public-surface audit can be a separate read-only job, not a security score or a default scan against arbitrary URLs |
| Regression-test analysis | Review diff coverage and existing test conventions; flag missing behavioral cases, and optionally draft focused tests through a research → plan → implement → verify workflow |
| Formal verification specialist | Typed `ProofPlan` gate in `caretaker-review`: Charon → Aeneas → Lean for kernel-backed proof; optional Z3 stays a separate diagnostic and cannot prove a Rust claim on its own |
| Agent plan, annotations, bounded fix proposal | `webfold-coding-agent`; Intent is the operator-facing plan/review surface |
| Tool policy, authorization and decision receipts | Sangsec/Talon and Telos; a review agent cannot approve or merge its own patch |
| Model/provider routing and cost telemetry | existing model gateway / Switchyard path; Conduit hooks carry lifecycle events |
| Source history and prior accepted/rejected findings | MemoryFold checkpoints/search plus IotaDB relations; no new memory database |
| Durable authorization decision | Telos policy and receipt, tied to the exact head SHA and review policy digest |
| Builds, tests, static checks, dependency/security checks | caretaker verification and existing analyzers; findings remain attributable to their producer |

## Incumbent capability map

| Reference | Capability to cover | Webfold implementation direction |
|---|---|---|
| Alibaba Open Code Review | deterministic checks plus an LLM pass, precise diff comments | Syndesi findings first; model comments must cite changed lines and evidence |
| Code Review Graph / Entire Graph | graph-backed review context, impact, callers, tests, ranked code search | Syndesi graph tools; MemoryFold for prior decisions and repository history |
| Fallow | dead code, duplication, dependency/complexity signals | connect suitable Rust analyzers as evidence producers; keep language-specific tools pluggable |
| Plannotator | annotate plans and diffs, route feedback back to the agent | Intent review cut-in and coding-agent feedback; retain comment anchors against the diff SHA |
| Kodus / Argus | model choice, repository rules, context-aware review, low-noise feedback | model profiles through the existing gateway; review policy and dispositions in caretaker |
| Strix | agentic security investigation and remediation | opt-in security workflow with a separate sandbox and explicit target authorization; never run offensive checks on ordinary PRs |
| Renovate / Dependabot | dependency discovery, update PRs, grouping, verification | caretaker's existing Cargo planner and forge lifecycle, expanded by ecosystem adapters |

These are capability targets, not claims that each incumbent has been cloned
or that the current Webfold components are already wired together. Strix-like
security investigation is opt-in, bounded by Sangsec/Talon, and runs only for
repositories and targets explicitly authorized by the operator. A review
webhook verifies and normalizes events, then sends each complete delivery
batch through a bounded in-memory intake channel. The consumer deduplicates
PR/MR candidates by tenant, provider instance, repository, and native change
ID; before review it refreshes the forge change and updates the queued base/head
pair if the API snapshot has moved. The dashboard exposes pending
candidates at `GET /api/v1/reviews/queue`, successful runs at
`GET /api/v1/reviews/results`, and current status for one PR/MR at
`GET /api/v1/reviews/changes/{change_id}`. The per-change view returns the
queued diff and latest run separately, so stale findings cannot be presented
as current after a head/base update or close. With both workspace settings
configured, the consumer retries queued work once per minute and runs Syndesi
on the fetched base/head snapshots. If `CARETAKER_REVIEW_STATE_FILE` is
configured, the daemon loads the serialized queue at startup and atomically
fsyncs a private (0600) snapshot after each normalized webhook batch, SHA
refresh, and completed run. A webhook is acknowledged only after that snapshot
is written; persistence errors return HTTP 503 so the forge can retry. State
files larger than 64 MiB or invalid JSON stop startup instead of silently
discarding review history. Without this setting, queue and result state remain
volatile. Protect the file and its parent directory as repository metadata.

Optional OpenAI-compatible model profiles run after Syndesi and the optional
Sangsec signature scan. Configure `CARETAKER_MODEL_GATEWAY_URL` and
`CARETAKER_REVIEW_MODEL` together; the general profile is operator-selected
and can use a small, low-cost model. Optionally set
`CARETAKER_REVIEW_SECURITY_MODEL` to a separate security specialist model. It
runs only when deterministic findings signal security risk, including
Sangsec-origin findings and security-related categories or titles. The
security profile gets a narrower prompt and a 900-token completion cap; the
general pass has a 1,200-token cap. Both use the same gateway, egress policy,
90-second timeout, and 256 KiB diff bound. `CARETAKER_MODEL_API_KEY` is optional for
local gateways and is never copied into the review workspace. Non-loopback
gateways are refused unless the operator also sets
`CARETAKER_MODEL_ALLOW_EXTERNAL_DATA=true`, because review source is sent to
that service. Each profile receives at most 256 KiB of diff plus the 100
highest-order deterministic findings with bounded text, and may return at
most 100 findings in a 1 MiB response. Caretaker discards findings outside
changed lines and records gateway token usage when supplied. A configured model error
keeps the review queued for retry; leaving the settings unset preserves the
deterministic-only workflow.

Optionally set `CARETAKER_TEST_GAP_MODEL` to use a dedicated, operator-selected
model for test-gap review. It receives the same bounded diff, a capped
path-only inventory of likely repository test files (symlinks and generated
trees are skipped), and untrusted memory leads. It can report at most 100
observations with a 800-token completion cap. Each must cite an exact changed
source line; results are categorized as `test_gap` and remain advisory. The
inventory cannot establish test coverage, and this pass neither writes nor
executes tests. The general model remains required when any model profile is
configured. Gateway usage receipts identify this pass as `test_gaps`.

To add repository history context, configure
`CARETAKER_MEMORYFOLD_EXECUTABLE` and
`CARETAKER_MEMORYFOLD_REPOSITORY_ROOT` together. The root must contain
operator-provisioned directories named by caretaker's stable repository IDs;
each directory must already contain the existing
`.webfold/memory.kvlog`. Caretaker calls `webfold memory recall` read-only,
retrieves at most four bounded notes, and includes them as untrusted historical
leads for the model to verify against the current diff. A missing AOF yields no
context. Recall errors do not fail the review. The adapter does not create a
second memory store.

## Conduit MCP federation

Set `CARETAKER_MCP_TOKEN` to a random secret of at least 32 bytes to enable
the authenticated, read-only MCP endpoint at `/mcp`. It exposes queue, result,
and per-change review reads only; it cannot post comments, propose patches,
approve, or merge. For Conduit's currently supported local-stdio federation,
configure a local upstream that runs:

```text
caretakerd mcp-stdio --url http://127.0.0.1:7878/mcp
```

Pass the same secret to that child process as `CARETAKER_MCP_TOKEN` using
Conduit's operator-managed environment/secret configuration. The stdio bridge
forwards bounded JSON-RPC requests to the daemon over authenticated HTTP, so
Conduit can discover the caretaker review tools without adding a second tool
catalog. Both transports are disabled unless the daemon token is configured.

### Security investigation stages

Use a staged workflow so expensive and potentially active work runs only when
the prior evidence justifies it:

1. **Context:** inspect the diff, relevant history, Syndesi graph, and
   repository threat boundaries; retrieve prior verified vulnerability and
   fix lineage through MemoryFold.
2. **Find and challenge:** run deterministic checks first, then small security
   specialists; deduplicate and ask a critic pass to establish reachability,
   release-build relevance, and source evidence.
3. **Prove:** where policy allows, reproduce a candidate in a disposable,
   network-isolated sandbox. A failed reproduction is inconclusive evidence,
   not automatic dismissal.
4. **Fix and re-check:** only on an explicit request, draft a minimal patch in
   an isolated worktree, run configured verification, then re-run the original
   reproducer against the patch. Submit the diff and evidence for human review.
5. **Calibrate and learn:** report severity with an explicit rubric and
   provenance; record human dispositions and verified fixes as memory evidence.

### Test-gap and regression workflow

Use Microsoft's `code-testing-generator` as a workflow reference for a narrow
review capability: repository-aware test-gap analysis. On a PR, identify the
changed behavior, test framework/conventions, affected tests, and the repo's
actual test discovery command. Report missing scenario coverage with evidence.
When a developer explicitly asks for a fix, propose focused tests in an
isolated worktree, run the repository's normal test command, and check that
the tests are discovered and assert the requested behavior. A lightweight
mutation-style review can ask whether plausible behavior changes would make
the new tests fail. Keep test generation separate from security findings and
do not silently change production code while fulfilling a test-only request.
This first slice implements advisory test-gap findings through the optional
`CARETAKER_TEST_GAP_MODEL` profile. Test authoring, test execution, mutation
checks, and independently verified coverage remain follow-on work.

Every stage has a budget, timeout, policy decision, and provenance record.
Default PR review stops at findings; reproduction and patching are opt-in
security jobs with stronger isolation. This follows Mantis's useful pipeline
shape while honoring its upstream warning that generated exploit code must
run only in restricted environments. It does not make the broad Mantis
autonomous campaign a default caretaker behavior.

## Forge applications

The GitHub adapter has an installation-token provider path. GitLab's
adapter supports OAuth refresh-token rotation and an operator-initiated
authorization-code callback using one-time state and PKCE S256. The daemon
exposes consent routes only when a refresh-token file is configured, and
persists the initial and rotated token atomically. The existing bearer token
remains useful for development. A secret-manager-backed token store remains
missing; the configured token file is plaintext and must be protected by the
operator.

- **GitHub:** support a GitHub App, installation-scoped short-lived tokens,
  repository selection, and explicit permissions. Request only the repository
  permissions required for contents/PR reads, review comments, and checks.
  Token minting follows the App JWT → installation access token flow; cached
  tokens must honor the returned expiry. Installation tokens are scoped and
  expire after one hour. [GitHub documentation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
- **GitLab:** the daemon provides an OAuth application authorization-code flow
  with a per-instance callback, one-time state, PKCE S256, exact redirect URI
  path validation, and refresh-token rotation. Token persistence uses an
  operator-managed plaintext file (mode 0600), not encrypted storage. GitLab's `api`
  OAuth scope grants broad read/write API access, so document this authority
  and prefer narrower supported scopes where the required MR operations allow
  it. [GitLab OAuth documentation](https://docs.gitlab.com/api/oauth2/)
- Bootstrap mode accepts an already-authorized refresh token through
  `CARETAKER_GITLAB_OAUTH_REFRESH_TOKEN`. To persist rotations, configure
  `CARETAKER_GITLAB_OAUTH_REFRESH_TOKEN_FILE`; it must be on a protected
  operator-managed volume, and existing files with group/other permissions are
  rejected. The file is plaintext, so deployments needing encryption at rest
  should provide a secret manager integration. Also configure
  `CARETAKER_GITLAB_OAUTH_CLIENT_ID`,
  `CARETAKER_GITLAB_OAUTH_CLIENT_SECRET`, and the exact original
  `CARETAKER_GITLAB_OAUTH_REDIRECT_URI`. When the file path is configured, the
  daemon exposes `GET /oauth/gitlab/{CARETAKER_GITLAB_PATH}/authorize` and the
  matching `/callback` route. Without the file path, OAuth uses only the
  supplied refresh-token bootstrap value and no consent routes are exposed.
- Store private keys/client secrets only in a secret provider. App IDs,
  installation IDs, callback URLs, requested permissions/scopes, and secret
  references are configuration; token values are never persisted in review
  records, logs, or event payloads.
- App creation, account consent, repository selection, and webhook URL setup
  are operator actions. This code change does not register apps on any
  GitHub/GitLab account.

## Review and fix policy

1. Verify the webhook and reconcile the provider state; bind the run to exact
   base/head SHAs and the active policy digest.
2. Run deterministic review and configured static analyzers. Use code graph
   queries only for findings that need call-chain or impact context.
3. Route only unresolved findings to small, task-specific model profiles.
   Use a larger model as an opt-in second opinion for high-impact ambiguity.
   All model outputs are proposals with source locations and evidence; model
   confidence is not a policy decision.
4. If requested, ask `webfold-coding-agent` to draft a patch in an isolated
   worktree. Run the configured checks against that patch and attach their
   evidence to the review run.
5. Telos decides whether a finding can be published or a patch can be
   proposed. A human remains the approver; caretaker's existing merge policy
   stays authoritative.
6. Record accepted, rejected, duplicate, fixed, and deferred dispositions.
   Reuse them as provenance-filtered context, not as automatic ground truth.

## Rollout and measurement

1. **Review intake and observe mode:** turn normalized PR/MR events into
   deduplicated jobs, obtain a pinned source snapshot, run Syndesi's existing
   deterministic diff review, and expose findings in the dashboard. Summary
   comments stay disabled unless explicitly enabled and authorized.
2. **Forge app lifecycle:** complete GitHub App installation configuration and
   GitLab OAuth callback/token refresh/revocation, token
   expiry/revocation, permission tests, signed webhook replay protection, and
   operator setup guides.
3. **Small review service:** `caretaker-reviewd` provides a bounded internal
   HTTP boundary for deterministic Syndesi execution. Remaining work is
   read-only Syndesi MCP integration, analyzer fan-out, model gateway budgets,
   and bounded coding-agent patch proposals. The worker is stateless apart
   from job execution; caretaker remains source of truth.
4. **Assist mode:** publish inline review comments and draft fixes under separate
   principals. No bot merge authority.
5. **Maintenance breadth:** add npm/Python/Go/Java ecosystems, release notes,
   changelog/version policy, SBOM/provenance, and cross-repository campaigns
   through caretaker's existing planner/change model.

Compare on the same held-out PRs and fixed vulnerabilities: precision/recall
of actionable findings, false alarms on fixed code, accepted-finding rate,
patch verification rate, review latency, tokens/cost per PR, and dependency or
release task completion. Keep localization File F1 separate from vulnerability
detection and false-alarm rates. Do not enable automatic write actions until
these metrics are measured against deterministic-only and model-only baselines.

The separate agent-facing surface check should report per-check observed
evidence, applicability, and remediation, not a single score that conflates
unrelated API, website, security, or accessibility concerns. It is relevant
only when the reviewed change affects a public website or advertised agent
interface. Is Agentic explicitly describes its own public scan as a point-in-
time technical review, not a security or accessibility audit.

Reference implementations: [Google Mantis](https://github.com/google/mantis),
[Microsoft code-testing-generator](https://github.com/dotnet/skills/blob/main/plugins/dotnet-test/agents/code-testing-generator.agent.md),
[Is Agentic](https://is-agentic.com/), and [Ora's scoring methodology](https://ora.ai/methodology).
