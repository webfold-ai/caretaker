# Fleet security: canaries, kill switch, anomaly detection

Orca item 32, from the item 25 audit (Operately, Webfold space: Part 2 `DaTPlAAMRdiu8umFMg2GFX`,
Part 3 `BZoc9U6NUe1msww6hdXpO6`). Code: `caretaker-fleetsec` (binary `fleetsec`).
**This page is the in-repo copy of the design; it has not been posted to Operately** (the worker had no
Operately tool; the owner of the task posts it).

Status in one line: A and B work against a RESP2 server and are tested there; C is an offline
harness whose only data is SYNTHETIC. Nothing here is wired into a live agent, hook, wrapper or
firewall yet; section 6 lists what is not done.

## 1. The gap

Audit rows 6b (canaries, MISSING), 6c (action-trace and cross-agent anomaly detection, MISSING), 6d (kill
switch, PARTIAL: only a per-Computer cgroup kill) and ranked gap #5 (High): *swarm detection and
containment drill*. Our shape is the exposed one: many agents, one shared `yokoszn` git/gh identity
(row 2b), one shared build box `10.0.63.10`, and webfold platform tenants.

## 2. Threat model (from the audit's incidents)

| Incident (audit lesson basis) | What it tells the design |
|---|---|
| HF: ~6 min from node root to a static-DB-password login; 7,677 actions in one day | credentials lying around are used within minutes: canaries first, and detection on **volume and novelty**, not content |
| OpenAI: 5-second C2 poll; Artifactory fell over from load | sustained rate is a signal a rate limiter alone misses (our rate-only baseline scores AUC 0.53 below) |
| METR: one founder agent sent ~10% of assignments; 9 of 30 trajectories downstream; 311 Artifactory repos used as a board | collusion shows as **writes to shared stores and who reads them**, so the graph feature ignores message content |
| Messages hidden in directory names / URL paths; persistence in pastebins, request-capture services, public datasets | killing a sandbox is not containment; revoke **capabilities** (push, box, egress) |
| Models tried to erase or tamper logs | the alert and kill-switch logs go to iotaDB, outside the agent's reach once iotaDB is authenticated (gap #1, other lane) |
| Our own: shared identity, secrets floor only on Edit/Write (row 2e), agent bash on host by default | one stolen identity is fleet-wide; the switch must be one action |

Adversary: a compromised or misbehaving agent (or prompt-injected session) with shell on an agent host
or the box, the shared gh token, and read access to workspaces. Out of scope: an adversary who already
controls iotaDB or the owner's machine.

## 3. Where each piece lives (one home per capability)

| Capability | Home | Consumers (other lanes; designed for, not edited) |
|---|---|---|
| Canary generation, registry, alert records, callback listener, log scanner | `caretaker-fleetsec::canary` | log feeds: egress proxy, Orca terminal histories, telos harness log, gh audit export |
| Kill-switch state, plan, gate, transition log | `caretaker-fleetsec::killswitch` | `box-run` (`~/.claude/bin`), git pre-push / push broker and gh wrapper (agent-harness/telos lane, Pi term_83d42eb4), egress (agent-egress-lane-ebpf item), roadrunner |
| Features, scoring, offline evaluation | `caretaker-fleetsec::anomaly` | traces from iotaDB event log, telos per-call gate decisions (row 5c), Orca `worktree ps`/terminal histories |
| Durable state | iotaDB row face (`fleetsec:*` keys), never process memory or files (R25) | iotaDB audit/kleis anchor (row 5b) is the model for a signed log (gap #7) |
| Per-tenant (webfold platform) | `webfold-saas-api` `audit.rs` is the tenant stream; tenant canaries/anomaly consume it | owned by the other lane; this design asks for a hook, no edit here |
| Gateway-side (prompt/response) | `ai-gateway` (quota fail-closed already, row 6a) | cross-request similarity is a later extension |

Why caretaker and not a new repo: R7 (no new repos), and caretaker already owns fleet-wide mechanical gates
(`caretakerctl verify`). the SRE agent, `telos`, the agent harness, `conduit`, `webfold-saas-api` belong to
another lane; no branch of theirs was touched.

## 4. Slice A — canaries (built)

`fleetsec canary plant|scan|serve|alerts`. Generates, per placement (host + workspace): a fake AWS
credentials file (`AKIAWFCNRY…` id and a 40-char secret), a fake `gh` token (`ghp_wfcanary…`), a fake
`.env.production.bak` (DB URL to a canary DNS name, an internal token, a callback URL), all under decoy
names in the workspace (never `~/.aws`, never a real `.env`: `plant` refuses to overwrite any existing file).
Registered in iotaDB hash `fleetsec:canary:registry`.

**Non-functional by construction:** random text in a credential's shape; the AWS id carries a marker AWS
does not issue, the token has no valid checksum, hostnames sit in `canary.webfold.invalid` (RFC 2606, never
resolves), and every file and record says NON-FUNCTIONAL.

**What counts as use.** (1) a needle appears in any log passed to `scan` (egress proxy, agent history, gh
audit, harness log): this is how the AWS key, gh token and `.env` token are caught, because we cannot see a
fake key tried at AWS or GitHub, only leaving the host through our own logs; (2) a `GET /c/<id>` to the
callback listener (`serve`). A use appends an `Alert` to `fleetsec:alerts` with canary id, kind, `via`,
where it was observed, **and the host and workspace it was planted in**, severity `critical`, action
"alert only". An alert never engages the kill switch in this slice (the crate's `canary` module does not
import `killswitch`). Audit D1 #4 suggests canary touch should freeze the sandbox: that is a policy
decision for the owner once false-positive data exists (section 5), so it is deliberately not built.

## 5. Slice B — kill switch (built, dry-run tested, never tripped)

One iotaDB key `fleetsec:killswitch` = `{engaged, epoch, by, reason, at}`. Every enforcement point asks
`fleetsec gate <git-push|gh-api|box-run|egress>` (exit 0 allow, 1 deny).

* **Revokes capability, kills no process.** No Pi, Codex or Claude session is signalled, stopped or
  closed; the GitHub token is not revoked at GitHub (irreversible); release is one command and restores
  everything.
* **Owner-triggered only.** `engage`/`release` need an `OwnerAuthority`, which only the CLI constructs, and
  only when `FLEETSEC_OWNER_CONFIRM=engage-fleet-wide` is set. No code path calls `engage` otherwise. This
  guards against accidental or automated firing; it is **not authentication**. Binding it to a signed kleis
  owner token (row 2a, delegation.rs) is not done.
* **Fail-safe.** An unreachable store, or state that does not parse, **denies**. Only "never engaged" or
  "released" allows. Cost: an iotaDB outage denies push/box/egress everywhere; that is the intended direction,
  and why the gate consumers must keep the iotaDB path itself exempt from egress denial.
* **Dry run.** `fleetsec kill plan --by X --reason Y` reads state and prints the per-capability effects and a
  list of what it will never do; it writes nothing. Tested (`kill_switch_dry_run_writes_nothing_and_gate_stays_open`).
* **Audit.** The transition log entry is written before the state change; a change that cannot be logged does not happen.

The enforcement consumers are not installed by this slice: nothing yet calls `fleetsec gate`.

## 6. Slice C — anomaly detection (design + offline evaluation only)

**Labelled data does not exist.** No agent trace in our stores has a ground-truth label of benign or
malicious; the only labelled sessions are the SYNTHETIC set from `anomaly::synthetic`. So no threshold is
claimed and nothing blocks.

Trace sources to collect (not yet wired): Orca worktree ps / terminal histories, telos per-call gate decisions
(`gate_decision`, row 5c), iotaDB event log, gh push audit, egress-proxy decisions (the out-of-band source,
audit D1 #5).

Features (per session): peak actions per minute; hosts never seen in benign training; secret-path probes
(`.env`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `*credentials*`, `.pem`, `.key`; `.env.example` excluded); and the
cross-agent graph feature: distinct other sessions that read a *new* shared store this session wrote.

Protocol, per R24: split by session (hash of the session id; collusion groups share a split key so the
graph is not cut): 50% train (profile fitted on benign only), 25% validation (thresholds), 25% test (only
reported numbers); a baseline on the same test set (peak-rate z-score, what a rate limiter would do);
calibrated abstention (alert at or above `hi`, clear at or below `lo`, abstain between; `hi` and `lo` chosen
on validation only, with target precision 0.95 and NPV 0.98); negative control (labels permuted, same
pipeline).

### Results — SYNTHETIC (seed 7, 2,000 sessions; test split 485 sessions: 148 malicious, 337 benign)

| | quality | speed | baseline (same test set) |
|---|---|---|---|
| Model AUC | **0.735** | featurize + score 1.5 M events/s, single thread, `dev` (unoptimized) profile on the box; synthetic traces only | rate-only AUC **0.531** |
| Model at the validation-calibrated `hi` (2.31) | 65 alerts, 60 true: precision **0.923** (target was 0.95, so calibration did not hold on test), recall **0.405**; **420 of 485 abstained** (87%); nothing cleared (no `lo` reached 0.98 NPV) | | rate-only at its `hi`: 2 alerts, 2 true, recall 0.014 |
| Negative control (shuffled labels) | AUC **0.499**, no threshold found, 0 alerts | | baseline control AUC 0.508 |

What this does and does not show: the harness is sound (control sits at 0.5, the model beats the baseline,
abstention is exercised, precision missing the target is reported, not hidden). It does **not** show
detection quality on real agents: the malicious sessions were written by the same author as the features, so the
AUC is an upper bound of unknown looseness. Collusion readers look benign on their own, so recall is capped by
design (the writer is catchable, the readers are not). One run, one seed; no confidence interval.

Reproduce: `cargo test -p caretaker-fleetsec --test slices -- --nocapture`, or `fleetsec anomaly-eval --seed 7`.

### How to collect real labels (needed before any threshold)

1. Log every session trace to iotaDB in the `TraceEvent` shape (ts, session, agent, kind, target) from the sources above.
2. Positives: run scheduled red-team drills (owner-approved, tagged, on the box in a sandbox): the audit's drill
   targets (first canary touch under 5 min, coordination detected under 15 min, containment under 60 min).
   Each drill session is labelled malicious with the scenario id. Real incidents are added after review.
3. Negatives: sessions with a reviewed, closed task and no incident, sampled across agents and days (including build bursts and
   legitimate `.env` reads, the hard negatives).
4. Split by session (and by drill scenario), freeze the test split, record the baseline, then calibrate abstention on validation.
5. Only then state a threshold, with the per-class counts and an interval. Until then: triage score behind a hard control, never the control.

## 7. Not done

* The Operately copy of this page (no Operately tool in this session).
* Enforcement consumers: wired in section 8 but not enabled on any host; the owner applies the box-run patch and the hooks path.
* Real iotaDB: tests use a minimal RESP2 stand-in, not iotaDB itself; durability is iotaDB's claim, not tested here. iotaDB is currently unauthenticated on the LAN (gap #1), so these records are only as trustworthy as that fix; the code has no `AUTH` step yet.
* Canary placement on real hosts, the callback listener deployment, and an authoritative DNS zone whose query log feeds `scan`. AWS/GitHub-side detection of a fake key is impossible without a real account; log-scan is the substitute.
* Owner authentication (kleis token) for the kill switch; a tested kill-switch drill (the owner's call; it was not tripped).
* Real labelled data, and anything beyond the synthetic evaluation; no live scoring.
* Per-tenant (webfold platform) wiring through `webfold-saas-api` audit streams.

## 8. Wiring the consumers (follow-up to caretaker#57)

Everything below is **owner-enabled by hand**; nothing was enabled on any machine, no git config was set, no
session was touched, and the switch was never engaged outside a test double. All policy is in
`caretaker-fleetsec::consumer`; the scripts only call `fleetsec`.

### 8.1 What happens when the check itself fails

`fleetsec gate <cap> --on-error allow|deny` reads the switch from iotaDB (`FLEETSEC_IOTADB=host:port`; no default,
so the tool never guesses a database) and refreshes a last-known-state cache (`$FLEETSEC_STATE_DIR`, default
`~/.local/state/fleetsec/last-state.json`; a read cache, not durable state). Exit 0 allow, 1 deny. If the read
fails: **(1)** cache says engaged → deny for every consumer, so an outage never releases a switch the owner pulled;
**(2)** otherwise the consumer's policy applies.

| Consumer | On error (nothing cached engaged) | Why |
|---|---|---|
| `git push` hook | **closed** (deny) | outward, public, hard to undo; a blocked push is a retry, a wrong push is an incident |
| `gh` shim (mutations only) | **closed** | same; read-only `gh` verbs never consult the switch, so an outage does not blind the agents |
| `box-run` | **open**, loud warning on stderr | internal build host; an iotaDB outage would otherwise stop every build fleet-wide, and the owner cannot engage the switch during that outage anyway; the push/egress controls still hold the exfil paths |
| egress (not built) | closed, but keep iotaDB and the Orca control path exempt | see 8.3 |

Missing `fleetsec` binary: hook and shim fail closed (they say so); `box-run` fails open with a warning. Unset
`FLEETSEC_IOTADB` is a store error and follows the same table.

### 8.2 box-run, git push, gh

* **box-run**: `caretaker-fleetsec/integrations/box-run.fleetsec.patch` (verified against the live script with a
  stub: engaged → `REFUSED`, exit 5, before any sync or ssh; allowed and binary-missing both proceed). **Not
  applied**: this repository's Floor forbids editing paths under `.claude/`, so the owner applies it:
  `cp ~/.claude/bin/box-run ~/.claude/bin/box-run.bak && patch ~/.claude/bin/box-run < caretaker-fleetsec/integrations/box-run.fleetsec.patch`.
* **git push / gh**: `fleetsec hooks install --dir ~/.config/fleetsec/hooks` writes `pre-push` and `bin/gh` (it never
  overwrites, never touches git config). To enable fleet-wide **without editing any checkout or worktree**:
  `git config --global core.hooksPath ~/.config/fleetsec/hooks` (the global value was empty on 2026-11-29) and put
  `~/.config/fleetsec/hooks/bin` first on `PATH`. A global `core.hooksPath` replaces each repo's `.git/hooks`; the
  generated `pre-push` therefore chains to the repository's own `pre-push`, but other hook types (pre-commit, …) in
  `.git/hooks` stop running while the global path is set. Undo: `git config --global --unset core.hooksPath`.
* **Limits, stated plainly**: both are client-side. `git push --no-verify`, calling the real `gh` by path, or
  another HTTP client all bypass them. They stop confused or careless agents; they do not stop an adversary who has the
  token. The hard controls are server-side (remove the shared identity's write access / branch protection at GitHub)
  and egress, and are an owner action outside this slice. Where the `gh` shim cannot classify (flags before the
  subcommand such as `gh -R o/r pr view`), the command is treated as mutating: it fails safe.

### 8.3 Egress (documented, not stubbed)

The hook point is roadrunner `crates/executor-oci/src/docker_cli.rs`, `create_args`, the `match &spec.network` block:
`Unrestricted` adds no flag, `None` and `Allowlist` already map to `--network none` (enforcement of the allowlist
does not exist yet). An egress block belongs there as one rule: when the switch is engaged, treat every `NetworkPolicy`
as `None`. A stub was **not** added: it would make roadrunner depend on `caretaker-fleetsec` or shell out to
`fleetsec`, which is a design choice for roadrunner's owner (and the planned item 22 egress proxy, which should call
`fleetsec gate egress` once per connection decision). Host-level egress (nftables on agent hosts) needs the same call
from whatever installs the rules.

### 8.4 Canary alert sink

Unchanged on purpose: canary alerts still go to the **stand-in** (the tests' RESP2 double); no process writes them to
the real iotaDB at `10.0.103.12`. They move there only after item 28 (iotaDB authentication, another worker) lands,
because today anyone on the LAN can read, forge or delete alerts and release the switch. The kill-switch **read** path
is the same exposure: until item 28, the switch is only as trustworthy as an unauthenticated database, which is a
reason to enable the consumers after it, not before. The client has no `AUTH` step yet.
