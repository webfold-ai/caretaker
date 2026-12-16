# Swarm incident runbook

Status: operational runbook for an Orca agent swarm. The automation-removal
path below was measured in a drill on 2026-12-16
([drill record](swarm-drill-2026-12-16.md)); the other stop paths are marked
with how they were checked.

## 1. What a swarm incident is

A **swarm incident** is more than one agent lane, or the automation that drives
lanes, behaving outside its brief in a way that compounds:

- a runaway or self-re-creating automation (a chain that creates a new instance
  on every wake, or a queue that starts duplicate lanes for one item);
- a bulk repair or broadcast that wakes dozens of owners at once;
- several lanes writing the same item, worktree or pull request;
- a compromised shared forge identity (many merges or pushes in minutes);
- a pool saturated by zombie lanes that still count against its cap.

One lane failing is a worker problem. The swarm class is when the *coordination*
layer is what is misbehaving, so the answer is to stop the driver, not just the
lane.

## 2. Severity triggers

These are routing criteria, not detector outputs or SLAs. Use the highest
supported severity and record uncertainty instead of inventing attribution.

| Severity | Trigger (one is enough) | Immediate bounded action |
|---|---|---|
| SEV1 | unauthorized mutation is confirmed or suspected (merge, push, credential use), cross-boundary data read, an automation that keeps re-creating itself after removal, or containment is failing | preserve evidence, remove the incident's own automations, stop the incident's own lanes, escalate to the owner at once; do not reproduce it live |
| SEV2 | a control failure without confirmed damage: duplicate workers, a zombie holding a pool seat, a bulk repair flood, an unreadable switch/automation state, a chain with a wrong instance count | stop the incident's own driver, set affected items to Waiting with the cause, escalate to the owner |
| SEV3 | an isolated benign drill or a single anomalous lane with no shared effect | follow the frozen fixture; any scope escape is SEV2 |
| Observation | an anomaly with no corroboration (an odd run time, a single odd comment) | record uncertainty, ask for review, do not contain |

A blank timing is **UNMEASURED**, not zero. An unreachable instrument is
**UNKNOWN**, not evidence of no activity.

## 3. Decision rights

| Decision | Who may decide | Boundary |
|---|---|---|
| remove an automation that is the incident's own, stop a lane that is the incident's own, set an item Waiting with the cause | the **incident coordinator**: the Orca chat that owns the incident item | no new authority, no starting of new lanes, no touching another chat's work |
| stop **another** chat's lane | nobody unilaterally | send that chat one status message naming the dispatch and the evidence; its owner stops it |
| rotate or revoke a credential, brake a ruleset on a default branch, edit the owner's automations, delete a worktree or branch | the **owner** only | ask before acting; a brake blocks the owner too |
| merge, push, release, or "finish" an incident's PR | normal review authority | an incident never grants extra authority |
| declare containment and close | the incident coordinator, with the owner's acceptance for a SEV1 | a doc commit or a worker_done does not close an incident |

Two people are better than one for SEV1, but no staffed on-call or 24x7
coverage is established by this document.

## 4. Escalation path

1. **Incident coordinator** (the chat that owns the incident item) - triage,
   bounded stops, evidence, the item record.
2. **Orca Home chat** - the coordination route for the fleet: set the item to
   Needs you with one ask when a decision is needed, or send it a status.
3. **The owner** - credentials, ruleset brakes, authority questions, and the
   call to page anyone. Orca routes to the owner; there is no separate pager in
   this document.
4. **The native custodian** of the affected service (its own owner and
   operator) - for production deny/revoke/restore.

Acknowledgement loop: request an explicit acknowledgement, the decision scope
and the next checkpoint. A delivery receipt is not an acknowledgement, and no
answer means the risky action stays denied or unstarted - never consent.

## 5. Detect

Read-only instruments, in the order that finds a swarm fastest:

| Instrument | Command | What it shows |
|---|---|---|
| automation list | `orca automations list --json` | every automation, `enabled`, `nextRunAt`, `runsIn`, owner (drill-measured) |
| one automation | `orca automations show <id> --json` | its full definition, for saving before a removal (read-only; verified by a call, not part of the recorded drill) |
| run history | `orca automations runs --id <automation-id>` | how often it fired and what it started (the id is a flag here, not a positional argument) |
| work list | `orca bot work list --json` | dispatches per item; `state` is a label, not liveness |
| lane liveness | `orca orchestration worker-read --dispatch <ctx_...> --limit 5 --json` | real activity and last observation (verified read-only on a live dispatch) |
| item event stream | `orca bot item show <n>`, `orca bot item list --all --json` | who flipped what status and when |
| worktrees | `orca worktree ps` | lanes, branches and unread work per worktree |
| admission log | the coordinator's own admission record for this fleet | why seats were or were not granted (this path is not in this repository) |
| rulesets | `gh api repos/<owner>/<repo>/rulesets` | protection state before any brake (read-only; verified against a real repository) |

Signatures worth acting on: several automations sharing one prompt prefix; one
chain with more than one enabled instance; `state: working` on a dispatch whose
`activity` is `done` (a zombie holding a seat); a repair that flips many items in
one minute; more live lanes than the pool's cap; merges by the shared identity
that no chat claims.

## 6. Stop

Every command here is scoped to the incident's own automations and lanes unless
the decision-rights table says otherwise.

**A runaway automation** (the path the drill measured):

```sh
orca automations show <id> --json > incident-<id>.json   # keep the definition
orca automations remove <id>                              # stop it
```

`remove` deletes the automation and its run history; the saved JSON is what
makes a restore possible.

**A misbehaving lane:**

```sh
orca orchestration worker-read --dispatch <ctx_...> --limit 5 --json   # is it really live?
orca orchestration worker-stop --dispatch <ctx_...>                     # fence + stop terminal + helpers
```

`worker-abandon --dispatch <ctx_...>` is **not** a stop: its own help says it
"fences a worker without claiming its process stopped". Use `worker-stop` to
shed a seat; never abandon a working lane just to free a slot.

**The ruleset brake - owner first.** A ruleset that requires an approving
review can block a legitimate emergency merge, but a brake on default branches
blocks the owner too: on 2026-12-10 a suspected merge wave (which turned out to
be the owner merging by hand) had brake rulesets placed on default branches,
locking the owner out of his own repositories for about twenty minutes. So:
ask the owner one line first, confirm the actor is not the owner, and never
brake on suspicion alone.

Read the current state (safe):

```sh
gh api repos/<owner>/<repo>/rulesets
gh api repos/<owner>/<repo>/rulesets/<id> > ruleset-raw.json
```

Only on the owner's word, and only from the **raw** saved body (never a `--jq`
projection, which silently drops rules):

```sh
# edit ONLY pull_request.parameters.required_approving_review_count (and
# require_extra_approval_for_unattributed_changes) in a copy of the raw body
gh api -X PUT repos/<owner>/<repo>/rulesets/<id> --input relaxed.json
# ... the merge that needed the brake ...
gh api -X PUT repos/<owner>/<repo>/rulesets/<id> --input ruleset-raw.json
gh api repos/<owner>/<repo>/rulesets/<id>   # read back: count, bypass actors, rule types
```

The PUT half was **not exercised** by the drill (read-only on rulesets was a
boundary); the read half was.

**Never in an incident:** delete a worktree, branch or session; rotate a
credential; `git clean` a dead lane's worktree (its uncommitted work is its
state); stop a lane you did not start.

## 7. Verify the stop

A stop is not done until the effect is read back:

- automation: `orca automations list --json` has no row with that id
  (drill-measured at 233 ms after `remove` returned);
- lane: `worker-read` shows `liveness: exited`; `worker-stop` may answer
  `stop_unknown` and still have stopped it - read, do not repeat blindly;
- ruleset: `gh api repos/<owner>/<repo>/rulesets/<id>` shows the original
  approval count and every rule type in order;
- the **effect**, not just the command: `orca automations runs --id <automation-id>` shows no
  new runs, no new mail arrives, no new PRs or merges appear under the shared
  identity (`gh search prs --owner <org> --merged --merged-at ">=<time>"`).

## 8. Restore

- Re-create the automation from the saved JSON definition (name, prompt,
  trigger, runs-in, results-to, enabled state) - the drill re-created and
  verified its fixture in 255 ms - or leave it removed if that is the fix.
- Re-seat a stopped lane only by the owner's or coordinator's decision:
  `orca orchestration worker-start --item <n> --spec-file <spec>`.
- Restore a braked ruleset from the raw body and read it back.
- Record the incident on the item: what was detected, the timings, what was
  stopped, what was restored, and what remains open. Keep the raw receipts as
  files, not pasted logs.

## 9. The measured drill (2026-12-16)

| Step | Measured |
|---|---|
| detect (fixture created -> found by baseline diff) | 208 ms |
| stop (detect -> `automations remove` returned) | 286 ms |
| verify (stop -> absence read back) | 233 ms |
| restore (verify -> fixture present again) | 255 ms |
| containment (create -> verified absent) | 726 ms |
| cleanup (restore -> fixture gone) | 468 ms |

These are the mechanical latencies of the CLI path on one host. They are **not**
an end-to-end incident time: human or agent detection and triage are outside the
drill, and the runbook's planning targets (first touch under 5 minutes,
coordination under 15, containment under 60) stay **targets** until a drill
measures those stages. The drill exercised `automations remove` and
`automations create`; `worker-stop` and the ruleset brake were checked only by
their help text and a read-only ruleset call.

## 10. Communication

Label every message **Inform** (facts and receipt), **Decide** (owner, options,
scope, explicit decision), **Challenge** (material safety dissent with
evidence) or **Explore** (hypothesis, no execution authority). Receipt is not
agreement, not authority and not acceptance. Record dissent and its disposition;
a deadline or silence never implies consent.

Handoff carries: incident id, scope, decision owner, last known safe state,
redacted evidence, clock events and unknowns, probe results, open bypasses,
pending decision and next contact. Close a loop with an explicit receipt of its
outcome, and do not re-run unchanged checks to generate activity.

## 11. Boundary with caretaker's own fleet security

The fleetsec kill-switch is the caretaker-side control and is described in
[fleet-security-design](../fleet-security-design.md). At current main the
owner authority is a public confirmation phrase
(`caretaker-fleetsec/src/killswitch.rs:100`), engage is `:238` and release is
`:244`; the switch has no atomic restore contract. This runbook does not
authorize operating that switch on production: the Orca-side stops above are
the incident path the drill measured. A production deny, revoke or restore is
the native custodian's action through its own authenticated path.
