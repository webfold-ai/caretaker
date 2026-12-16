# Swarm incident drill - 2026-12-16

One run of the [swarm incident runbook](swarm-incident-runbook.md)'s
detect-stop-verify-restore path on a safe fixture, with wall-clock timings. This
is a drill of the Orca automation-removal path, not of production containment.

## Fixture and boundaries

- Fixture: a **disabled** Orca automation named `item35 drill fixture`, yearly
  cron (`0 0 1 1 *`), prompt "do nothing", `--runs-in new --results-to none`, so
  it never ran anything.
- Created by the drill, removed by the drill, restored by the drill, removed
  again at cleanup. Final state: absent (verified).
- Not touched: any other automation, any live lane, any ruleset, any worktree,
  any credential.
- Clock: wall clock on a single host (`date +%s%N`), so the numbers are
  end-to-end CLI latency, not a monotonic clock receipt.

## Measured sequence

Detection is a real diff against a baseline taken 30 seconds earlier, not a
lookup of the known id:

1. `orca automations list --json > baseline.json`
2. create the fixture; `orca automations list --json > after-create.json`; the
   new id is the set difference (`208 ms` after creation)
3. `orca automations remove <new id>` (`286 ms` after detection)
4. `orca automations list --json`; id absent (`233 ms` after stop)
5. re-create the fixture, verify it is present (`255 ms` after verification)
6. remove the restored fixture and verify it is absent (cleanup, `468 ms`)

## Timings

```
create           263.30 ms
detect (create->instrument diff)        207.78 ms
stop   (detect->remove returned)        285.56 ms
verify (stop->absence read back)        233.14 ms
restore (verify->present again)         255.45 ms
containment (create->verified absent)   726.47 ms
cleanup (restore->fixture gone)         467.99 ms
```

Receipt lines (UTC):

```
2026-12-16T08:10:34.630Z drill start: fixture 'item35 drill fixture', cron '0 0 1 1 *', disabled
2026-12-16T08:10:34.848Z baseline snapshot taken: 18 automations
2026-12-16T08:10:35.114Z fixture created
2026-12-16T08:10:35.349Z detected new automation(s): 1e0b9128-... item35 drill fixture
2026-12-16T08:10:35.607Z stop issued: orca automations remove 1e0b9128-...
2026-12-16T08:10:35.840Z verified absent (1e0b9128-...)
2026-12-16T08:10:36.324Z restored as ff348e3f-... and verified present
2026-12-16T08:10:36.802Z cleanup done: ff348e3f-... removed and verified absent
```

## What this drill does and does not prove

- **Proves:** the automation list is a sufficient detection instrument for a
  new automation; `automations remove` takes effect and the absence is
  readable immediately; the saved definition can be re-created and verified.
  All four steps complete in under one second each on this host.
- **Does not prove:** end-to-end incident latency. Human or agent noticing,
  triage, severity choice, escalation and acknowledgement are outside the
  fixture, and are where an incident's minutes actually go. The runbook's
  planning targets (first touch < 5 min, coordination < 15 min, containment <
  60 min) remain **targets**.
- **Not exercised:** `worker-stop` against a live dispatch (checked by its help
  text only), and the ruleset brake's write half (read-only was a boundary; the
  read half was checked against a real repository).
- The fixture's automation ids are ephemeral and are not authority: the drill
  proves the path, not any permission.
