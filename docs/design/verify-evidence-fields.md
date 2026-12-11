# `caretakerctl verify`: what each gate proved, did not prove, and why it was skipped

Status: **design**, first slice of Orca item 365. Code read at `webfold-ai/caretaker` `origin/main`
= `cf771783d2ef5aca82766dcc35118b1ed06e164a` (2026-12). This slice adds no code: it is the design
page, the test plan ([`verify-evidence-fields-test-plan.md`](verify-evidence-fields-test-plan.md))
and a draft pull request. Gates are not run in this slice.

## 1. What the item asks

Done means, from Orca item 365:

1. the human report **and** `--json-out` carry the four fields for **every** gate:
   `proves`, `does_not_prove`, `next_safe_step` and, for a skipped gate, `skip_reason`;
2. a skipped gate **no longer counts as passed**;
3. deleting one skip reason turns a test red.

The comparison that motivated it (opstruth, item 360) is that each of its probes states what it
proves, what it does not prove and the next safe step, and a skipped probe reports why:
"Skipped is not failed. Unverified is not safe."

## 2. What the code does today (file:line at `cf771783`)

| Thing | Where | What it does |
|---|---|---|
| The report record | `caretakerctl/src/main.rs:432-436` | `VerifyRecord { kind, status, summary }` - three strings, no evidence fields |
| The gate loop | `caretakerctl/src/main.rs:507-522` | maps every `Evidence` row to a record; sets `failed` on a non-pass |
| The skip branch | `caretakerctl/src/main.rs:512` | `if !ev.status.counts_as_passed() { failed = true }` |
| The skip predicate | `caretaker-domain/src/evidence.rs:132-134` | `counts_as_passed = matches!(self, Passed \| Skipped)` - **a skip counts as a pass** |
| Its test | `caretaker-domain/src/evidence.rs:185-191` | `skipped_counts_as_passed` asserts the current behaviour |
| The human per-gate line | `caretakerctl/src/main.rs:515` | `  [{kind:?}] {status:?}: {summary}` |
| The JSON serialiser | `caretakerctl/src/main.rs:524-527` | writes `Vec<VerifyRecord>` as a bare array, no summary |
| The final line | `caretakerctl/src/main.rs:532`, renderer `538-557` | `passed`, or `VACUOUS: nothing was checked (...)`, keyed on the `VACUOUS` marker in a summary |
| Fail-fast in the profile runner | `caretaker-verification/src/lib.rs:835-841` | stops the profile on a non-pass, so a skip would stop it too |

Two facts shape the design:

- **No driver emits `Skipped` today.** At `cf771783` the only occurrences of
  `EvidenceStatus::Skipped` in the workspace are the enum variant, `counts_as_passed` and its test.
  Every gate that cannot establish its answer returns `Failed` (see
  `caretaker-verification/src/gates/mod.rs:17-22`). The skip branch is reachable only from a
  deserialised evidence row (the type is `Serialize + Deserialize` and the daemon persists it) or
  from a future driver. The design therefore has to define a skip's meaning for both, and the
  reason rule cannot live in each driver.
- **A gate can pass having checked nothing.** `ReleaseConfig`, `DocClaim`, `ResearchClaims` and
  `PublishTarball` can return `Passed` with a summary starting `VACUOUS` (for example
  `caretaker-verification/src/gates/tarball.rs:398-405`), and the release gates can pass with a
  `releases not checked: <reason>` note (`caretaker-verification/src/gates/release.rs:342-354`).
  A VACUOUS pass's `proves` must say so, or the new field would over-claim.

## 3. The four fields

Definitions, applied to one row (one gate in one run), not to the gate in general:

| Field | Meaning | Always present? |
|---|---|---|
| `proves` | what this row's verdict actually established, in this checkout at this sha | yes, non-empty |
| `does_not_prove` | what it does not establish - the nearest thing a reader could wrongly infer | yes, non-empty |
| `next_safe_step` | the smallest safe action after this verdict | yes, non-empty |
| `skip_reason` | why the gate was skipped | required when, and only when, the status is `Skipped`; `null` otherwise in JSON, omitted in the human report |

Rules:

- **The four fields never describe a gate's potential.** A `Passed` row says what passed; a
  `Failed` row says what could not be established; a `VACUOUS` pass says that nothing was checked.
- **`skip_reason` is conditional by definition, and enforced.** A `Skipped` row with an empty or
  missing reason is **not reported as Skipped**: it is normalised to `Failed` with the summary
  `skipped without a reason: a skip must say why`. A reasonless skip can therefore never read as
  green, and the requirement is testable by deleting one reason (section 5, test T3).
- **The reason is carried on the row.** When a driver first emits `Skipped`, its summary is
  `SKIPPED: <reason>`; the renderer takes everything after the prefix as `skip_reason`. No new
  persisted field is needed.

## 4. Where each field's value comes from

`proves` and `does_not_prove` are **authored by the gate family**, not derived from a summary string:
they live in a new `caretaker-verification/src/report.rs`, keyed by `EvidenceKind` in an exhaustive
`match` with no wildcard arm, so a new kind cannot be added without writing them. `next_safe_step`
is derived from the status (and the profile name). `skip_reason` is the one field supplied by the
gate author at the moment a gate skips.

| Gate family | `EvidenceKind` | Produced in | `proves` / `does_not_prove` authored next to |
|---|---|---|---|
| Pins | `PinFreshness` | `caretaker-verification/src/gates/pins_gate.rs` | the gate |
| BaseFresh | `BaseFreshness` | `.../gates/base_fresh.rs` | the gate |
| NoRegression | `RegressionCheck` | `.../gates/regression.rs` | the gate |
| ReleaseConfig / DocClaim / InstalledBinary | `ReleaseConsistency`, `DocClaim`, `InstalledBinary` | `.../gates/release.rs` | the gate |
| PublishTarball | `PublishTarball` | `.../gates/tarball.rs` | the gate |
| ResearchClaims | `ResearchClaims` | `.../gates/research.rs` | the gate |
| ReviewLoop / SecurityFindings / CoverageLedger / BuildBox | `PolicyEvaluation`, `DependencyScan` | `.../gates/gate_set.rs` | the gate |
| cargo check / test / clippy / fmt / deny / audit / semver-checks | `Build`, `UnitTest`, `Lint`, `Format`, `CargoDeny`, `CargoAudit`, `SemverCheck` | `caretaker-verification/src/lib.rs` (`CargoArgsDriver`) | the driver |
| QA checks | `VisualRegression`, `AccessibilityAudit`, `WebSecurityScan` | `caretaker-verification/src/qa/` | the QA producer |

Per field:

| Field | Source | Dynamic? | Follow-up |
|---|---|---|---|
| `proves` | `report.rs`, per `EvidenceKind`; a `VACUOUS` summary overrides it with "nothing in this checkout - the gate had no input" | no | the first driver that emits `Skipped` authors its reason |
| `does_not_prove` | `report.rs`, per `EvidenceKind` | no | as above |
| `next_safe_step` | `report.rs`, from `EvidenceStatus` + the profile name | yes | - |
| `skip_reason` | the evidence summary after `SKIPPED:` | yes | - |

`next_safe_step` by status:

| Status | Next safe step |
|---|---|
| `Passed`, not vacuous | none - this gate established its claim; continue with the next gate |
| `Passed`, vacuous | nothing was checked: give the gate its input or record why there is none before treating this as green |
| `Failed` | fix the cause the summary names, then re-run `caretakerctl verify --profile <profile>`; do not merge on the strength of the other gates |
| `Skipped` | run this gate by hand (the profile that contains it); this run is not verified |
| `TimedOut`, `InfrastructureError` | re-run; if it repeats, fix the environment the summary names |
| `Neutral`, `Cancelled`, `Pending`, `Running` | re-run; none of these is a pass |

The release-lookup note (`releases not checked: ...`) stays a `Passed` row with a note: AGENTS.md
documents that behaviour as deliberate, and reclassifying it as a skip is a separate decision. Its
`does_not_prove` names the release lookup it could not do.

## 5. The counting rule

**A skip is its own verdict and never a pass.**

- `EvidenceStatus::counts_as_passed` becomes strict: `matches!(self, Self::Passed)`
  (`caretaker-domain/src/evidence.rs:132-134`). Its test is rewritten to
  `skipped_is_not_a_pass`. All call sites are updated: `caretakerctl/src/main.rs:512`,
  `caretaker-verification/src/lib.rs:837`, `caretaker-verification/src/gates/gate_set.rs:188`
  (a test that already asserts a failure is not a pass).
- **Fail-fast does not treat a skip as a known-bad state.** `run_profile`
  (`caretaker-verification/src/lib.rs:835-841`) stops on anything that is neither `Passed` nor
  `Skipped`, so a skip does not abort the gates after it (which would manufacture more skips).
- **`caretakerctl` tallies instead of a single `failed` flag**: `passed`, `failed`, `skipped`,
  `vacuous`. A `Failed`, `TimedOut` or `InfrastructureError` row still fails the run.
- **A skip makes the run exit non-zero by default** (`--allow-skip` opts out), because a gate
  that did not run is not a pass and "unverified is not safe"; the row itself still says
  `Skipped`, never `Failed`. This changes nothing observable today - no gate emits a skip - and is
  the honest default once one does.
- **The final line never says `passed` when a gate was skipped.** Precedence:
  `VACUOUS` (every row vacuous, no skip) > `NOT VERIFIED` (any skip) > `passed`. Examples:
  - `caretakerctl verify: rust-standard NOT VERIFIED: 1 gate skipped (DocClaim); 4 passed`
  - `caretakerctl verify: rust-standard passed` (no skip, no vacuous)
  - `caretakerctl verify: publish VACUOUS: nothing was checked (PublishTarball)`

## 6. The JSON shape

Today `--json-out` writes a bare array of `{kind, status, summary}` (`main.rs:524-527`). It becomes
one object with a summary that gains `skipped`:

```json
{
  "profile": "rust-standard",
  "head": "cf771783d2ef5aca82766dcc35118b1ed06e164a",
  "summary": { "passed": 4, "failed": 0, "skipped": 1, "vacuous": 0 },
  "gates": [
    {
      "kind": "Pins",
      "status": "Passed",
      "summary": "...",
      "proves": "every git pin resolves to a live remote and Cargo.lock holds one commit per git source",
      "does_not_prove": "that the pinned revisions build, or that a floating branch pin is current",
      "next_safe_step": "none - this gate established its claim; continue with the next gate",
      "skip_reason": null
    },
    {
      "kind": "DocClaim",
      "status": "Skipped",
      "summary": "SKIPPED: gh is not authenticated, so GitHub releases could not be listed",
      "proves": "...",
      "does_not_prove": "...",
      "next_safe_step": "run this gate by hand where gh is authenticated; this run is not verified",
      "skip_reason": "gh is not authenticated, so GitHub releases could not be listed"
    }
  ]
}
```

- `skip_reason` is always a key: a string for a skip, `null` otherwise.
- `status` keeps today's strings (`Passed`, `Failed`, ...) so the change is additive where it can be.
- **Compatibility:** no in-repo consumer parses `--json-out` at `cf771783` (a workspace grep for
  `VerifyRecord` / `json_out` finds only `caretakerctl/src/main.rs`). The shape change is safe here;
  it is still called out in the PR.

## 7. The human report

```
caretakerctl verify: profile=rust-standard workdir=/src/caretaker head=cf77178...
  [Pins] Passed: ...
    proves: every git pin resolves to a live remote and Cargo.lock holds one commit per git source
    does not prove: that the pinned revisions build, or that a floating branch pin is current
    next safe step: none - this gate established its claim; continue with the next gate
  [DocClaim] Skipped: SKIPPED: gh is not authenticated, so GitHub releases could not be listed
    proves: ...
    does not prove: ...
    next safe step: run this gate by hand where gh is authenticated; this run is not verified
    skip reason: gh is not authenticated, so GitHub releases could not be listed
caretakerctl verify: rust-standard NOT VERIFIED: 1 gate skipped (DocClaim); 1 passed
```

## 8. Blast radius

- No new gate, no change to `Evidence` (the persistence shape), no migration. `caretaker-domain`
  changes one predicate and its test.
- The daemon and dashboard do not read these fields and are unchanged; if they later render the
  same report, the narrative moves from `caretaker-verification` into a shared crate.
- The forge check-run mapping is untouched: it maps GitHub conclusions to its own status strings,
  not to `EvidenceStatus`.

## 9. Alternatives considered

1. **Carry the fields on `Evidence`** (new fields, or the existing untyped `labels: BTreeMap`).
   Rejected for this slice: `Evidence` is a persistence shape and new fields mean SQL in
   `caretaker-evidence` plus a migration; `labels` is untyped and would put prose at an API
   boundary. Revisit if the daemon must render the same report.
2. **Author the narrative in `caretakerctl`.** Rejected: the gate authors know what their gate
   proves, and `caretakerctl` would become a second, stale description of every gate.
3. **Treat a skip as a failure.** Rejected: the item buys the distinction `Skipped != Failed`
   ("Skipped is not failed"). The exit code, not the verdict, carries the "not verified"
   consequence.

## 10. Tests

The plan is in [`verify-evidence-fields-test-plan.md`](verify-evidence-fields-test-plan.md):
T1 four fields present for every gate, T2 skipped is not passed (with the mutation that restores
the old behaviour), T3 deleting one skip reason turns a test red.
