# WF-RD-001 in caretaker: what is enforced, and the gate still to build

**Status:** the gate in section 2 is implemented; the rest is proposed. **Process text:** [WF-RD-001](https://github.com/webfold-ai/monoid-train-benchmarks/blob/1a5e5f9/docs/PROCESS-WF-RD-001.md) (one home for the text; this file does not copy it).
caretaker owns normative standards and their enforcement (`AGENTS.md`), so it records here which
controls are mechanical, which are review controls, and what the first mechanical gate needs.

## 1. Control classes

| Class | Meaning | WF-RD-001 controls |
|---|---|---|
| **Mechanical** | A gate reads a file and fails. No waiver. | claim-record fields, enumerated values, ICD 203 term sets, confidence and likelihood not combined in one sentence (`ResearchClaims`, section 2) |
| **Mechanical, exists** | A gate already enforces it | REVIEW-004: a paper review record must pass `caretaker-gate review-loop` (see `docs/practices/goldfish-review-loop.md`); WF-RD-001 §16.4 makes this process the `standard` input to that loop |
| **Mechanical, later** | Needs a parser for prose blocks | LANG-005 to LANG-008 length limits, only inside blocks marked as controlled prose (LANG-016); narrative prose is exempt (LANG-014) |
| **Review** | A person decides; the decision record is the evidence | gate PASS/REVISE/HOLD/STOP, ACH-001 to ACH-010, G2-006 sequestered data, REV-001 to REV-006 |
| **Out of scope for caretaker** | Lives in the agent or the store | agent completion records (telos), memory records (memorybench), incident analysis (peregrine-sre) |

## 2. The gate: `ResearchClaims`

**Status: implemented** in this PR (`caretaker-verification/src/gates/research.rs`), opt-in as profile
`rust-research` (`caretakerctl verify --profile research`).

A repository with no `paper/CLAIMS.yaml` passes and says `VACUOUS`. A file that cannot be read or parsed is
**Failed**, never skipped.

A row is **published** when it carries any of `confidence`, `likelihood`, `recheck_triggers` or
`approved_wording`. A published row MUST carry all of:

- `confidence`: LOW, MODERATE or HIGH.
- `recheck_triggers`: a non-empty list.
- `approved_wording.technical` and `approved_wording.public`.

Further failures:

- `likelihood` present and not exactly one ICD 203 term; or terms from both rows of the scale in one row.
- An `approved_wording` sentence containing both a confidence expression and a likelihood term.

The rules mirror `iotadb::memory::claims_published` (webfold-ai/iotadb PR #54), which applies the same
checks to claims in the durable store. A change to one needs the same change in the other.

**Dropped from the first draft of this spec:** "a row whose baseline is `cited` with status VERIFIED". The
register has no VERIFIED field (its status words are `measured` and `cited`), so the rule had nothing to
check.

### Evidence

Tested on the build box: 15 new tests, and the whole `caretaker-verification` (61) and `caretaker-domain`
(148) test sets still pass. Negative controls, each on the clean tree and restored after: removing the
combined-sentence check, the mixed-rows check or the recheck-trigger check, widening the confidence word set,
and letting an unparseable file fall through to an empty register each turn at least one test red.

### Two earlier claims in this document were wrong

1. "A new `EvidenceKind` needs a migration." It does not. The `kind` column is `TEXT NOT NULL` with no
   constraint, and the enum is stored by its `snake_case` name. The comment in `evidence.rs` that said so was
   stale and is corrected.
2. "No YAML parser." True, and now fixed: `serde_norway = "0.9"` (the maintained fork; `serde_yaml` is
   unmaintained, RUSTSEC-2024-0449) is added as a workspace dependency, the same crate `webfold` uses.

## 3. Not done

- **`cargo deny check` is red, and not because of this change.** Advisories fail on a `url` stack overflow
  (`Url::origin()` on nested `blob:` URLs) and licenses fail on `transcode` being unlicensed. Neither
  finding names `serde_norway` or `unsafe-libyaml-norway`. I did not check the base commit for the same two
  findings.
- The length check for controlled prose (LANG-005) is not a gate here. The paper compiler in iotaDB
  (PR #55) applies it where it can tell controlled prose from narrative.
- No repository runs the `rust-research` profile in a pipeline yet.
