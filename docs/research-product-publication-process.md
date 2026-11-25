# WF-RD-001 in caretaker: what is enforced, and the gate still to build

**Status:** proposed. **Process text:** [WF-RD-001](https://github.com/webfold-ai/monoid-train-benchmarks/blob/1a5e5f9/docs/PROCESS-WF-RD-001.md) (one home for the text; this file does not copy it).
caretaker owns normative standards and their enforcement (`AGENTS.md`), so it records here which
controls are mechanical, which are review controls, and what the first mechanical gate needs.

## 1. Control classes

| Class | Meaning | WF-RD-001 controls |
|---|---|---|
| **Mechanical** | A gate reads a file and fails. No waiver. | claim-record fields, enumerated values, ICD 203 term sets, "cited is never VERIFIED", confidence/likelihood not combined in one sentence |
| **Mechanical, exists** | A gate already enforces it | REVIEW-004: a paper review record must pass `caretaker-gate review-loop` (see `docs/practices/goldfish-review-loop.md`); WF-RD-001 §16.4 makes this process the `standard` input to that loop |
| **Mechanical, later** | Needs a parser for prose blocks | LANG-005 to LANG-008 length limits, only inside blocks marked as controlled prose (LANG-016); narrative prose is exempt (LANG-014) |
| **Review** | A person decides; the decision record is the evidence | gate PASS/REVISE/HOLD/STOP, ACH-001 to ACH-010, G2-006 sequestered data, REV-001 to REV-006 |
| **Out of scope for caretaker** | Lives in the agent or the store | agent completion records (telos), memory records (memorybench), incident analysis (peregrine-sre) |

## 2. The gate: `ResearchClaims` (not implemented)

Profile `rust-research`, opt-in like `rust-release`. A repository with no `paper/CLAIMS.yaml` passes and says
`VACUOUS`. A file that cannot be read or parsed is **Failed**, never skipped.

A row is **published** when it carries any of `confidence`, `likelihood`, `recheck_triggers` or
`approved_wording`. A published row MUST carry all of:

- `confidence`: LOW, MODERATE or HIGH.
- `recheck_triggers`: a non-empty list.
- `approved_wording.technical` and `approved_wording.public`.

Further failures:

- `likelihood` present and not an ICD 203 term; or terms from two rows of the scale mixed in one claim.
- An `approved_wording` sentence containing both a confidence expression and a likelihood term.
- A row whose baseline is `cited` with status VERIFIED.

Required evidence: a clean fixture that passes, and one mutant per rule that fails (missing field,
empty list, `VERY_HIGH`, `probably`, combined sentence, cited-VERIFIED, unparseable YAML). A test that
survives the removal of its check is rejected (Pillar 4 style).

### What blocks it today (found by reading the workspace)

1. **No YAML parser.** No crate in this workspace depends on one (`toml` and `toml_edit` only). The gate
   needs one. `webfold` uses `serde_norway` (the maintained fork; `serde_yaml` is unmaintained,
   RUSTSEC-2024-0449). Adding it is a dependency change that must pass `cargo deny` and `cargo audit`.
2. **A new evidence kind.** `caretaker-domain/src/evidence.rs` declares `EvidenceKind`. A new variant
   (`ResearchClaims`) is a persistence shape, so it needs a `caretaker-evidence` migration
   (`AGENTS.md`: all persistence shapes are declared in `caretaker-domain`).
3. **Wiring.** `ProfileCommand` in `caretaker-verification/src/lib.rs`, a driver in `gates/`
   (pattern: `gates/release.rs`), and `caretakerctl`.

Files: `caretaker-domain/src/evidence.rs`, a migration, `caretaker-verification/src/lib.rs`,
`gates/mod.rs`, `gates/research.rs` (new), `Cargo.toml`. That is more than one slice; split it as:
(a) domain variant + migration, (b) the driver and its mutants, (c) profile and docs.

## 3. Not done

The gate is not written. Two worker attempts to build it on 2026-11-25 failed before starting, because
the Pi and opencode providers were rate-limited. Nothing in this file is a measured result.
