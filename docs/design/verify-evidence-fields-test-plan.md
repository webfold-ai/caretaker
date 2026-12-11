# Test plan: `caretakerctl verify` evidence fields (Orca item 365, first slice)

Companion to [`verify-evidence-fields.md`](verify-evidence-fields.md). Code read at `cf771783`.
Every test below names the crate, the file and the module it lands in. None is implemented in this
slice.

A shared fixture table, used by T1 and T3, lives next to the narrative:

```rust
// caretaker-verification/src/report.rs, #[cfg(test)] mod tests
const ROWS: &[(EvidenceKind, EvidenceStatus, &str)] = &[
    (EvidenceKind::PinFreshness, EvidenceStatus::Passed, "pins ok"),
    (EvidenceKind::BaseFreshness, EvidenceStatus::Failed, "`git fetch` failed"),
    (EvidenceKind::RegressionCheck, EvidenceStatus::Passed, "no regression"),
    (EvidenceKind::ReleaseConsistency, EvidenceStatus::Passed,
     "VACUOUS: nothing to check"),
    (EvidenceKind::DocClaim, EvidenceStatus::Skipped,
     "SKIPPED: gh is not authenticated, so GitHub releases could not be listed"),
    (EvidenceKind::InstalledBinary, EvidenceStatus::InfrastructureError, "no binary on PATH"),
    (EvidenceKind::PublishTarball, EvidenceStatus::Passed, "tarball matches"),
    (EvidenceKind::ResearchClaims, EvidenceStatus::Passed, "2 claim rows"),
    (EvidenceKind::Build, EvidenceStatus::Passed, "Build passed"),
    (EvidenceKind::UnitTest, EvidenceStatus::TimedOut, "timed out after 3600s"),
    (EvidenceKind::Lint, EvidenceStatus::Failed, "clippy warning"),
    (EvidenceKind::Format, EvidenceStatus::Passed, "fmt clean"),
    (EvidenceKind::PolicyEvaluation, EvidenceStatus::Passed, "review-loop: clean"),
    (EvidenceKind::VisualRegression, EvidenceStatus::Neutral, "no baseline"),
];
```

It covers every family the profiles can produce and every status except `Pending`/`Running`
(non-terminal, never reported).

## T1 - the four fields are present for every gate

**Crates and files**

| Test | Crate | File | Module |
|---|---|---|---|
| `every_gate_kind_has_a_proves_and_a_does_not_prove` | `caretaker-verification` | `src/report.rs` | `#[cfg(test)] mod tests` |
| `every_row_renders_all_four_fields` | `caretakerctl` | `src/main.rs` | `mod verify_record_tests` |
| `json_out_carries_the_four_fields_and_the_summary` | `caretakerctl` | `tests/verify_json.rs` (integration) | - |

**Assertions**

1. For every row of `ROWS`: `proves`, `does_not_prove` and `next_safe_step` are non-empty, and
   `skip_reason.is_some()` exactly when `status == Skipped`.
2. The `match` on `EvidenceKind` in `report.rs` has no wildcard arm: a new `EvidenceKind` fails to
   compile until it has a narrative. (This is the completeness guarantee; the test above is the
   runtime one.)
3. A `Passed` row whose summary starts `VACUOUS` has a `proves` that says nothing was checked, and
   one whose summary carries `releases not checked:` has a `does_not_prove` that names the release
   lookup.
4. The `VerifyRecord` serialised with `serde_json` has the keys `proves`, `does_not_prove`,
   `next_safe_step`, `skip_reason` for every row (with `skip_reason: null` for a non-skip).
5. The integration test runs the real binary (`CARGO_BIN_EXE_caretakerctl`) in a `tempfile` git
   fixture with `.caretaker/review-loop.json` and
   `caretakerctl verify --profile review-loop --json-out out.json` - a profile that runs no cargo -
   then parses `out.json` and asserts the object shape of section 6 of the design page, including
   `summary.skipped == 0` and all four fields on the single gate.

## T2 - a skipped gate is not passed

**Crates and files**

| Test | Crate | File | Module |
|---|---|---|---|
| `skipped_is_not_a_pass` (rewrites `skipped_counts_as_passed`) | `caretaker-domain` | `src/evidence.rs` | `mod tests` |
| `a_skipped_gate_is_named_and_never_reads_as_passed` | `caretakerctl` | `src/main.rs` | `mod final_line_tests` |
| `a_profile_does_not_stop_after_a_skip` | `caretaker-verification` | `src/lib.rs` | `mod tests` |

**Assertions**

1. `EvidenceStatus::Skipped.counts_as_passed()` is `false`; `Passed` is `true`; `Neutral`,
   `Failed`, `InfrastructureError` stay `false`.
2. `final_line("p", &[rec_status("DocClaim", "Skipped", "SKIPPED: no gh"), rec("Pins", "ok")])`
   contains `NOT VERIFIED` and `DocClaim`, and does **not** contain `" passed"`. A run with only
   passes still says exactly `caretakerctl verify: p passed`, and a fully vacuous run still says
   `VACUOUS`.
3. In the `caretakerctl` tally, a `Skipped` row increments `skipped`, not `passed`; the run exits
   non-zero unless `--allow-skip`.

**The mutation that restores the old behaviour:** change `counts_as_passed` back to
`matches!(self, Self::Passed | Self::Skipped)`. `skipped_is_not_a_pass` and
`a_skipped_gate_is_named_and_never_reads_as_passed` both go red. That is the control that says the
tests test the change and not the world.

## T3 - deleting one skip reason turns a test red

**Crates and files**

| Test | Crate | File | Module |
|---|---|---|---|
| `every_skipped_gate_states_a_reason` | `caretaker-verification` | `src/report.rs` | `mod tests` |
| `a_skip_without_a_reason_is_a_failure_not_a_pass` | `caretaker-verification` | `src/report.rs` | `mod tests` |

**Assertions**

1. For every `ROWS` entry with `EvidenceStatus::Skipped`, `skip_reason` is `Some(r)` with
   `!r.trim().is_empty()`.
2. `normalise(EvidenceStatus::Skipped, "SKIPPED:")` and
   `normalise(EvidenceStatus::Skipped, "no reason at all")` both yield
   `(EvidenceStatus::Failed, None)` with a summary containing `skipped without a reason`.
3. `skip_reason` is the text after `SKIPPED:`, trimmed, so a reason cannot be silently truncated to
   the prefix.

**The mutation:** delete the reason from the `DocClaim` row of `ROWS` (or make `normalise` return
`None` for a skip). `every_skipped_gate_states_a_reason` goes red. Deleting the whole row instead
would only move the coverage gap to T1, whose "every family" check also fails - one reason removed,
two tests red.

## What the box seat runs before review

`cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`;
`cargo test -p caretaker-domain -p caretaker-verification -p caretakerctl`; then the two new test
groups by name (`skipped_is_not_a_pass`, `every_skipped_gate_states_a_reason`,
`every_row_renders_all_four_fields`, `json_out_carries_the_four_fields_and_the_summary`). The
mutation controls are run by hand: apply the mutation, watch the named test fail, revert.

**Gates not run in this slice.**
