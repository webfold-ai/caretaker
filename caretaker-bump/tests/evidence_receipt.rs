//! The evidence receipt's signer, and the guard that stops the mode-dependent rows from passing
//! without running. The bodies live in `tests/common/` and are shared with `#[cfg(test)]` wrappers in
//! `src/apply.rs`, because CI runs `cargo test --workspace --lib`, which does not run this file. This
//! file is the integration-target run of the same rows (`cargo test --workspace` locally, or any
//! job that runs integration tests); see `common/receipt_rows.rs` for what each row is about.

#[path = "common/mode_guard.rs"]
mod mode_guard;
#[path = "common/receipt_rows.rs"]
mod receipt_rows;
#[path = "common/row_coverage.rs"]
mod row_coverage;

#[test]
fn evidence_that_could_not_be_written_has_no_signer_no_key_id_and_no_verify_instruction() {
    receipt_rows::row_evidence_that_could_not_be_written_has_no_signer_no_key_id_and_no_verify_instruction();
}

#[test]
fn evidence_written_but_ignored_by_git_names_the_signer_that_signed_it() {
    receipt_rows::row_evidence_written_but_ignored_by_git_names_the_signer_that_signed_it();
}

#[test]
fn when_modes_are_not_enforced_the_guard_skips_visibly_and_says_why() {
    mode_guard::row_when_modes_are_not_enforced_the_guard_skips_visibly_and_says_why();
}

#[test]
fn when_a_run_requires_the_mode_rows_a_skip_is_a_failure_not_a_green() {
    mode_guard::row_when_a_run_requires_the_mode_rows_a_skip_is_a_failure_not_a_green();
}

#[test]
fn the_mode_probe_agrees_with_the_effective_uid() {
    mode_guard::row_the_mode_probe_agrees_with_the_effective_uid();
}

#[test]
fn the_guard_really_prints_skipped_and_really_fails_when_required() {
    mode_guard::row_the_guard_really_prints_skipped_and_really_fails_when_required(
        "evidence_that_could_not_be_written_has_no_signer_no_key_id_and_no_verify_instruction",
    );
}

#[test]
fn every_shared_row_has_a_wrapper_in_both_places() {
    row_coverage::row_every_shared_row_has_a_wrapper_in_both_places();
}

#[test]
fn the_row_scanner_finds_definitions_and_calls() {
    row_coverage::row_the_row_scanner_finds_definitions_and_calls();
}
