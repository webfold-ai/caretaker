# Port ledger: every upstream test, and where it went

Upstream: cloudflare/security-audit-skill (MIT, Copyright (c) 2025-2026 Cloudflare, Inc.),
`skills/security-audit/validate-findings.test.cjs` and `validate-coverage-ledger.test.cjs`.
Nothing is dropped silently: each row is a Rust test, or "n/a" with the reason.

## validate-findings.test.cjs

| Upstream test | Rust |
|---|---|
| schema is an actual top-level array with exactly three branches | `findings_port::schema_is_a_top_level_array_with_exactly_three_branches` |
| accepts a producer-shaped findings document through the CLI | `findings_port::run_gate_reports_pass_and_failure_through_the_file_path`, `lone_surrogate_escapes_survive_parsing...` (producer-shaped document incl. lone surrogates, parsed from text) |
| accepts empty output and each complete branch | `accepts_empty_output_and_each_complete_branch` |
| allows a one-line finding trace | `allows_a_one_line_finding_trace` |
| rejects empty required content | `rejects_empty_required_content` |
| preserves exact payload and replacement-code strings | `preserves_exact_payload_and_replacement_code_strings` |
| rejects invalid scalars and whitespace, control, format, or default-ignorable prose | `rejects_invalid_scalars_and_invisible_prose` |
| quotes input-derived controls in direct validation values and paths | `quotes_input_derived_controls_in_validation_values_and_paths` (the cyclic-object half is n/a: a parsed `Value` is a tree) |
| rejects line zero | `rejects_line_zero` |
| does not treat inherited or Object-prototype properties as schema properties | `does_not_treat_unlisted_names_as_schema_properties` (prototype chain n/a; the observable contract, an unlisted field is refused and a required field must be present, is kept) |
| oneOf requires exactly one passing branch | `one_of_requires_exactly_one_passing_branch` |
| rejects duplicate fingerprints and unique array entries | `rejects_duplicate_fingerprints_and_unique_array_entries` |
| uses canonical Set uniqueness for structured entries at the array limit | `canonical_set_uniqueness_at_the_array_limit` (also asserts `1` equals `1.0`) |
| bounds canonical uniqueness keys and Set storage | `bounds_canonical_uniqueness_keys_and_set_storage` |
| requires findings to be sorted by fingerprint | `requires_findings_sorted_by_fingerprint` |
| rejects severity above demonstrated impact | `rejects_severity_above_demonstrated_impact` |
| rejects unsafe source paths | `rejects_unsafe_source_paths` (lone-surrogate rows use the sentinel) |
| accepts legitimate Unicode source paths and prose | `accepts_legitimate_unicode_source_paths_and_prose` |
| CLI rejects input above the byte limit without an exception trace | `ledger_port::gate_never_reflects_controls...` (oversize file; shared `read_file_within_limit`) |
| CLI rejects invalid UTF-8 without replacement or an exception trace | same test (shared reader), invalid UTF-8 case |
| quotes input-derived controls in CLI validation errors | `gates::findings_gate_fails_seeded_bad_and_passes_clean` plus the escaping asserts above |
| returns a generic syntax error without parser-supplied controls | `findings_port::run_gate_reports_pass_and_failure_through_the_file_path` (exact detail string) |
| does not reflect controls from a failed CLI input path | `ledger_port::gate_never_reflects_controls...` (missing path with control bytes; shared reader) |
| CLI rejects lone-surrogate prose without changing payload semantics | `lone_surrogate_escapes_survive_parsing_and_are_rejected_in_prose_only` |
| CLI rejects Unicode format controls in source paths | `rejects_unsafe_source_paths` (U+202E, U+2066, U+200D, U+034F, U+FE0F rows) |
| CLI rejects a FIFO without blocking | `ledger_port::gate_never_reflects_controls...` (FIFO via `mkfifo`, shared reader) |
| CLI rejects a symlink without following it | same test (symlink, shared reader) |
| CLI rejects input above the nesting-depth limit without an exception trace | `text_limits_reject_oversize_nesting_and_arrays_without_panicking` |
| CLI rejects an oversized array without an exception trace | same test |
| checks pattern and branch invariants | `checks_pattern_and_branch_invariants` |
| rejects unsupported and malformed schema keywords | `rejects_unsupported_and_malformed_schema_keywords` |
| caps malformed 1000-finding validation output | `caps_malformed_thousand_finding_output` |
| caps amplified in-limit findings output under a constrained Node heap | `caps_malformed_thousand_finding_output` (the 750 x 1000 x 1000 input, asserts the 100-error cap and bounded output size). The Node `--max-old-space-size` flag is n/a. |
| keeps shared helpers aligned with the coverage-ledger validator | n/a by construction: both validators call one `text` module. The path and prose corpora are covered by `rejects_unsafe_source_paths`, `rejects_unsafe_paths_and_malformed_fingerprints` (incl. the Kelvin-sign case) and `rejects_format_default_ignorable_and_invalid_scalar_prose`. |

## validate-coverage-ledger.test.cjs

| Upstream test | Rust |
|---|---|
| accepts an empty ledger and complete units | `accepts_an_empty_ledger_and_complete_units` |
| accepts a complete ledger through the CLI | `run_gate_passes_a_complete_ledger_and_fails_hostile_input`, `gates::ledger_gate_fails_seeded_bad_and_passes_clean` |
| text preflight ignores structural characters and escapes inside strings | `text_preflight_ignores_structural_characters_inside_strings` |
| text preflight enforces structural cardinality limits | `text_preflight_enforces_structural_cardinality_limits` |
| text preflight rejects malformed structural truncation cleanly | `text_preflight_rejects_malformed_structural_truncation_cleanly` |
| derives collision-free canonical IDs from exact UTF-8 references | `derives_collision_free_canonical_ids_from_exact_utf8_references` |
| rejects noncanonical, duplicate, and colliding IDs | `rejects_noncanonical_duplicate_and_colliding_ids` |
| requires canonical references to be own properties | `requires_canonical_references_to_be_own_fields` (inheritance n/a; missing field kept) |
| rejects aliases for one semantic tuple | `rejects_aliases_for_one_semantic_tuple` |
| requires lexicographic order | `requires_lexicographic_order` |
| validates assignment block maps | `validates_assignment_block_maps` |
| requires owned artifacts for local checks and null artifacts for source checks | `requires_owned_artifacts_for_local_checks_and_null_for_source_checks` |
| requires canonical lowercase filesystem-safe agent IDs | `requires_canonical_lowercase_filesystem_safe_agent_ids` |
| enforces state evidence | `enforces_state_evidence` |
| archives prior evidence when a critic assigns a fresh owner | `archives_prior_evidence_when_a_critic_assigns_a_fresh_owner` |
| preserves candidate provenance when reassignment must be deferred | `preserves_candidate_provenance_when_reassignment_must_be_deferred` |
| rejects reassignment owner reuse and evidence mixing | `rejects_reassignment_owner_reuse_and_evidence_mixing` |
| rejects unsafe paths and malformed fingerprints | `rejects_unsafe_paths_and_malformed_fingerprints` |
| rejects format, default-ignorable, and invalid-scalar prose | `rejects_format_default_ignorable_and_invalid_scalar_prose` |
| quotes input-derived controls in direct validation errors | `quotes_input_derived_controls_in_validation_errors` |
| quotes input-derived controls in CLI validation errors | same test (the CLI prints exactly these strings) |
| returns a generic syntax error without parser-supplied controls | `gate_never_reflects_controls_or_parser_text_and_refuses_unsafe_files` |
| does not reflect controls from a failed CLI input path | same test |
| rejects invalid UTF-8 through the CLI | same test |
| rejects a FIFO through the CLI without blocking | same test |
| rejects a symlink through the CLI | same test |
| rejects deeply nested input without recursion failure | `run_gate_passes_a_complete_ledger_and_fails_hostile_input` (2,000,000 open brackets, rejected at depth 65). The in-memory 20,000-deep `Value` half is n/a: no Rust code builds such a value. |
| rejects multi-megabyte nesting under a constrained Node heap | same test (multi-megabyte nesting; Node heap flag n/a) |
| caps malformed 10000-unit validation output | `caps_malformed_ten_thousand_unit_output` |
| rejects malformed top-level data and excessive unit counts | `rejects_malformed_top_level_data_and_excessive_counts` |
| accepts a canonical ID derived from near-maximum multibyte references | `accepts_a_canonical_id_derived_from_near_maximum_multibyte_references` |

## Known divergences (also stated in the crate docs)

* Keys of one object iterate sorted, so the order of messages inside one object can differ.
* A lone UTF-16 surrogate escape in the JSON text becomes U+10FFFF before parsing; a genuine U+10FFFF
  in prose is therefore rejected as an invalid scalar value.
* `String(number)` prints `1.0` as `1`; ledger and findings messages that quote a number use that form.
