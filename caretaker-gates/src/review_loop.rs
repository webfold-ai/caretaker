//! Goldfish review-loop record gate.
//!
//! Absorbs google/elephant-goldfish-model (EGM, Apache-2.0): an "elephant" drafts; "goldfish"
//! reviewers run in fresh contexts and see only the draft and the source it references. A review
//! done in the same context is not a goldfish review. This module does not run reviewers; it checks
//! the record a runner leaves behind (`caretaker.review-loop/1`), so a loop that cheated, or that
//! quietly counted a reviewer that never ran as a clean pass, cannot merge.
//!
//! Rules enforced, each traceable to the EGM `egm-review-loop` skill and `egm-synthesizer` persona:
//! * a fresh-context subagent spawn existed (otherwise the review must stop);
//! * every reviewer input is the draft, a source file the draft references, a standard or the persona;
//!   conversation history, transcripts, memory and earlier reports are not inputs;
//! * reviewers are read-only (`Read`, `Grep`, `Glob`) and a reviewer instance is never reused;
//! * a reviewer that fails is retried once, then recorded `not_run`; `not_run` is never "zero findings";
//! * finding ids are `<reviewer>-<round>-<n>`;
//! * a round is clean only if no reviewer is `not_run` and no unsettled blocker or major finding exists;
//! * converged means two consecutive clean rounds; the cap is 5 rounds.

use std::collections::HashSet;
use std::path::Path;

use serde_json::{Map, Value};

use crate::preflight::enforce_findings_text_limits;
use crate::text::{
    is_safe_relative_path, parse_json, read_file_within_limit, safe_quote, safe_quote_str, Errors,
    VALIDATION_ERRORS,
};
use crate::GateOutcome;

pub const SCHEMA_ID: &str = "caretaker.review-loop/1";
pub const ROUND_CAP: usize = 5;
pub const READ_ONLY_TOOLS: [&str; 3] = ["Read", "Grep", "Glob"];
const INPUT_ROLES: [&str; 4] = ["draft", "referenced_source", "standard", "persona"];
const SEVERITIES: [&str; 3] = ["blocker", "major", "nit"];
const OUTCOMES: [&str; 4] = ["converged", "cap", "churn", "halted"];

const TOP_KEYS: [&str; 6] = [
    "schema",
    "target",
    "harness",
    "draft_references",
    "rounds",
    "outcome",
];
const ROUND_KEYS: [&str; 3] = ["round", "clean", "reviewers"];
const REVIEWER_KEYS: [&str; 7] = [
    "reviewer",
    "instance",
    "status",
    "attempts",
    "conversation_history",
    "tools",
    "inputs",
];
const REVIEWER_KEYS_OPT: [&str; 1] = ["findings"];
const INPUT_KEYS: [&str; 2] = ["role", "path"];
const FINDING_KEYS: [&str; 4] = ["id", "severity", "scope", "settled"];

fn unexpected_keys(obj: &Map<String, Value>, allowed: &[&[&str]], base: &str, errors: &mut Errors) {
    for key in obj.keys() {
        if !allowed.iter().any(|set| set.contains(&key.as_str())) {
            errors.push(format!(
                "{base}: unexpected field {} (a reviewer record carries no conversation, transcript or memory)",
                safe_quote_str(key)
            ));
        }
    }
}

fn require_keys(obj: &Map<String, Value>, keys: &[&str], base: &str, errors: &mut Errors) {
    for k in keys {
        if !obj.contains_key(*k) {
            errors.push(format!("{base}: missing required field {}", safe_quote_str(k)));
        }
    }
}

/// Is this finding a blocker or major that no one has settled?
fn blocks_round(f: &Map<String, Value>) -> bool {
    let sev = f.get("severity").and_then(Value::as_str);
    let settled = f.get("settled") == Some(&Value::Bool(true));
    matches!(sev, Some("blocker") | Some("major")) && !settled
}

/// Validate a parsed record. Returns every violation found (capped).
pub fn validate_record(record: &Value) -> Vec<String> {
    let mut errors = Errors::new();
    let Some(top) = record.as_object() else {
        errors.push("$: expected an object");
        return errors.into_vec();
    };
    unexpected_keys(top, &[&TOP_KEYS], "$", &mut errors);
    require_keys(top, &TOP_KEYS, "$", &mut errors);

    if top.get("schema").and_then(Value::as_str) != Some(SCHEMA_ID) {
        errors.push(format!("$.schema: must be {}", safe_quote_str(SCHEMA_ID)));
    }
    let target = top.get("target");
    if !target.is_some_and(is_safe_relative_path) {
        errors.push("$.target: must be a safe repository-relative path");
    }
    let target_str = target.and_then(Value::as_str).unwrap_or_default();

    match top.get("harness").and_then(Value::as_object) {
        Some(h) => {
            if h.get("fresh_context_spawn") != Some(&Value::Bool(true)) {
                errors.push(
                    "$.harness.fresh_context_spawn: must be true; a review in the same context is not a goldfish review, stop instead",
                );
            }
        }
        None => errors.push("$.harness: expected object with fresh_context_spawn"),
    }

    let mut references: HashSet<&str> = HashSet::new();
    match top.get("draft_references").and_then(Value::as_array) {
        Some(arr) => {
            for (i, r) in arr.iter().enumerate() {
                if !is_safe_relative_path(r) {
                    errors.push(format!(
                        "$.draft_references[{i}]: must be a safe repository-relative path"
                    ));
                } else if let Some(s) = r.as_str() {
                    references.insert(s);
                }
            }
        }
        None => errors.push("$.draft_references: expected array"),
    }

    let outcome = top.get("outcome").and_then(Value::as_str);
    if !outcome.is_some_and(|o| OUTCOMES.contains(&o)) {
        errors.push(format!(
            "$.outcome: invalid value {} (expected one of converged, cap, churn, halted)",
            safe_quote(top.get("outcome").unwrap_or(&Value::Null))
        ));
    }

    let rounds = match top.get("rounds").and_then(Value::as_array) {
        Some(r) if !r.is_empty() => r.as_slice(),
        _ => {
            errors.push("$.rounds: expected a non-empty array");
            &[]
        }
    };
    if rounds.len() > ROUND_CAP {
        errors.push(format!(
            "$.rounds: {} rounds exceeds the {ROUND_CAP} round cap",
            rounds.len()
        ));
    }

    let mut instances: HashSet<String> = HashSet::new();
    let mut computed_clean: Vec<bool> = Vec::new();

    for (ri, round) in rounds.iter().enumerate() {
        let rb = format!("$.rounds[{ri}]");
        let Some(r) = round.as_object() else {
            errors.push(format!("{rb}: expected object"));
            computed_clean.push(false);
            continue;
        };
        unexpected_keys(r, &[&ROUND_KEYS], &rb, &mut errors);
        require_keys(r, &ROUND_KEYS, &rb, &mut errors);
        let expected_round = ri + 1;
        if r.get("round").and_then(Value::as_u64) != Some(expected_round as u64) {
            errors.push(format!("{rb}.round: must be {expected_round}"));
        }
        let reviewers = r
            .get("reviewers")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        if reviewers.is_empty() {
            errors.push(format!("{rb}.reviewers: a round needs at least one reviewer"));
        }
        let mut any_not_run = false;
        let mut any_blocking = false;

        for (vi, rv) in reviewers.iter().enumerate() {
            let vb = format!("{rb}.reviewers[{vi}]");
            let Some(v) = rv.as_object() else {
                errors.push(format!("{vb}: expected object"));
                any_not_run = true;
                continue;
            };
            unexpected_keys(v, &[&REVIEWER_KEYS, &REVIEWER_KEYS_OPT], &vb, &mut errors);
            require_keys(v, &REVIEWER_KEYS, &vb, &mut errors);
            let name = v.get("reviewer").and_then(Value::as_str);
            let name_ok = name.is_some_and(|n| {
                !n.is_empty()
                    && n.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            });
            if !name_ok {
                errors.push(format!("{vb}.reviewer: expected a lowercase reviewer shortname"));
            }
            match v.get("instance").and_then(Value::as_str) {
                Some(inst) if !inst.is_empty() => {
                    if !instances.insert(inst.to_owned()) {
                        errors.push(format!(
                            "{vb}.instance: {} was already used; each review round needs fresh reviewers",
                            safe_quote_str(inst)
                        ));
                    }
                }
                _ => errors.push(format!("{vb}.instance: expected a non-empty string")),
            }
            if v.get("conversation_history") != Some(&Value::Bool(false)) {
                errors.push(format!(
                    "{vb}.conversation_history: must be false; a goldfish sees no earlier conversation"
                ));
            }
            match v.get("tools").and_then(Value::as_array) {
                Some(tools) => {
                    for (ti, t) in tools.iter().enumerate() {
                        if !t.as_str().is_some_and(|s| READ_ONLY_TOOLS.contains(&s)) {
                            errors.push(format!(
                                "{vb}.tools[{ti}]: {} is not a read-only tool (allowed: Read, Grep, Glob)",
                                safe_quote(t)
                            ));
                        }
                    }
                }
                None => errors.push(format!("{vb}.tools: expected array")),
            }

            // Inputs: the draft, the source it references, a standard, the persona. Nothing else.
            let mut draft_inputs = 0usize;
            match v.get("inputs").and_then(Value::as_array) {
                Some(inputs) => {
                    for (ii, inp) in inputs.iter().enumerate() {
                        let ib = format!("{vb}.inputs[{ii}]");
                        let Some(o) = inp.as_object() else {
                            errors.push(format!("{ib}: expected object"));
                            continue;
                        };
                        unexpected_keys(o, &[&INPUT_KEYS], &ib, &mut errors);
                        let role = o.get("role").and_then(Value::as_str);
                        let path = o.get("path");
                        if !path.is_some_and(is_safe_relative_path) {
                            errors.push(format!("{ib}.path: must be a safe repository-relative path"));
                        }
                        let path_s = path.and_then(Value::as_str).unwrap_or_default();
                        match role {
                            Some("draft") => {
                                draft_inputs += 1;
                                if path_s != target_str {
                                    errors.push(format!(
                                        "{ib}: the draft input must be the target {}",
                                        safe_quote_str(target_str)
                                    ));
                                }
                            }
                            Some("referenced_source") => {
                                if !references.contains(path_s) {
                                    errors.push(format!(
                                        "{ib}: {} is not referenced by the draft; reviewers see only the draft and the source it references",
                                        safe_quote_str(path_s)
                                    ));
                                }
                            }
                            Some("standard") | Some("persona") => {}
                            _ => errors.push(format!(
                                "{ib}.role: {} is a forbidden input (allowed: {})",
                                safe_quote(o.get("role").unwrap_or(&Value::Null)),
                                INPUT_ROLES.join(", ")
                            )),
                        }
                    }
                }
                None => errors.push(format!("{vb}.inputs: expected array")),
            }
            if draft_inputs != 1 {
                errors.push(format!(
                    "{vb}.inputs: exactly one draft input is required, got {draft_inputs}"
                ));
            }

            // Status and retry rule.
            let attempts = v.get("attempts").and_then(Value::as_u64);
            let findings = v.get("findings").and_then(Value::as_array);
            match v.get("status").and_then(Value::as_str) {
                Some("completed") => {
                    if !matches!(attempts, Some(1) | Some(2)) {
                        errors.push(format!("{vb}.attempts: a completed reviewer took 1 attempt, or 2 after the one retry"));
                    }
                    if findings.is_none() {
                        errors.push(format!("{vb}.findings: a completed reviewer reports findings (possibly none)"));
                    }
                }
                Some("not_run") => {
                    any_not_run = true;
                    if attempts != Some(2) {
                        errors.push(format!("{vb}.attempts: a reviewer is retried once before it is recorded not_run (attempts must be 2)"));
                    }
                    if findings.is_some_and(|f| !f.is_empty()) {
                        errors.push(format!("{vb}.findings: a not_run reviewer has no findings"));
                    }
                }
                _ => errors.push(format!(
                    "{vb}.status: expected \"completed\" or \"not_run\" (a failed reviewer is retried once, then not_run)"
                )),
            }

            // Findings.
            let mut expected_n = 1usize;
            for (fi, fnd) in findings.map_or(&[][..], Vec::as_slice).iter().enumerate() {
                let fb = format!("{vb}.findings[{fi}]");
                let Some(f) = fnd.as_object() else {
                    errors.push(format!("{fb}: expected object"));
                    continue;
                };
                unexpected_keys(f, &[&FINDING_KEYS], &fb, &mut errors);
                require_keys(f, &FINDING_KEYS, &fb, &mut errors);
                let reviewer_name = name.unwrap_or("<reviewer>");
                let want = format!("{reviewer_name}-{expected_round}-{expected_n}");
                if f.get("id").and_then(Value::as_str) != Some(want.as_str()) {
                    errors.push(format!("{fb}.id: expected {}", safe_quote_str(&want)));
                }
                expected_n += 1;
                if !f
                    .get("severity")
                    .and_then(Value::as_str)
                    .is_some_and(|s| SEVERITIES.contains(&s))
                {
                    errors.push(format!("{fb}.severity: expected blocker, major or nit"));
                }
                if !f.get("settled").is_some_and(Value::is_boolean) {
                    errors.push(format!("{fb}.settled: expected boolean"));
                }
                if blocks_round(f) {
                    any_blocking = true;
                }
            }
        }

        let clean = !any_not_run && !any_blocking;
        computed_clean.push(clean);
        match r.get("clean").and_then(Value::as_bool) {
            Some(claimed) if claimed != clean => {
                let why = if any_not_run {
                    "a reviewer is not_run, which never counts as a clean pass"
                } else if any_blocking {
                    "an unsettled blocker or major finding remains"
                } else {
                    "no reviewer is not_run and no unsettled blocker or major remains"
                };
                errors.push(format!(
                    "{rb}.clean: recorded {claimed} but the round is {clean}: {why}"
                ));
            }
            Some(_) => {}
            None => errors.push(format!("{rb}.clean: expected boolean")),
        }
    }

    // Outcome versus the computed rounds.
    let n = computed_clean.len();
    let last_two_clean = n >= 2 && computed_clean[n - 1] && computed_clean[n - 2];
    match outcome {
        Some("converged") if !last_two_clean => errors.push(
            "$.outcome: converged requires two consecutive clean final rounds; one clean round is not enough",
        ),
        Some("cap") if n != ROUND_CAP || last_two_clean => errors.push(format!(
            "$.outcome: cap requires exactly {ROUND_CAP} rounds without convergence"
        )),
        _ => {}
    }
    errors.into_vec()
}

/// The gate: read `path` safely, enforce text limits, parse, validate.
pub fn run_gate(path: &Path) -> GateOutcome {
    let name = "review-loop";
    let contents = match read_file_within_limit(path) {
        Ok(c) => c,
        Err(e) => return GateOutcome::fail(name, vec![format!("Failed to read review-loop record: {e}")]),
    };
    if let Err(e) = enforce_findings_text_limits(&contents) {
        return GateOutcome::fail(name, vec![format!("Failed to parse review-loop record: {e}")]);
    }
    let record = match parse_json(&contents) {
        Ok(v) => v,
        Err(_) => {
            return GateOutcome::fail(
                name,
                vec!["Failed to parse review-loop record: invalid JSON syntax".to_owned()],
            )
        }
    };
    let errors = validate_record(&record);
    if errors.is_empty() {
        let rounds = record.get("rounds").and_then(Value::as_array).map_or(0, Vec::len);
        let outcome = record.get("outcome").and_then(Value::as_str).unwrap_or("?");
        return GateOutcome::pass(
            name,
            format!("{rounds} round(s), outcome {outcome}, every reviewer fresh and read-only"),
        );
    }
    let capped = errors.len() == VALIDATION_ERRORS;
    let mut lines: Vec<String> = errors.iter().map(|e| format!("ERROR: {e}")).collect();
    lines.push(format!(
        "{} validation error(s){}",
        errors.len(),
        if capped {
            format!("; output capped at {VALIDATION_ERRORS}")
        } else {
            String::new()
        }
    ));
    GateOutcome::fail(name, lines)
}
