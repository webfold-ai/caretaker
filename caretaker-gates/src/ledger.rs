//! `coverage-ledger.json` validator and canonical coverage-ID derivation.
//!
//! Rust port of `validate-coverage-ledger.cjs` from cloudflare/security-audit-skill
//! (MIT, Copyright (c) 2025-2026 Cloudflare, Inc.; see `schemas/LICENSE-cloudflare-security-audit-skill`).
//! See `findings.rs` for the stated differences from the JavaScript original; they apply here too.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::{Map, Value};

use crate::preflight::{
    preflight_ledger_text, LEDGER_COLLECTION_ITEMS, LEDGER_OBJECT_FIELDS, LEDGER_PREFLIGHT_VALUES,
    LEDGER_UNITS,
};
use crate::text::{
    escape_unsafe_diagnostic, is_canonical_ref, is_integer, is_safe_agent_id, is_safe_relative_path,
    is_visible_text, matches_fingerprint, parse_json, read_file_within_limit, safe_quote, safe_quote_str,
    Errors, NESTING_DEPTH, VALIDATION_ERRORS,
};
use crate::GateOutcome;

pub const MAX_TEXT_LENGTH: usize = 4096;

const REQUIRED_FIELDS: [&str; 19] = [
    "coverage_id",
    "canonical_refs",
    "surface",
    "boundary",
    "subsystem",
    "attack_class",
    "starting_paths",
    "ordinary_attack_class_block",
    "selected_companion_blocks",
    "excluded_blocks",
    "prior_status",
    "attempts",
    "wave",
    "status",
    "agent_id",
    "reviewed_paths",
    "local_checks",
    "result_fingerprints",
    "unresolved",
];
const REF_FIELDS: [&str; 4] = ["surface", "boundary", "subsystem", "attack_class"];
const STATUSES: [&str; 8] = [
    "planned",
    "not_applicable",
    "out_of_scope",
    "in_progress",
    "covered",
    "candidate",
    "blocked",
    "deferred",
];
const ATTEMPT_STATUSES: [&str; 3] = ["covered", "candidate", "blocked"];
const ATTEMPT_FIELDS: [&str; 8] = [
    "wave",
    "status",
    "agent_id",
    "reviewed_paths",
    "local_checks",
    "result_fingerprints",
    "unresolved",
    "reassignment_reason",
];
const PRIOR_STATUSES: [&str; 11] = [
    "new",
    "prior_confirmed_same_source",
    "prior_confirmed_changed_source",
    "prior_needs_validation",
    "prior_deferred",
    "prior_blocked",
    "prior_out_of_scope",
    "prior_covered_same_source",
    "prior_covered_changed_source",
    "prior_rejected_claim_changed",
    "none",
];

fn quote_opt(v: Option<&Value>) -> String {
    match v {
        Some(v) => safe_quote(v),
        None => "\"<undefined>\"".to_owned(),
    }
}

fn text_ok(v: Option<&Value>) -> bool {
    v.is_some_and(|v| is_visible_text(v, MAX_TEXT_LENGTH))
}

fn agent_ok(v: Option<&Value>) -> bool {
    v.is_some_and(is_safe_agent_id)
}

fn is_null(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Null))
}

// ---------------------------------------------------------------------------------------------
// canonical coverage IDs
// ---------------------------------------------------------------------------------------------

/// `encodeCanonicalRef`: percent-encode the exact UTF-8 bytes; only RFC 3986 unreserved bytes pass.
pub fn encode_canonical_ref(value: &Value) -> Result<String, String> {
    if !is_canonical_ref(value) {
        return Err("invalid canonical reference".to_owned());
    }
    let s = value.as_str().unwrap_or_default();
    let mut out = String::new();
    for byte in s.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(out)
}

/// `canonicalCoverageId`.
pub fn canonical_coverage_id(refs: &Value) -> Result<String, String> {
    let Some(map) = refs.as_object() else {
        return Err("canonical_refs must be an object".to_owned());
    };
    let mut fields: Vec<&str> = REF_FIELDS.to_vec();
    if map.contains_key("lifecycle") {
        fields.push("lifecycle");
    }
    if map.len() != fields.len() || fields.iter().any(|f| !map.contains_key(*f)) {
        return Err("canonical_refs has missing or unexpected fields".to_owned());
    }
    let mut parts = Vec::new();
    for f in fields {
        parts.push(encode_canonical_ref(&map[f])?);
    }
    Ok(parts.join("::"))
}

fn is_owned_artifact_path(value: Option<&Value>, agent_id: Option<&Value>) -> bool {
    let (Some(value), Some(agent)) = (value, agent_id) else {
        return false;
    };
    if !is_safe_agent_id(agent) || !is_safe_relative_path(value) {
        return false;
    }
    let prefix = format!("agents/{}/artifacts/", agent.as_str().unwrap_or_default());
    value
        .as_str()
        .is_some_and(|s| s.starts_with(&prefix) && s.len() > prefix.len())
}

// ---------------------------------------------------------------------------------------------
// document preflight (on the parsed value)
// ---------------------------------------------------------------------------------------------

/// `preflightDocument`.
pub fn preflight_document(root: &Value) -> Errors {
    let mut errors = Errors::new();
    let mut stack: Vec<(&Value, usize, String)> = vec![(root, 0, "$".to_owned())];
    let mut visited = 0usize;
    while let Some((value, depth, location)) = stack.pop() {
        visited += 1;
        if visited > LEDGER_PREFLIGHT_VALUES {
            errors.push(format!("$: exceeds {LEDGER_PREFLIGHT_VALUES} total values"));
            return errors;
        }
        if !(value.is_array() || value.is_object()) {
            continue;
        }
        if depth >= NESTING_DEPTH {
            errors.push(format!("{location}: exceeds nesting depth limit {NESTING_DEPTH}"));
            return errors;
        }
        match value {
            Value::Array(items) => {
                let limit = if location == "$" {
                    LEDGER_UNITS
                } else {
                    LEDGER_COLLECTION_ITEMS
                };
                if items.len() > limit {
                    errors.push(format!("{location}: exceeds {limit} entries"));
                    return errors;
                }
                for (i, v) in items.iter().enumerate().rev() {
                    stack.push((v, depth + 1, format!("{location}[{i}]")));
                }
            }
            Value::Object(map) => {
                if map.len() > LEDGER_OBJECT_FIELDS {
                    errors.push(format!(
                        "{location}: exceeds {LEDGER_OBJECT_FIELDS} object fields"
                    ));
                    return errors;
                }
                for (i, v) in map.values().enumerate().rev() {
                    stack.push((v, depth + 1, format!("{location}{{{i}}}")));
                }
            }
            _ => {}
        }
    }
    errors
}

// ---------------------------------------------------------------------------------------------
// per-field validators
// ---------------------------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct ArrayOpts {
    disallow_empty: bool,
    fingerprint: bool,
    path_value: bool,
}

fn validate_string_array(value: Option<&Value>, location: &str, errors: &mut Errors, opts: ArrayOpts) {
    let Some(arr) = value.and_then(Value::as_array) else {
        errors.push(format!("{location}: expected array"));
        return;
    };
    if opts.disallow_empty && arr.is_empty() {
        errors.push(format!("{location}: must not be empty"));
    }
    if arr.len() > LEDGER_COLLECTION_ITEMS {
        errors.push(format!("{location}: exceeds {LEDGER_COLLECTION_ITEMS} entries"));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, entry) in arr.iter().take(LEDGER_COLLECTION_ITEMS).enumerate() {
        let el = format!("{location}[{i}]");
        let valid = if opts.path_value {
            is_safe_relative_path(entry)
        } else {
            is_visible_text(entry, MAX_TEXT_LENGTH)
        };
        if !valid {
            errors.push(format!(
                "{el}: invalid {}",
                if opts.path_value {
                    "repository-relative path"
                } else {
                    "text"
                }
            ));
        }
        if let Some(s) = entry.as_str() {
            if opts.fingerprint && !matches_fingerprint(s) {
                errors.push(format!("{el}: invalid fingerprint"));
            }
            if !seen.insert(s) {
                errors.push(format!("{el}: duplicate entry"));
            }
        }
    }
}

fn validate_checks(value: Option<&Value>, location: &str, errors: &mut Errors) {
    let Some(arr) = value.and_then(Value::as_array) else {
        errors.push(format!("{location}: expected array"));
        return;
    };
    if arr.len() > LEDGER_COLLECTION_ITEMS {
        errors.push(format!("{location}: exceeds {LEDGER_COLLECTION_ITEMS} entries"));
    }
    for (i, check) in arr.iter().take(LEDGER_COLLECTION_ITEMS).enumerate() {
        let base = format!("{location}[{i}]");
        let Some(c) = check.as_object() else {
            errors.push(format!("{base}: expected object"));
            continue;
        };
        for field in [
            "agent_id",
            "reviewed_paths",
            "invariant",
            "method",
            "result",
            "artifact",
        ] {
            if !c.contains_key(field) {
                errors.push(format!(
                    "{base}: missing required field {}",
                    safe_quote_str(field)
                ));
            }
        }
        if !agent_ok(c.get("agent_id")) {
            errors.push(format!(
                "{base}.agent_id: expected a canonical lowercase agent ID"
            ));
        }
        validate_string_array(
            c.get("reviewed_paths"),
            &format!("{base}.reviewed_paths"),
            errors,
            ArrayOpts {
                disallow_empty: true,
                path_value: true,
                ..Default::default()
            },
        );
        if !text_ok(c.get("invariant")) {
            errors.push(format!("{base}.invariant: invalid text"));
        }
        let method = c.get("method").and_then(Value::as_str);
        if method != Some("source") && method != Some("local") {
            errors.push(format!("{base}.method: expected \"source\" or \"local\""));
        }
        if !text_ok(c.get("result")) {
            errors.push(format!("{base}.result: invalid text"));
        }
        let artifact = c.get("artifact");
        if method == Some("source") && !is_null(artifact) {
            errors.push(format!("{base}.artifact: source-only check must use null"));
        } else if method == Some("local") {
            if !is_owned_artifact_path(artifact, c.get("agent_id")) {
                let who = if agent_ok(c.get("agent_id")) {
                    safe_quote(c.get("agent_id").unwrap_or(&Value::Null))
                } else {
                    safe_quote_str("<agent-id>")
                };
                errors.push(format!(
                    "{base}.artifact: local check requires an artifact owned by agent {who}"
                ));
            }
        } else if method != Some("source")
            && method != Some("local")
            && !is_null(artifact)
            && !artifact.is_some_and(is_safe_relative_path)
        {
            errors.push(format!(
                "{base}.artifact: expected null or a safe output-relative path"
            ));
        }
    }
}

fn collect_check_paths(unit: &Map<String, Value>) -> Option<(HashSet<String>, HashSet<String>)> {
    let reviewed = unit.get("reviewed_paths")?.as_array()?;
    let checks = unit.get("local_checks")?.as_array()?;
    let aggregate: HashSet<String> = reviewed
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let mut owned: HashSet<String> = HashSet::new();
    for check in checks {
        let Some(paths) = check
            .as_object()
            .and_then(|c| c.get("reviewed_paths"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        owned.extend(paths.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    Some((aggregate, owned))
}

fn validate_reviewed_path_ownership(unit: &Map<String, Value>, base: &str, errors: &mut Errors) {
    let Some((aggregate, owned)) = collect_check_paths(unit) else {
        return;
    };
    let mut agg: Vec<&String> = aggregate.iter().collect();
    agg.sort();
    for p in agg {
        if !owned.contains(p) {
            errors.push(format!(
                "{base}.reviewed_paths: {} has no check owner",
                safe_quote_str(p)
            ));
        }
    }
    let mut own: Vec<&String> = owned.iter().collect();
    own.sort();
    for p in own {
        if !aggregate.contains(p) {
            errors.push(format!(
                "{base}.local_checks: owned path {} is absent from aggregate reviewed_paths",
                safe_quote_str(p)
            ));
        }
    }
}

fn validate_excluded_blocks(value: Option<&Value>, location: &str, errors: &mut Errors) {
    let Some(arr) = value.and_then(Value::as_array) else {
        errors.push(format!("{location}: expected array"));
        return;
    };
    if arr.len() > LEDGER_COLLECTION_ITEMS {
        errors.push(format!("{location}: exceeds {LEDGER_COLLECTION_ITEMS} entries"));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, entry) in arr.iter().take(LEDGER_COLLECTION_ITEMS).enumerate() {
        let base = format!("{location}[{i}]");
        let Some(e) = entry.as_object() else {
            errors.push(format!("{base}: expected object"));
            continue;
        };
        if !text_ok(e.get("block")) {
            errors.push(format!("{base}.block: invalid text"));
        }
        if !text_ok(e.get("reason")) {
            errors.push(format!("{base}.reason: invalid text"));
        }
        if let Some(b) = e.get("block").and_then(Value::as_str) {
            if !seen.insert(b) {
                errors.push(format!("{base}.block: duplicate entry"));
            }
        }
    }
}

fn semantic_key(unit: &Map<String, Value>) -> String {
    let get = |k: &str| unit.get(k).cloned().unwrap_or(Value::Null);
    Value::Array(vec![
        get("surface"),
        get("boundary"),
        get("subsystem"),
        get("attack_class"),
        get("lifecycle"),
    ])
    .to_string()
}

fn has_valid_semantic_fields(unit: &Map<String, Value>) -> bool {
    REF_FIELDS.iter().all(|f| text_ok(unit.get(*f)))
        && (!unit.contains_key("lifecycle") || text_ok(unit.get("lifecycle")))
}

fn require_empty(unit: &Map<String, Value>, field: &str, base: &str, errors: &mut Errors) {
    if unit
        .get(field)
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        errors.push(format!(
            "{base}.{field}: unit with status {} must keep this array empty",
            quote_opt(unit.get("status"))
        ));
    }
}

fn require_nonempty(unit: &Map<String, Value>, field: &str, base: &str, errors: &mut Errors) {
    if unit
        .get(field)
        .and_then(Value::as_array)
        .is_none_or(|a| a.is_empty())
    {
        errors.push(format!(
            "{base}.{field}: unit with status {} requires entries",
            quote_opt(unit.get("status"))
        ));
    }
}

fn validate_state_invariants(unit: &Map<String, Value>, base: &str, errors: &mut Errors) {
    let status = unit.get("status").and_then(Value::as_str);
    let empty_evidence = |errors: &mut Errors| {
        require_empty(unit, "reviewed_paths", base, errors);
        require_empty(unit, "local_checks", base, errors);
    };
    let require_owner = |errors: &mut Errors| {
        if !agent_ok(unit.get("agent_id")) {
            errors.push(format!(
                "{base}.agent_id: unit with status {} requires a canonical lowercase agent ID",
                quote_opt(unit.get("status"))
            ));
        }
    };
    if status != Some("candidate") {
        require_empty(unit, "result_fingerprints", base, errors);
    }
    match status {
        Some("planned") => {
            if !is_null(unit.get("agent_id")) {
                errors.push(format!("{base}.agent_id: planned unit must be unassigned"));
            }
            empty_evidence(errors);
            require_empty(unit, "unresolved", base, errors);
        }
        Some("not_applicable") | Some("out_of_scope") | Some("deferred") => {
            if !is_null(unit.get("agent_id")) {
                errors.push(format!(
                    "{base}.agent_id: unit with status {} must be unassigned",
                    quote_opt(unit.get("status"))
                ));
            }
            empty_evidence(errors);
            require_nonempty(unit, "unresolved", base, errors);
        }
        Some("in_progress") => {
            require_owner(errors);
            empty_evidence(errors);
            require_empty(unit, "unresolved", base, errors);
        }
        Some("blocked") => {
            require_owner(errors);
            require_nonempty(unit, "reviewed_paths", base, errors);
            require_nonempty(unit, "local_checks", base, errors);
            require_nonempty(unit, "unresolved", base, errors);
        }
        Some("covered") => {
            require_owner(errors);
            require_nonempty(unit, "reviewed_paths", base, errors);
            require_nonempty(unit, "local_checks", base, errors);
            require_empty(unit, "unresolved", base, errors);
        }
        Some("candidate") => {
            require_owner(errors);
            require_nonempty(unit, "reviewed_paths", base, errors);
            require_nonempty(unit, "local_checks", base, errors);
            require_nonempty(unit, "result_fingerprints", base, errors);
        }
        _ => {}
    }
}

fn validate_attempts(value: Option<&Value>, unit: &Map<String, Value>, base: &str, errors: &mut Errors) {
    let Some(arr) = value.and_then(Value::as_array) else {
        errors.push(format!("{base}.attempts: expected array"));
        return;
    };
    if arr.len() > LEDGER_COLLECTION_ITEMS {
        errors.push(format!(
            "{base}.attempts: exceeds {LEDGER_COLLECTION_ITEMS} entries"
        ));
    }
    let mut prior_owners: HashSet<String> = HashSet::new();
    let mut prior_artifacts: HashSet<String> = HashSet::new();
    let mut previous_wave = 0f64;
    let unit_wave = unit.get("wave").filter(|w| is_integer(w)).and_then(Value::as_f64);

    for (index, attempt) in arr.iter().take(LEDGER_COLLECTION_ITEMS).enumerate() {
        let ab = format!("{base}.attempts[{index}]");
        let Some(a) = attempt.as_object() else {
            errors.push(format!("{ab}: expected object"));
            continue;
        };
        for field in ATTEMPT_FIELDS {
            if !a.contains_key(field) {
                errors.push(format!("{ab}: missing required field {}", safe_quote_str(field)));
            }
        }
        match a.get("wave").filter(|w| is_integer(w)).and_then(Value::as_f64) {
            Some(w) if w >= 1.0 => {
                if w <= previous_wave {
                    errors.push(format!(
                        "{ab}.wave: archived attempt waves must be strictly increasing"
                    ));
                }
                if let Some(uw) = unit_wave {
                    if w >= uw {
                        errors.push(format!(
                            "{ab}.wave: archived attempt wave must precede current wave {}",
                            safe_quote(unit.get("wave").unwrap_or(&Value::Null))
                        ));
                    }
                }
                previous_wave = w;
            }
            _ => errors.push(format!("{ab}.wave: expected a positive integer")),
        }
        let status_ok = a
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| ATTEMPT_STATUSES.contains(&s));
        if !status_ok {
            errors.push(format!(
                "{ab}.status: expected \"covered\", \"candidate\", or \"blocked\""
            ));
        }
        let mut has_fresh_owner = false;
        if !agent_ok(a.get("agent_id")) {
            errors.push(format!(
                "{ab}.agent_id: archived attempt requires a canonical lowercase agent ID"
            ));
        } else if a
            .get("agent_id")
            .and_then(Value::as_str)
            .is_some_and(|id| prior_owners.contains(id))
        {
            errors.push(format!(
                "{ab}.agent_id: assignment owner must be fresh for each attempt"
            ));
        } else {
            has_fresh_owner = true;
        }
        validate_string_array(
            a.get("reviewed_paths"),
            &format!("{ab}.reviewed_paths"),
            errors,
            ArrayOpts {
                path_value: true,
                ..Default::default()
            },
        );
        validate_checks(a.get("local_checks"), &format!("{ab}.local_checks"), errors);
        validate_reviewed_path_ownership(a, &ab, errors);
        validate_string_array(
            a.get("result_fingerprints"),
            &format!("{ab}.result_fingerprints"),
            errors,
            ArrayOpts {
                fingerprint: true,
                ..Default::default()
            },
        );
        validate_string_array(
            a.get("unresolved"),
            &format!("{ab}.unresolved"),
            errors,
            ArrayOpts::default(),
        );
        if !text_ok(a.get("reassignment_reason")) {
            errors.push(format!("{ab}.reassignment_reason: invalid text"));
        }
        validate_state_invariants(a, &ab, errors);

        if let Some(checks) = a.get("local_checks").and_then(Value::as_array) {
            for (ci, check) in checks.iter().enumerate() {
                let Some(c) = check.as_object() else { continue };
                if c.get("agent_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| prior_owners.contains(id))
                {
                    errors.push(format!(
                        "{ab}.local_checks[{ci}].agent_id: prior assignment owner evidence must remain in its earlier attempt"
                    ));
                }
                if let Some(art) = c.get("artifact").and_then(Value::as_str) {
                    if prior_artifacts.contains(art) {
                        errors.push(format!(
                            "{ab}.local_checks[{ci}].artifact: artifact from an earlier attempt cannot be reused"
                        ));
                    }
                    if c.get("method").and_then(Value::as_str) == Some("local") {
                        prior_artifacts.insert(art.to_owned());
                    }
                }
            }
        }
        if has_fresh_owner {
            if let Some(id) = a.get("agent_id").and_then(Value::as_str) {
                prior_owners.insert(id.to_owned());
            }
        }
    }

    if let Some(id) = unit
        .get("agent_id")
        .filter(|v| is_safe_agent_id(v))
        .and_then(Value::as_str)
    {
        if prior_owners.contains(id) {
            errors.push(format!(
                "{base}.agent_id: current assignment owner must be fresh after reassignment"
            ));
        }
    }
    if let Some(checks) = unit.get("local_checks").and_then(Value::as_array) {
        for (i, check) in checks.iter().enumerate() {
            let Some(c) = check.as_object() else { continue };
            if c.get("agent_id")
                .and_then(Value::as_str)
                .is_some_and(|id| prior_owners.contains(id))
            {
                errors.push(format!(
                    "{base}.local_checks[{i}].agent_id: prior assignment owner evidence must remain in its archived attempt"
                ));
            }
            if let Some(art) = c.get("artifact").and_then(Value::as_str) {
                if prior_artifacts.contains(art) {
                    errors.push(format!(
                        "{base}.local_checks[{i}].artifact: artifact from an archived attempt cannot be reused"
                    ));
                }
            }
        }
    }
}

/// `collectUnitErrors`.
pub fn collect_unit_errors(unit: &Value, index: usize) -> Errors {
    let mut errors = Errors::new();
    let base = format!("$[{index}]");
    let Some(u) = unit.as_object() else {
        errors.push(format!("{base}: expected object"));
        return errors;
    };
    for field in REQUIRED_FIELDS {
        if !u.contains_key(field) {
            errors.push(format!(
                "{base}: missing required field {}",
                safe_quote_str(field)
            ));
        }
    }
    for field in REF_FIELDS {
        if !text_ok(u.get(field)) {
            errors.push(format!("{base}.{field}: invalid text"));
        }
    }
    if u.contains_key("lifecycle") && !text_ok(u.get("lifecycle")) {
        errors.push(format!("{base}.lifecycle: invalid text"));
    }

    let mut expected_id: Option<String> = None;
    match u.get("canonical_refs").and_then(Value::as_object) {
        None => errors.push(format!("{base}.canonical_refs: expected object")),
        Some(refs) => {
            let mut expected_fields: Vec<&str> = REF_FIELDS.to_vec();
            if refs.contains_key("lifecycle") {
                expected_fields.push("lifecycle");
            }
            for field in &expected_fields {
                match refs.get(*field) {
                    None => errors.push(format!(
                        "{base}.canonical_refs: missing required field {}",
                        safe_quote_str(field)
                    )),
                    Some(v) if !is_canonical_ref(v) => {
                        errors.push(format!(
                            "{base}.canonical_refs.{field}: invalid canonical reference"
                        ));
                    }
                    Some(_) => {}
                }
            }
            if refs.keys().any(|k| !expected_fields.contains(&k.as_str())) {
                errors.push(format!("{base}.canonical_refs: contains unexpected fields"));
            }
            if u.contains_key("lifecycle") != refs.contains_key("lifecycle") {
                errors.push(format!(
                    "{base}: lifecycle and canonical_refs.lifecycle must appear together"
                ));
            }
            expected_id = canonical_coverage_id(u.get("canonical_refs").unwrap_or(&Value::Null)).ok();
        }
    }
    match u.get("coverage_id") {
        Some(v) if is_visible_text(v, 65536) => {
            if let Some(expected) = &expected_id {
                if v.as_str() != Some(expected.as_str()) {
                    errors.push(format!(
                        "{base}.coverage_id: expected canonical ID {}",
                        safe_quote_str(expected)
                    ));
                }
            }
        }
        _ => errors.push(format!("{base}.coverage_id: invalid text")),
    }

    validate_string_array(
        u.get("starting_paths"),
        &format!("{base}.starting_paths"),
        &mut errors,
        ArrayOpts {
            disallow_empty: true,
            path_value: true,
            ..Default::default()
        },
    );
    let block = u.get("ordinary_attack_class_block");
    if !is_null(block) && !text_ok(block) {
        errors.push(format!(
            "{base}.ordinary_attack_class_block: expected null or non-empty text"
        ));
    }
    validate_string_array(
        u.get("selected_companion_blocks"),
        &format!("{base}.selected_companion_blocks"),
        &mut errors,
        ArrayOpts::default(),
    );
    validate_excluded_blocks(
        u.get("excluded_blocks"),
        &format!("{base}.excluded_blocks"),
        &mut errors,
    );
    if let (Some(sel), Some(exc)) = (
        u.get("selected_companion_blocks").and_then(Value::as_array),
        u.get("excluded_blocks").and_then(Value::as_array),
    ) {
        let selected: HashSet<&str> = sel.iter().filter_map(Value::as_str).collect();
        for (bi, entry) in exc.iter().enumerate() {
            let hit = entry
                .as_object()
                .and_then(|e| e.get("block"))
                .and_then(Value::as_str)
                .is_some_and(|b| selected.contains(b));
            if hit {
                errors.push(format!(
                    "{base}.excluded_blocks[{bi}].block: block is also selected"
                ));
            }
        }
    }

    let prior_ok = u
        .get("prior_status")
        .and_then(Value::as_str)
        .is_some_and(|s| PRIOR_STATUSES.contains(&s));
    if !prior_ok {
        errors.push(format!(
            "{base}.prior_status: invalid value {}",
            quote_opt(u.get("prior_status"))
        ));
    }
    let status_ok = u
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| STATUSES.contains(&s));
    if !status_ok {
        errors.push(format!(
            "{base}.status: invalid value {}",
            quote_opt(u.get("status"))
        ));
    }
    let wave_ok = u
        .get("wave")
        .is_some_and(|w| is_integer(w) && w.as_f64().unwrap_or(0.0) >= 1.0);
    if !wave_ok {
        errors.push(format!("{base}.wave: expected a positive integer"));
    }
    if !is_null(u.get("agent_id")) && !agent_ok(u.get("agent_id")) {
        errors.push(format!("{base}.agent_id: expected null or a safe agent ID"));
    }

    validate_attempts(u.get("attempts"), u, &base, &mut errors);
    validate_string_array(
        u.get("reviewed_paths"),
        &format!("{base}.reviewed_paths"),
        &mut errors,
        ArrayOpts {
            path_value: true,
            ..Default::default()
        },
    );
    validate_checks(
        u.get("local_checks"),
        &format!("{base}.local_checks"),
        &mut errors,
    );
    validate_reviewed_path_ownership(u, &base, &mut errors);
    validate_string_array(
        u.get("result_fingerprints"),
        &format!("{base}.result_fingerprints"),
        &mut errors,
        ArrayOpts {
            fingerprint: true,
            ..Default::default()
        },
    );
    validate_string_array(
        u.get("unresolved"),
        &format!("{base}.unresolved"),
        &mut errors,
        ArrayOpts::default(),
    );
    validate_state_invariants(u, &base, &mut errors);
    errors
}

/// `validateDocument`.
pub fn validate_document(ledger: &Value) -> Vec<String> {
    let mut errors = Errors::new();
    let Some(units) = ledger.as_array() else {
        errors.push("$: expected a top-level array");
        return errors.into_vec();
    };
    if units.len() > LEDGER_UNITS {
        errors.push(format!("$: exceeds {LEDGER_UNITS} coverage units"));
        return errors.into_vec();
    }
    errors.extend(preflight_document(ledger));
    if !errors.is_empty() {
        return errors.into_vec();
    }

    struct IdEntry {
        index: usize,
        key: Option<String>,
    }
    let mut ids: HashMap<String, IdEntry> = HashMap::new();
    let mut semantics: HashMap<String, (String, usize)> = HashMap::new();
    let mut previous_id: Option<String> = None;

    for (index, unit) in units.iter().enumerate() {
        if errors.len() >= VALIDATION_ERRORS {
            break;
        }
        errors.extend(collect_unit_errors(unit, index));
        if errors.len() >= VALIDATION_ERRORS {
            break;
        }
        let Some(u) = unit.as_object() else { continue };
        let Some(id) = u.get("coverage_id").and_then(Value::as_str) else {
            continue;
        };

        let key = has_valid_semantic_fields(u).then(|| semantic_key(u));
        if let Some(prev) = ids.get(id) {
            let qualifier = match (&key, &prev.key) {
                (Some(k), Some(pk)) if pk != k => {
                    "canonical identity collision with different semantic fields"
                }
                _ => "duplicate coverage ID",
            };
            errors.push(format!(
                "$[{index}].coverage_id: {qualifier} at $[{}]",
                prev.index
            ));
        } else {
            ids.insert(
                id.to_owned(),
                IdEntry {
                    index,
                    key: key.clone(),
                },
            );
        }
        if let Some(k) = &key {
            match semantics.get(k) {
                Some((prev_id, prev_index)) if prev_id != id => {
                    errors.push(format!(
                        "$[{index}].canonical_refs: semantic tuple already uses coverage ID {} at $[{prev_index}]",
                        safe_quote_str(prev_id)
                    ));
                }
                _ => {
                    semantics.insert(k.clone(), (id.to_owned(), index));
                }
            }
        }
        if let Some(prev) = &previous_id {
            if prev.as_str() > id {
                errors.push(format!(
                    "$[{index}].coverage_id: units must be sorted lexicographically"
                ));
            }
        }
        previous_id = Some(id.to_owned());
    }
    errors.into_vec()
}

/// The gate: read `path` safely, preflight the text, parse, validate. Mirrors `run()` upstream.
pub fn run_gate(path: &Path) -> GateOutcome {
    let name = "coverage-ledger";
    let contents = match read_file_within_limit(path) {
        Ok(c) => c,
        Err(e) => return GateOutcome::fail(name, vec![format!("Failed to read coverage ledger: {e}")]),
    };
    if let Err(e) = preflight_ledger_text(&contents) {
        return GateOutcome::fail(name, vec![format!("Failed to parse coverage ledger: {e}")]);
    }
    let ledger = match parse_json(&contents) {
        Ok(v) => v,
        Err(_) => {
            return GateOutcome::fail(
                name,
                vec!["Failed to parse coverage ledger: invalid JSON syntax".to_owned()],
            )
        }
    };
    let errors = validate_document(&ledger);
    if errors.is_empty() {
        let n = ledger.as_array().map_or(0, Vec::len);
        return GateOutcome::pass(name, format!("{n} coverage units valid"));
    }
    let capped = errors.len() == VALIDATION_ERRORS;
    let mut lines: Vec<String> = errors
        .iter()
        .map(|e| format!("ERROR: {}", escape_unsafe_diagnostic(e)))
        .collect();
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
