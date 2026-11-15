//! `findings.json` validator: a dependency-free interpreter for the JSON-Schema subset used by
//! `schemas/report-schema.json`, plus finding-specific semantic checks.
//!
//! Rust port of `validate-findings.cjs` from cloudflare/security-audit-skill
//! (MIT, Copyright (c) 2025-2026 Cloudflare, Inc.; see `schemas/LICENSE-cloudflare-security-audit-skill`).
//! The schema file is a verbatim copy of upstream `report-schema.json`.
//!
//! Stated differences from the JavaScript original, none of which weakens a check:
//! * no prototype chain and no object-identity cycles exist in a parsed `serde_json::Value`, so the
//!   upstream "inherited property" and "cyclic reference" cases cannot arise (see `tests/PORT-LEDGER.md`);
//! * object keys iterate in sorted order, so the order of messages for one object can differ;
//! * a lone surrogate in the JSON text is carried as [`crate::text::LONE_SURROGATE_SENTINEL`].

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::{Map, Value};

use crate::preflight::enforce_findings_text_limits;
use crate::text::{
    code_point_len, escape_unsafe_diagnostic, has_valid_scalar_values, has_visible_prose, is_integer,
    is_safe_relative_path, js_number_string, parse_json, read_file_within_limit, safe_quote, safe_quote_str,
    Errors, VALIDATION_ERRORS,
};
use crate::GateOutcome;

pub const SCHEMA_JSON: &str = include_str!("../schemas/report-schema.json");

pub const ARRAY_ITEMS: usize = 1000;
pub const CANONICAL_KEY_BYTES: usize = 1024 * 1024;
pub const UNIQUE_SET_BYTES: usize = 5 * 1024 * 1024;
pub const NESTING_DEPTH: usize = crate::text::NESTING_DEPTH;

const SUPPORTED_TYPES: [&str; 7] = [
    "object", "array", "string", "integer", "number", "boolean", "null",
];
const SUPPORTED_KEYWORDS: [&str; 16] = [
    "$comment",
    "additionalProperties",
    "const",
    "description",
    "enum",
    "items",
    "minimum",
    "minItems",
    "minLength",
    "oneOf",
    "pattern",
    "properties",
    "required",
    "type",
    "uniqueItems",
    "visibleContent",
];

fn severity_rank(s: &str) -> Option<u8> {
    match s {
        "informational" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

pub fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Array(_) => "array",
        Value::Null => "null",
        Value::String(_) => "string",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::Object(_) => "object",
    }
}

fn num(v: &Value) -> f64 {
    v.as_f64().unwrap_or(f64::NAN)
}

/// JS-semantic deep equality (numbers compare by value, so `1` equals `1.0`).
pub fn deep_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            let (x, y) = (num(&Value::Number(x.clone())), num(&Value::Number(y.clone())));
            x == y
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(l, r)| deep_equal(l, r))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| deep_equal(v, w)))
        }
        _ => a == b,
    }
}

pub fn property_path(base: &str, key: &str) -> String {
    let simple = key
        .chars()
        .enumerate()
        .all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()))
        && !key.is_empty();
    if simple {
        format!("{base}.{key}")
    } else {
        format!("{base}[{}]", safe_quote_str(key))
    }
}

/// `canonicalKey`: an injective string for a JSON value plus its byte size, bounded.
pub fn canonical_key(value: &Value) -> Result<(String, usize), String> {
    fn append(out: &mut String, bytes: &mut usize, chunk: &str) -> Result<(), String> {
        *bytes += chunk.len();
        if *bytes > CANONICAL_KEY_BYTES {
            return Err(format!("canonical key exceeds {CANONICAL_KEY_BYTES} byte limit"));
        }
        out.push_str(chunk);
        Ok(())
    }
    // Iterative encode with an explicit work stack: nesting is already bounded by the callers,
    // but no recursion keeps the bound independent of stack size.
    enum Work<'a> {
        Val(&'a Value),
        Lit(String),
    }
    let mut out = String::new();
    let mut bytes = 0usize;
    let mut stack = vec![Work::Val(value)];
    while let Some(w) = stack.pop() {
        match w {
            Work::Lit(s) => append(&mut out, &mut bytes, &s)?,
            Work::Val(v) => match v {
                Value::Null => append(&mut out, &mut bytes, "null")?,
                Value::String(s) => {
                    let j = serde_json::to_string(s).unwrap_or_default();
                    append(&mut out, &mut bytes, &format!("string:{j}"))?;
                }
                Value::Number(n) => {
                    let f = n.as_f64().unwrap_or(0.0);
                    append(&mut out, &mut bytes, &format!("number:{}", js_number_string(f)))?;
                }
                Value::Bool(b) => append(&mut out, &mut bytes, &format!("boolean:{b}"))?,
                Value::Array(items) => {
                    append(&mut out, &mut bytes, "array:[")?;
                    stack.push(Work::Lit("]".to_owned()));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Work::Val(item));
                        if i > 0 {
                            stack.push(Work::Lit(",".to_owned()));
                        }
                    }
                }
                Value::Object(map) => {
                    append(&mut out, &mut bytes, "object:{")?;
                    stack.push(Work::Lit("}".to_owned()));
                    let mut keys: Vec<&String> = map.keys().collect();
                    keys.sort();
                    for (i, k) in keys.iter().enumerate().rev() {
                        stack.push(Work::Val(&map[*k]));
                        stack.push(Work::Lit(":".to_owned()));
                        stack.push(Work::Lit(serde_json::to_string(k).unwrap_or_default()));
                        if i > 0 {
                            stack.push(Work::Lit(",".to_owned()));
                        }
                    }
                }
            },
        }
    }
    Ok((out, bytes))
}

/// `collectDataLimitErrors`: depth and array-size limits on a parsed value.
pub fn collect_data_limit_errors(value: &Value, location: &str) -> Vec<String> {
    let start_depth = if value.is_array() || value.is_object() {
        1
    } else {
        0
    };
    let mut stack: Vec<(&Value, String, usize)> = vec![(value, location.to_owned(), start_depth)];
    while let Some((current, loc, depth)) = stack.pop() {
        if !(current.is_array() || current.is_object()) {
            continue;
        }
        if depth > NESTING_DEPTH {
            return vec![escape_unsafe_diagnostic(&format!(
                "{loc}: exceeds {NESTING_DEPTH} level nesting depth limit"
            ))];
        }
        match current {
            Value::Array(items) => {
                if items.len() > ARRAY_ITEMS {
                    return vec![escape_unsafe_diagnostic(&format!(
                        "{loc}: exceeds {ARRAY_ITEMS} item array limit"
                    ))];
                }
                for (i, child) in items.iter().enumerate().rev() {
                    if child.is_array() || child.is_object() {
                        stack.push((child, format!("{loc}[{i}]"), depth + 1));
                    }
                }
            }
            Value::Object(map) => {
                let keys: Vec<&String> = map.keys().collect();
                for k in keys.into_iter().rev() {
                    let child = &map[k];
                    if child.is_array() || child.is_object() {
                        stack.push((child, property_path(&loc, k), depth + 1));
                    }
                }
            }
            _ => {}
        }
    }
    Vec::new()
}

/// `collectSchemaErrors`.
pub fn collect_schema_errors(schema: &Value) -> Errors {
    let mut errors = Errors::new();
    check_schema_node(schema, "schema", &mut errors);
    errors
}

fn check_schema_node(node: &Value, p: &str, errors: &mut Errors) {
    let Some(obj) = node.as_object() else {
        errors.push(format!("{p}: schema must be an object"));
        return;
    };
    for key in obj.keys() {
        if !SUPPORTED_KEYWORDS.contains(&key.as_str()) {
            errors.push(format!("{p}: unsupported schema keyword {}", safe_quote_str(key)));
        }
    }
    if let Some(v) = obj.get("$comment") {
        if !v.is_string() {
            errors.push(format!("{p}.$comment: expected string"));
        }
    }
    if let Some(v) = obj.get("description") {
        if !v.is_string() {
            errors.push(format!("{p}.description: expected string"));
        }
    }
    if let Some(v) = obj.get("type") {
        let ok = v.as_str().is_some_and(|s| SUPPORTED_TYPES.contains(&s));
        if !ok {
            errors.push(format!("{p}.type: unsupported type {}", safe_quote(v)));
        }
    }
    if let Some(v) = obj.get("properties") {
        match v.as_object() {
            Some(props) => {
                for (k, sub) in props {
                    check_schema_node(sub, &property_path(&format!("{p}.properties"), k), errors);
                }
            }
            None => errors.push(format!("{p}.properties: expected object")),
        }
    }
    if let Some(v) = obj.get("required") {
        match v.as_array() {
            Some(arr) if arr.iter().all(|x| x.is_string()) => {
                let uniq: HashSet<&str> = arr.iter().filter_map(|x| x.as_str()).collect();
                if uniq.len() != arr.len() {
                    errors.push(format!("{p}.required: entries must be unique"));
                }
            }
            _ => errors.push(format!("{p}.required: expected an array of strings")),
        }
    }
    if let Some(v) = obj.get("additionalProperties") {
        if !v.is_boolean() {
            errors.push(format!(
                "{p}.additionalProperties: only boolean values are supported"
            ));
        }
    }
    if let Some(v) = obj.get("enum") {
        match v.as_array() {
            Some(arr) if !arr.is_empty() => {
                let mut seen = HashSet::new();
                for item in arr {
                    match canonical_key(item) {
                        Ok((k, _)) => {
                            if !seen.insert(k) {
                                errors.push(format!("{p}.enum: entries must be unique"));
                                break;
                            }
                        }
                        Err(e) => {
                            errors.push(format!("{p}.enum: {e}"));
                            break;
                        }
                    }
                }
            }
            _ => errors.push(format!("{p}.enum: expected a non-empty array")),
        }
    }
    if let Some(v) = obj.get("items") {
        check_schema_node(v, &format!("{p}.items"), errors);
    }
    for kw in ["minItems", "minLength"] {
        if let Some(v) = obj.get(kw) {
            if !(is_integer(v) && num(v) >= 0.0) {
                errors.push(format!("{p}.{kw}: expected a non-negative integer"));
            }
        }
    }
    if let Some(v) = obj.get("minimum") {
        if !v.is_number() {
            errors.push(format!("{p}.minimum: expected a finite number"));
        }
    }
    if let Some(v) = obj.get("pattern") {
        match v.as_str() {
            None => errors.push(format!("{p}.pattern: expected string")),
            Some(pat) => {
                if regex::Regex::new(pat).is_err() {
                    errors.push(format!("{p}.pattern: invalid regular expression"));
                }
            }
        }
    }
    if let Some(v) = obj.get("uniqueItems") {
        if !v.is_boolean() {
            errors.push(format!("{p}.uniqueItems: expected boolean"));
        }
    }
    if let Some(v) = obj.get("visibleContent") {
        match v.as_bool() {
            None => errors.push(format!("{p}.visibleContent: expected boolean")),
            Some(true) if obj.get("type").and_then(Value::as_str) != Some("string") => {
                errors.push(format!("{p}.visibleContent: requires type \"string\""));
            }
            _ => {}
        }
    }
    if let Some(v) = obj.get("oneOf") {
        match v.as_array() {
            Some(arr) if !arr.is_empty() => {
                for (i, branch) in arr.iter().enumerate() {
                    check_schema_node(branch, &format!("{p}.oneOf[{i}]"), errors);
                }
            }
            _ => errors.push(format!("{p}.oneOf: expected a non-empty array")),
        }
    }
}

fn find_discriminator(schema: &Map<String, Value>) -> Option<(&String, &Value)> {
    let props = schema.get("properties")?.as_object()?;
    for (key, sub) in props {
        if let Some(c) = sub.as_object().and_then(|o| o.get("const")) {
            return Some((key, c));
        }
    }
    None
}

fn collect_unchecked(value: &Value, schema: &Value, p: &str) -> Errors {
    let mut errors = Errors::new();
    validate(value, schema, p, &mut errors);
    errors
}

/// `validate`: interpret one schema node against one value.
pub fn validate(value: &Value, schema: &Value, p: &str, errors: &mut Errors) {
    if errors.full() {
        return;
    }
    let Some(schema) = schema.as_object() else { return };

    if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
        let results: Vec<Errors> = branches.iter().map(|b| collect_unchecked(value, b, p)).collect();
        let passing: Vec<usize> = results
            .iter()
            .enumerate()
            .filter(|(_, r)| r.is_empty())
            .map(|(i, _)| i)
            .collect();
        if passing.len() != 1 {
            errors.push(format!(
                "{p}: must match exactly one schema in oneOf; matched {}",
                passing.len()
            ));
            if passing.is_empty() {
                if let Some(obj) = value.as_object() {
                    let matching: Vec<usize> = branches
                        .iter()
                        .enumerate()
                        .filter(|(_, b)| {
                            b.as_object()
                                .and_then(find_discriminator)
                                .is_some_and(|(k, c)| obj.get(k).is_some_and(|v| deep_equal(v, c)))
                        })
                        .map(|(i, _)| i)
                        .collect();
                    if matching.len() == 1 {
                        errors.extend(results[matching[0]].clone());
                    }
                }
            }
        }
    }

    if let Some(c) = schema.get("const") {
        if !deep_equal(value, c) {
            errors.push(format!(
                "{p}: must equal {}, got {}",
                safe_quote(c),
                safe_quote(value)
            ));
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.iter().any(|a| deep_equal(value, a)) {
            let list = allowed.iter().map(safe_quote).collect::<Vec<_>>().join(", ");
            errors.push(format!(
                "{p}: invalid value {} (expected one of {list})",
                safe_quote(value)
            ));
        }
    }

    if let Some(t) = schema.get("type").and_then(Value::as_str) {
        let actual = type_of(value);
        if actual != t && !(t == "integer" && is_integer(value)) {
            errors.push(format!("{p}: expected {t}, got {actual}"));
            return;
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(req) = schema.get("required").and_then(Value::as_array) {
            for r in req.iter().filter_map(Value::as_str) {
                if !obj.contains_key(r) {
                    errors.push(format!("{p}: missing required field {}", safe_quote_str(r)));
                }
            }
        }
        let props = schema.get("properties").and_then(Value::as_object);
        for (key, v) in obj {
            if let Some(sub) = props.and_then(|pr| pr.get(key)) {
                validate(v, sub, &property_path(p, key), errors);
            } else if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
                errors.push(format!("{p}: unexpected field {}", safe_quote_str(key)));
            }
        }
    }

    if let Some(items) = value.as_array() {
        if let Some(min) = schema.get("minItems") {
            if (items.len() as f64) < num(min) {
                errors.push(format!(
                    "{p}: must have at least {} item(s), got {}",
                    js_number_string(num(min)),
                    items.len()
                ));
            }
        }
        if schema.get("uniqueItems") == Some(&Value::Bool(true)) {
            let mut seen: HashSet<String> = HashSet::new();
            let mut set_bytes = 0usize;
            for (i, item) in items.iter().enumerate() {
                let (key, bytes) = match canonical_key(item) {
                    Ok(k) => k,
                    Err(e) => {
                        errors.push(format!("{p}[{i}]: {e}"));
                        break;
                    }
                };
                if seen.contains(&key) {
                    errors.push(format!("{p}: items must be unique; duplicate at index {i}"));
                    continue;
                }
                set_bytes += bytes;
                if set_bytes > UNIQUE_SET_BYTES {
                    errors.push(format!(
                        "{p}: canonical uniqueness set exceeds {UNIQUE_SET_BYTES} byte limit"
                    ));
                    break;
                }
                seen.insert(key);
            }
        }
        if let Some(item_schema) = schema.get("items") {
            for (i, item) in items.iter().enumerate() {
                validate(item, item_schema, &format!("{p}[{i}]"), errors);
            }
        }
    }

    if let Some(s) = value.as_str() {
        if let Some(min) = schema.get("minLength") {
            if (code_point_len(s) as f64) < num(min) {
                errors.push(format!(
                    "{p}: must have at least {} character(s)",
                    js_number_string(num(min))
                ));
            }
        }
        if schema.get("visibleContent") == Some(&Value::Bool(true)) {
            if !has_valid_scalar_values(s) {
                errors.push(format!("{p}: must contain only valid Unicode scalar values"));
            } else if !has_visible_prose(s) {
                errors.push(format!("{p}: must contain a visible character"));
            }
        }
        if let Some(pat) = schema.get("pattern").and_then(Value::as_str) {
            let matched = regex::Regex::new(pat).map(|r| r.is_match(s)).unwrap_or(false);
            if !matched {
                errors.push(format!(
                    "{p}: must match pattern {}",
                    serde_json::to_string(pat).unwrap_or_default()
                ));
            }
        }
    }

    if value.is_number() {
        if let Some(min) = schema.get("minimum") {
            if num(value) < num(min) {
                errors.push(format!(
                    "{p}: must be at least {}, got {}",
                    js_number_string(num(min)),
                    js_number_string(num(value))
                ));
            }
        }
    }
}

/// `collect`: data-limit check, then schema validation.
pub fn collect(value: &Value, schema: &Value, p: &str) -> Vec<String> {
    let limits = collect_data_limit_errors(value, p);
    if !limits.is_empty() {
        return limits;
    }
    collect_unchecked(value, schema, p).into_vec()
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        _ => true,
    }
}

fn quote_opt(v: Option<&Value>) -> String {
    match v {
        Some(v) => safe_quote(v),
        None => "\"<undefined>\"".to_owned(),
    }
}

fn visible_str(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str).is_some_and(has_visible_prose)
}

/// `collectFindingSemanticErrors`.
pub fn collect_finding_semantic_errors(findings: &Value) -> Errors {
    let mut errors = Errors::new();
    let Some(list) = findings.as_array() else {
        return errors;
    };
    let mut fingerprints: HashMap<String, usize> = HashMap::new();
    let mut previous: Option<String> = None;

    for (index, finding) in list.iter().enumerate() {
        if errors.full() {
            break;
        }
        let Some(f) = finding.as_object() else { continue };
        let base = format!("$[{index}]");

        if let Some(fp) = f.get("fingerprint").and_then(Value::as_str) {
            if let Some(prev_index) = fingerprints.get(fp) {
                errors.push(format!(
                    "{base}.fingerprint: duplicate of $[{prev_index}].fingerprint"
                ));
            } else {
                fingerprints.insert(fp.to_owned(), index);
            }
            if let Some(prev) = &previous {
                if prev.as_str() > fp {
                    errors.push(format!(
                        "{base}.fingerprint: findings must be sorted lexicographically"
                    ));
                }
            }
            previous = Some(fp.to_owned());
        }

        for field in ["trace", "evidence"] {
            let Some(entries) = f.get(field).and_then(Value::as_array) else {
                continue;
            };
            for (ei, entry) in entries.iter().enumerate() {
                let Some(e) = entry.as_object() else { continue };
                if let Some(line) = e.get("line") {
                    if !(is_integer(line) && num(line) >= 1.0) {
                        errors.push(format!("{base}.{field}[{ei}].line: must be a positive integer"));
                    }
                }
                if let Some(file) = e.get("file") {
                    if !is_safe_relative_path(file) {
                        errors.push(format!(
                            "{base}.{field}[{ei}].file: must be a safe repository-relative source path"
                        ));
                    }
                }
            }
        }
        if let Some(changes) = f
            .get("remediation")
            .and_then(Value::as_object)
            .and_then(|r| r.get("code_changes"))
            .and_then(Value::as_array)
        {
            for (ci, change) in changes.iter().enumerate() {
                if let Some(name) = change.as_object().and_then(|c| c.get("file_name")) {
                    if !is_safe_relative_path(name) {
                        errors.push(format!(
                            "{base}.remediation.code_changes[{ci}].file_name: must be a safe repository-relative source path"
                        ));
                    }
                }
            }
        }

        if let Some(trace) = f.get("trace").and_then(Value::as_array) {
            let kind_of = |i: usize| {
                trace
                    .get(i)
                    .and_then(Value::as_object)
                    .and_then(|o| o.get("kind"))
            };
            if trace.len() == 1 {
                let kind = kind_of(0).and_then(Value::as_str);
                if kind != Some("entrypoint") && kind != Some("sink") {
                    errors.push(format!(
                        "{base}.trace[0].kind: a one-line trace must be \"entrypoint\" or \"sink\""
                    ));
                }
            } else if trace.len() > 1 {
                let last = trace.len() - 1;
                if truthy(trace.first()) && kind_of(0).and_then(Value::as_str) != Some("entrypoint") {
                    errors.push(format!(
                        "{base}.trace[0].kind: must be \"entrypoint\", got {}",
                        quote_opt(kind_of(0))
                    ));
                }
                if truthy(trace.get(last)) && kind_of(last).and_then(Value::as_str) != Some("sink") {
                    errors.push(format!(
                        "{base}.trace[{last}].kind: must be \"sink\", got {}",
                        quote_opt(kind_of(last))
                    ));
                }
                for ti in 1..last {
                    if truthy(trace.get(ti)) && kind_of(ti).and_then(Value::as_str) != Some("propagation") {
                        errors.push(format!(
                            "{base}.trace[{ti}].kind: must be \"propagation\", got {}",
                            quote_opt(kind_of(ti))
                        ));
                    }
                }
            }
        }

        match f.get("verdict").and_then(Value::as_str) {
            Some("confirmed") => {
                for forbidden in ["claimed_root_cause", "blockers", "validation_plan", "reason"] {
                    if f.contains_key(forbidden) {
                        errors.push(format!(
                            "{base}: confirmed finding must not contain {}",
                            safe_quote_str(forbidden)
                        ));
                    }
                }
                let observed = f
                    .get("execution")
                    .and_then(Value::as_object)
                    .and_then(|e| e.get("observed_result"));
                if !visible_str(observed) {
                    errors.push(format!(
                        "{base}: confirmed finding requires a visible execution observed_result"
                    ));
                }
                let strategy = f
                    .get("remediation")
                    .and_then(Value::as_object)
                    .and_then(|r| r.get("strategy"));
                if !visible_str(strategy) {
                    errors.push(format!("{base}: confirmed finding requires visible remediation"));
                }
                let sev = f.get("severity").and_then(Value::as_object);
                let overall = sev
                    .and_then(|s| s.get("overall_severity"))
                    .and_then(Value::as_str);
                let impact = sev
                    .and_then(|s| s.get("impact"))
                    .and_then(Value::as_object)
                    .and_then(|i| i.get("score"))
                    .and_then(Value::as_str);
                if let (Some(o), Some(i)) = (overall.and_then(severity_rank), impact.and_then(severity_rank))
                {
                    if o > i {
                        errors.push(format!(
                            "{base}.severity.overall_severity: cannot exceed demonstrated impact {}",
                            safe_quote_str(impact.unwrap_or_default())
                        ));
                    }
                }
            }
            Some("needs_validation") => {
                if f.contains_key("severity") {
                    errors.push(format!(
                        "{base}: needs_validation finding must not contain \"severity\""
                    ));
                }
                for forbidden in ["execution", "remediation", "reason", "root_cause"] {
                    if f.contains_key(forbidden) {
                        errors.push(format!(
                            "{base}: needs_validation finding must not contain {}",
                            safe_quote_str(forbidden)
                        ));
                    }
                }
                let plan = f.get("validation_plan").and_then(Value::as_object);
                let has_local = visible_str(plan.and_then(|p| p.get("local")));
                let has_deploy = visible_str(plan.and_then(|p| p.get("deployment")));
                if !has_local && !has_deploy {
                    errors.push(format!(
                        "{base}.validation_plan: requires at least one visible local or deployment plan"
                    ));
                }
            }
            Some("rejected") => {
                for forbidden in [
                    "severity",
                    "execution",
                    "remediation",
                    "blockers",
                    "validation_plan",
                    "root_cause",
                ] {
                    if f.contains_key(forbidden) {
                        errors.push(format!(
                            "{base}: rejected finding must not contain {}",
                            safe_quote_str(forbidden)
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    errors
}

/// `validateDocument`.
pub fn validate_document(findings: &Value, schema: &Value) -> Vec<String> {
    let schema_errors = collect_schema_errors(schema);
    if !schema_errors.is_empty() {
        return schema_errors.into_vec();
    }
    let limit_errors = collect_data_limit_errors(findings, "$");
    if !limit_errors.is_empty() {
        return limit_errors;
    }
    let mut errors = collect_unchecked(findings, schema, "$");
    if errors.len() < VALIDATION_ERRORS {
        errors.extend(collect_finding_semantic_errors(findings));
    }
    errors.into_vec()
}

/// The bundled schema, parsed and checked. Failing here is a build defect, reported as an error value.
pub fn load_schema() -> Result<Value, String> {
    let schema: Value = serde_json::from_str(SCHEMA_JSON).map_err(|e| format!("report-schema.json: {e}"))?;
    let errors = collect_schema_errors(&schema);
    if errors.is_empty() {
        Ok(schema)
    } else {
        Err(format!(
            "unsupported or invalid report schema:\n{}",
            errors.into_vec().join("\n")
        ))
    }
}

/// The gate: read `path` safely, enforce text limits, parse, validate. Mirrors `run()` upstream.
pub fn run_gate(path: &Path) -> GateOutcome {
    let name = "security-findings";
    let schema = match load_schema() {
        Ok(s) => s,
        Err(e) => return GateOutcome::fail(name, vec![format!("Failed to load report-schema.json: {e}")]),
    };
    let contents = match read_file_within_limit(path) {
        Ok(c) => c,
        Err(e) => return GateOutcome::fail(name, vec![format!("Failed to read findings JSON: {e}")]),
    };
    if let Err(e) = enforce_findings_text_limits(&contents) {
        return GateOutcome::fail(name, vec![format!("Failed to parse findings JSON: {e}")]);
    }
    let findings = match parse_json(&contents) {
        Ok(v) => v,
        Err(_) => {
            return GateOutcome::fail(
                name,
                vec!["Failed to parse findings JSON: invalid JSON syntax".to_owned()],
            )
        }
    };
    let errors = validate_document(&findings, &schema);
    if errors.is_empty() {
        let n = findings.as_array().map_or(0, Vec::len);
        return GateOutcome::pass(name, format!("{n} findings valid"));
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
