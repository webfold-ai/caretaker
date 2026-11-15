//! Port of `validate-findings.test.cjs` (cloudflare/security-audit-skill, MIT).
//! Every upstream test name appears in `PORT-LEDGER.md` next to the Rust test that covers it, or
//! with the reason it does not apply to Rust.

use caretaker_gates::findings::{
    collect, collect_schema_errors, load_schema, run_gate, validate_document, ARRAY_ITEMS,
    CANONICAL_KEY_BYTES, UNIQUE_SET_BYTES,
};
use caretaker_gates::preflight::enforce_findings_text_limits;
use caretaker_gates::text::{
    has_visible_prose, is_safe_relative_path, mask_lone_surrogates, parse_json, LONE_SURROGATE_SENTINEL,
    MAX_INPUT_BYTES, NESTING_DEPTH, VALIDATION_ERRORS,
};
use serde_json::{json, Value};

type Case = (fn() -> Value, Box<dyn Fn(&mut Value)>);

const TERMINAL_CONTROL_PAYLOAD: &str = "\u{1b}\u{7}\u{85}\u{202e}\u{34f}\u{fe0f}";

fn lone() -> String {
    LONE_SURROGATE_SENTINEL.to_string()
}

fn source(kind: &str, file: &str, line: u64) -> Value {
    json!({"kind": kind, "file": file, "line": line, "scope": "handle",
           "description": "Attacker data reaches the operation."})
}

fn evidence() -> Value {
    json!({"file": "src/handler.c", "line": 10,
           "description": "The source performs the operation without the required check."})
}

fn confirmed() -> Value {
    json!({
        "verdict": "confirmed",
        "fingerprint": "src-handler-missing-check",
        "title": "Missing ownership check",
        "description": "An attacker can reach an operation without the intended ownership check.",
        "root_cause": "handle omits the ownership check before changing the object.",
        "intended_behavior": "Only the object's owner can change it.",
        "trace": [source("entrypoint", "src/handler.c", 10), source("propagation", "src/model.c", 20),
                  source("sink", "src/store.c", 30)],
        "evidence": [evidence()],
        "conditions": [],
        "execution": {
            "attacker_perspective": "An unprivileged remote user with their own account.",
            "payloads": ["An object identifier owned by another user."],
            "instructions": ["Submit the identifier through the public operation."],
            "observed_result": "The other user's object changes."
        },
        "remediation": {"strategy": "Check ownership before the state change."},
        "severity": {
            "likelihood": {"score": "medium", "reason": "The operation is directly reachable."},
            "impact": {"score": "medium", "reason": "The attacker changes one protected object."},
            "overall_severity": "medium"
        },
        "confidence": {"score": "high", "reason": "The source path and result were reproduced."}
    })
}

fn needs_validation() -> Value {
    json!({
        "verdict": "needs_validation",
        "fingerprint": "src-parser-size-hypothesis",
        "title": "Unchecked parsed size",
        "description": "A parsed size may reach an allocation without a limit.",
        "claimed_root_cause": "parse_size may pass an unbounded value to allocate.",
        "trace": [source("entrypoint", "src/handler.c", 10)],
        "evidence": [evidence()],
        "blockers": ["The generated parser source is absent from this checkout."],
        "validation_plan": {
            "local": "Generate the parser and submit the smallest input that exceeds the documented limit.",
            "deployment": "In an approved test deployment, confirm the request reaches the generated parser and record the bounded observable result."
        }
    })
}

fn rejected() -> Value {
    json!({
        "verdict": "rejected",
        "fingerprint": "src-router-auth-bypass",
        "title": "Authorization bypass in router",
        "description": "The candidate claimed a route bypassed authorization.",
        "claimed_root_cause": "dispatch was claimed to skip the authorization wrapper.",
        "trace": [source("sink", "src/handler.c", 10)],
        "evidence": [evidence()],
        "reason": "All routes pass through the authorization wrapper before dispatch."
    })
}

fn schema() -> Value {
    load_schema().expect("bundled schema loads")
}

fn errors_for(v: Value) -> Vec<String> {
    validate_document(&v, &schema())
}

fn has(errors: &[String], needle: &str) -> bool {
    errors.iter().any(|e| e.contains(needle))
}

fn reject_mutation(factory: fn() -> Value, mutate: impl Fn(&mut Value)) {
    let mut v = factory();
    mutate(&mut v);
    assert!(!errors_for(json!([v])).is_empty());
}

fn producer_shaped() -> Value {
    let mut d = confirmed();
    d["conditions"] =
        json!([{"kind": "authentication_level", "description": "The attacker needs a normal account."}]);
    d["execution"]["payloads"] = json!([
        "",
        " \t\r\n",
        "\u{0}\u{1f}\u{7f}",
        "\u{34f}",
        "\u{fe0f}",
        lone(),
        "[{,}]\\\""
    ]);
    d["remediation"]["code_changes"] = json!([{"file_name": "src/handler.c", "fixed_code": ""}]);
    let mut b = needs_validation();
    b["validation_plan"].as_object_mut().unwrap().remove("deployment");
    json!([d, b, rejected()])
}

#[test]
fn schema_is_a_top_level_array_with_exactly_three_branches() {
    let s = schema();
    assert_eq!(s["type"], "array");
    let branches = s["items"]["oneOf"].as_array().unwrap();
    let verdicts: Vec<&str> = branches
        .iter()
        .map(|b| b["properties"]["verdict"]["const"].as_str().unwrap())
        .collect();
    assert_eq!(verdicts, ["confirmed", "needs_validation", "rejected"]);
    let c = &branches[0]["properties"];
    assert_eq!(c["title"]["visibleContent"], true);
    assert!(c["execution"]["properties"]["payloads"]["items"]
        .get("minLength")
        .is_none());
    assert!(c["execution"]["properties"]["payloads"]["items"]
        .get("visibleContent")
        .is_none());
    assert!(
        c["remediation"]["properties"]["code_changes"]["items"]["properties"]["fixed_code"]
            .get("minLength")
            .is_none()
    );
}

#[test]
fn accepts_empty_output_and_each_complete_branch() {
    assert!(errors_for(json!([])).is_empty());
    // fingerprints must be sorted, so build the combined document in sorted order
    let mut sorted = vec![confirmed(), needs_validation(), rejected()];
    sorted.sort_by(|a, b| a["fingerprint"].as_str().cmp(&b["fingerprint"].as_str()));
    assert_eq!(errors_for(Value::Array(sorted)), Vec::<String>::new());
    let mut local_only = needs_validation();
    local_only["validation_plan"]
        .as_object_mut()
        .unwrap()
        .remove("deployment");
    assert!(errors_for(json!([local_only])).is_empty());
    let mut deployment_only = needs_validation();
    deployment_only["validation_plan"]
        .as_object_mut()
        .unwrap()
        .remove("local");
    assert!(errors_for(json!([deployment_only])).is_empty());
}

#[test]
fn allows_a_one_line_finding_trace() {
    let mut f = confirmed();
    f["trace"] = json!([source("entrypoint", "src/handler.c", 10)]);
    assert!(errors_for(json!([f])).is_empty());
}

#[test]
fn rejects_empty_required_content() {
    let cases: Vec<Case> = vec![
        (confirmed, Box::new(|f| f["title"] = json!(""))),
        (confirmed, Box::new(|f| f["title"] = json!("   "))),
        (confirmed, Box::new(|f| f["evidence"] = json!([]))),
        (confirmed, Box::new(|f| f["execution"]["payloads"] = json!([]))),
        (
            confirmed,
            Box::new(|f| f["execution"]["instructions"] = json!([])),
        ),
        (
            confirmed,
            Box::new(|f| f["execution"]["observed_result"] = json!("")),
        ),
        (confirmed, Box::new(|f| f["remediation"]["strategy"] = json!(""))),
        (needs_validation, Box::new(|f| f["blockers"] = json!([]))),
        (needs_validation, Box::new(|f| f["validation_plan"] = json!({}))),
        (
            needs_validation,
            Box::new(|f| f["validation_plan"] = json!({"local": " "})),
        ),
        (rejected, Box::new(|f| f["claimed_root_cause"] = json!(""))),
    ];
    for (factory, mutate) in cases {
        reject_mutation(factory, mutate);
    }
}

#[test]
fn preserves_exact_payload_and_replacement_code_strings() {
    let mut f = confirmed();
    f["execution"]["payloads"] = json!(["", " \t\r\n", "\u{0}\u{1f}\u{7f}", "\u{34f}", "\u{fe0f}", lone()]);
    f["remediation"]["code_changes"] = json!([{"file_name": "src/handler.c",
        "fixed_code": format!("\u{0} \t\r\n\u{1f}\u{7f}\u{34f}\u{fe0f}{}x", lone())}]);
    assert!(errors_for(json!([f])).is_empty());
}

#[test]
fn rejects_invalid_scalars_and_invisible_prose() {
    let invisibles = [
        "\u{0}\t\r\n\u{1f}\u{7f}\u{200b}".to_owned(),
        "\u{34f}".to_owned(),
        "\u{fe0f}".to_owned(),
        lone(),
        format!("visible{}", lone()),
    ];
    for invisible in invisibles {
        let i = invisible.clone();
        let cases: Vec<Case> = vec![
            (
                confirmed,
                Box::new({
                    let i = i.clone();
                    move |f| f["title"] = json!(i)
                }),
            ),
            (
                confirmed,
                Box::new({
                    let i = i.clone();
                    move |f| f["trace"][0]["scope"] = json!(i)
                }),
            ),
            (
                confirmed,
                Box::new({
                    let i = i.clone();
                    move |f| f["evidence"][0]["description"] = json!(i)
                }),
            ),
            (
                confirmed,
                Box::new({
                    let i = i.clone();
                    move |f| f["execution"]["instructions"] = json!([i])
                }),
            ),
            (
                confirmed,
                Box::new({
                    let i = i.clone();
                    move |f| f["remediation"]["strategy"] = json!(i)
                }),
            ),
            (
                confirmed,
                Box::new({
                    let i = i.clone();
                    move |f| f["severity"]["impact"]["reason"] = json!(i)
                }),
            ),
            (
                confirmed,
                Box::new({
                    let i = i.clone();
                    move |f| f["confidence"]["reason"] = json!(i)
                }),
            ),
            (
                needs_validation,
                Box::new({
                    let i = i.clone();
                    move |f| f["blockers"] = json!([i])
                }),
            ),
            (
                needs_validation,
                Box::new({
                    let i = i.clone();
                    move |f| f["validation_plan"] = json!({"local": i})
                }),
            ),
            (
                rejected,
                Box::new({
                    let i = i.clone();
                    move |f| f["reason"] = json!(i)
                }),
            ),
        ];
        for (factory, mutate) in cases {
            reject_mutation(factory, mutate);
        }
    }
}

#[test]
fn quotes_input_derived_controls_in_validation_values_and_paths() {
    let mut f = confirmed();
    f["trace"][0]["kind"] = json!(format!("invalid-{TERMINAL_CONTROL_PAYLOAD}"));
    f["execution"][format!("extra-{TERMINAL_CONTROL_PAYLOAD}")] = json!("value");
    let output = errors_for(json!([f])).join("\n");
    for escaped in ["\\u001b", "\\u0007", "\\u0085", "\\u202e", "\\u034f", "\\ufe0f"] {
        assert!(output.contains(escaped), "missing escaped diagnostic {escaped}");
    }
    for raw in ['\u{1b}', '\u{7}', '\u{85}', '\u{202e}', '\u{34f}', '\u{fe0f}'] {
        assert!(
            !output.contains(raw),
            "raw control char {:x} reached output",
            raw as u32
        );
    }
}

#[test]
fn rejects_line_zero() {
    reject_mutation(confirmed, |f| f["trace"][0]["line"] = json!(0));
    reject_mutation(rejected, |f| f["evidence"][0]["line"] = json!(0));
}

#[test]
fn does_not_treat_unlisted_names_as_schema_properties() {
    // Rust has no prototype chain; the observable contract is that an unlisted field is refused.
    reject_mutation(confirmed, |f| f["constructor"] = json!("not allowed"));
    let e = collect(
        &json!({}),
        &json!({"type": "object", "properties": {"constructor": {"type": "string"}},
                "required": ["constructor"], "additionalProperties": false}),
        "$data",
    );
    assert!(has(&e, "missing required"));
}

#[test]
fn one_of_requires_exactly_one_passing_branch() {
    let e = collect(
        &json!("value"),
        &json!({"oneOf": [{"type": "string"}, {"minLength": 1}]}),
        "$test",
    );
    assert!(has(&e, "matched 2"));
    let e = collect(
        &json!(7),
        &json!({"oneOf": [{"type": "string"}, {"minimum": 10}]}),
        "$test",
    );
    assert!(has(&e, "matched 0"));
}

#[test]
fn rejects_duplicate_fingerprints_and_unique_array_entries() {
    let first = confirmed();
    let mut second = rejected();
    second["fingerprint"] = first["fingerprint"].clone();
    assert!(has(&errors_for(json!([first, second])), "duplicate of"));
    reject_mutation(needs_validation, |f| {
        let b = f["blockers"][0].clone();
        f["blockers"] = json!([b.clone(), b]);
    });
}

#[test]
fn canonical_set_uniqueness_at_the_array_limit() {
    let entries: Vec<Value> = (0..ARRAY_ITEMS)
        .map(|id| json!({"id": id, "label": id.to_string()}))
        .collect();
    let uniq = json!({"type": "array", "uniqueItems": true});
    assert!(collect(&Value::Array(entries.clone()), &uniq, "$").is_empty());
    let mut dup = entries[..ARRAY_ITEMS - 1].to_vec();
    dup.push(json!({"label": "0", "id": 0}));
    assert!(has(
        &collect(&Value::Array(dup), &uniq, "$"),
        &format!("duplicate at index {}", ARRAY_ITEMS - 1)
    ));
    // JS-semantics: 1 and 1.0 are the same number.
    let e = collect(&json!([1, 1.0]), &uniq, "$");
    assert!(has(&e, "duplicate at index 1"));
}

#[test]
fn bounds_canonical_uniqueness_keys_and_set_storage() {
    let uniq = json!({"type": "array", "uniqueItems": true});
    let oversized = "x".repeat(CANONICAL_KEY_BYTES + 1);
    assert!(has(
        &collect(&json!([oversized]), &uniq, "$"),
        "canonical key exceeds"
    ));
    let item_len = UNIQUE_SET_BYTES / 6;
    let large: Vec<Value> = (0..6)
        .map(|i| json!(format!("{i}{}", "x".repeat(item_len))))
        .collect();
    assert!(has(
        &collect(&Value::Array(large), &uniq, "$"),
        "canonical uniqueness set exceeds"
    ));
}

#[test]
fn requires_findings_sorted_by_fingerprint() {
    assert!(has(
        &errors_for(json!([rejected(), confirmed()])),
        "sorted lexicographically"
    ));
}

#[test]
fn rejects_severity_above_demonstrated_impact() {
    reject_mutation(confirmed, |f| {
        f["severity"]["overall_severity"] = json!("high");
        f["severity"]["impact"]["score"] = json!("medium");
    });
}

#[test]
fn rejects_unsafe_source_paths() {
    let bad = [
        "/etc/passwd",
        "../src/file.c",
        "src/../file.c",
        "src//file.c",
        "C:\\src\\file.c",
        "src/file:name.c",
        "src/file\nname.c",
        "src/file\u{1}name.c",
        "src/file\u{85}name.c",
        "src/file\u{2028}name.c",
        "src/file\u{202e}name.c",
        "src/file\u{2066}name.c",
        "src/file\u{200d}name.c",
        "src/file\u{34f}name.c",
        "src/file\u{fe0f}name.c",
        "CON",
        "src/con.txt",
        "src/PRN",
        "src/AUX.c",
        "src/NUL",
        "src/COM1.log",
        "src/lpt9",
        "src/CONIN$",
        "src/CONOUT$.txt",
        "src/CLOCK$.txt",
        "src/COM\u{b9}.log",
        "src/LPT\u{b2}.log",
        "src /file.c",
        "src./file.c",
        "src/file.c ",
        "src/file.c.",
    ];
    for p in bad {
        assert!(!is_safe_relative_path(&json!(p)), "{p:?} must be unsafe");
        let p = p.to_owned();
        reject_mutation(confirmed, move |f| f["trace"][0]["file"] = json!(p.clone()));
    }
    assert!(!is_safe_relative_path(&json!(format!(
        "src/file{}name.c",
        lone()
    ))));
    reject_mutation(rejected, |f| f["evidence"][0]["file"] = json!("NUL.txt"));
    reject_mutation(confirmed, |f| {
        f["remediation"]["code_changes"] =
            json!([{"file_name": "src/file:name.c", "fixed_code": "replacement"}]);
    });
}

#[test]
fn accepts_legitimate_unicode_source_paths_and_prose() {
    let mut f = confirmed();
    f["title"] = json!("Finding \u{1f600} cafe\u{301}");
    f["trace"][0]["file"] = json!("src/日本語/cafe\u{301}-\u{1f600}.ts");
    f["evidence"][0]["file"] = json!("src/mañana/файл.ts");
    f["remediation"]["code_changes"] =
        json!([{"file_name": "src/修正/éxito.ts", "fixed_code": "replacement"}]);
    assert!(errors_for(json!([f])).is_empty());
}

#[test]
fn text_limits_reject_oversize_nesting_and_arrays_without_panicking() {
    let levels = NESTING_DEPTH + 1;
    let deep = format!("{}0{}", "[".repeat(levels), "]".repeat(levels));
    let e = enforce_findings_text_limits(&deep).unwrap_err().to_string();
    assert!(
        e.contains(&format!("{NESTING_DEPTH} level nesting depth limit")),
        "{e}"
    );
    // 20000 levels (the hostile case) is rejected at level 65, long before a tree is built.
    let hostile = format!("{}0{}", "[".repeat(20000), "]".repeat(20000));
    assert!(enforce_findings_text_limits(&hostile).is_err());
    let wide = serde_json::to_string(&vec![Value::Null; ARRAY_ITEMS + 1]).unwrap();
    let e = enforce_findings_text_limits(&wide).unwrap_err().to_string();
    assert!(e.contains(&format!("{ARRAY_ITEMS} item array limit")), "{e}");
}

#[test]
fn checks_pattern_and_branch_invariants() {
    reject_mutation(rejected, |f| f["fingerprint"] = json!("not stable"));
    reject_mutation(needs_validation, |f| {
        f["severity"] = json!({"impact": {"score": "low"}, "overall_severity": "low"});
    });
}

#[test]
fn rejects_unsupported_and_malformed_schema_keywords() {
    assert!(has(
        collect_schema_errors(&json!({"type": "string", "format": "uuid"})).as_slice(),
        "format"
    ));
    assert!(has(
        collect_schema_errors(&json!({"type": "string", "pattern": "["})).as_slice(),
        "regular expression"
    ));
    assert!(has(
        collect_schema_errors(&json!({"type": "string", "visibleContent": "yes"})).as_slice(),
        "expected boolean"
    ));
    assert!(has(
        collect_schema_errors(&json!({"type": "array", "visibleContent": true})).as_slice(),
        "requires type"
    ));
    assert!(!validate_document(&json!([]), &json!({"type": "array", "maxItems": 1})).is_empty());
}

#[test]
fn caps_malformed_thousand_finding_output() {
    let nulls = Value::Array(vec![Value::Null; ARRAY_ITEMS]);
    assert_eq!(errors_for(nulls).len(), VALIDATION_ERRORS);
    // amplified in-limit findings: 750 findings x 1000 trace x 1000 evidence entries
    let findings: Vec<Value> = (0..750)
        .map(|_| json!({"verdict": "confirmed", "trace": vec![0; ARRAY_ITEMS], "evidence": vec![0; ARRAY_ITEMS]}))
        .collect();
    let text = serde_json::to_string(&findings).unwrap();
    assert!(text.len() > 3_000_000 && (text.len() as u64) <= MAX_INPUT_BYTES);
    let e = errors_for(Value::Array(findings));
    assert_eq!(e.len(), VALIDATION_ERRORS);
    assert!(e.iter().map(String::len).sum::<usize>() < 20_000);
}

#[test]
fn lone_surrogate_escapes_survive_parsing_and_are_rejected_in_prose_only() {
    let text = serde_json::to_string(&producer_shaped())
        .unwrap()
        .replace(&lone(), "\\ud800");
    assert!(text.contains("\\ud800"));
    let v = parse_json(&text).expect("lone surrogate escape must parse");
    assert!(errors_for(v).is_empty(), "payloads and fixed_code accept it");
    // a valid surrogate pair is left alone
    let masked = mask_lone_surrogates(r#"["\ud83d\ude00"]"#);
    assert_eq!(parse_json(&masked).unwrap(), json!(["\u{1f600}"]));
    // escaped backslash followed by u is not an escape
    assert_eq!(parse_json(r#"["\\ud800"]"#).unwrap(), json!(["\\ud800"]));
    // in prose it is the invalid-scalar error
    let mut docs = producer_shaped();
    docs[0]["title"] = json!(lone());
    let e = errors_for(docs);
    assert!(has(&e, "must contain only valid Unicode scalar values"), "{e:?}");
    assert!(!has_visible_prose(&lone()));
}

#[test]
fn run_gate_reports_pass_and_failure_through_the_file_path() {
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("findings.json");
    std::fs::write(&ok, serde_json::to_string(&producer_shaped()).unwrap()).unwrap();
    // producer_shaped is not sorted by fingerprint; sort it.
    let mut v = producer_shaped();
    v.as_array_mut()
        .unwrap()
        .sort_by(|a, b| a["fingerprint"].as_str().cmp(&b["fingerprint"].as_str()));
    std::fs::write(&ok, serde_json::to_string(&v).unwrap()).unwrap();
    let outcome = run_gate(&ok);
    assert!(outcome.passed, "{}", outcome.render());
    assert!(outcome.summary.contains("3 findings valid"));

    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "[\u{1b}\u{7}]").unwrap();
    let out = run_gate(&bad);
    assert!(!out.passed);
    assert_eq!(
        out.details,
        vec!["Failed to parse findings JSON: invalid JSON syntax".to_owned()]
    );
}
