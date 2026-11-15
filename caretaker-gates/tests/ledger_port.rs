//! Port of `validate-coverage-ledger.test.cjs` (cloudflare/security-audit-skill, MIT).
//! See `PORT-LEDGER.md` for the upstream-test to Rust-test table.

use caretaker_gates::ledger::{canonical_coverage_id, encode_canonical_ref, run_gate, validate_document};
use caretaker_gates::preflight::{
    preflight_ledger_text, LEDGER_COLLECTION_ITEMS, LEDGER_OBJECT_FIELDS, LEDGER_PREFLIGHT_VALUES,
    LEDGER_UNITS,
};
use caretaker_gates::text::{
    is_safe_agent_id, is_safe_relative_path, LONE_SURROGATE_SENTINEL, NESTING_DEPTH, VALIDATION_ERRORS,
};
use serde_json::{json, Map, Value};

fn default_refs() -> Value {
    json!({"surface": "src/router.ts#POST /users/:id", "boundary": "src/authz.ts#requireOwner",
           "subsystem": "packages/api", "attack_class": "ATTACK-CLASSES.md#Access control"})
}

fn unit(overrides: Value) -> Value {
    let overrides = overrides.as_object().cloned().unwrap_or_default();
    let refs = overrides
        .get("canonical_refs")
        .cloned()
        .unwrap_or_else(default_refs);
    let mut v = json!({
        "coverage_id": canonical_coverage_id(&refs).unwrap(),
        "canonical_refs": refs,
        "surface": "Update-user route", "boundary": "Object ownership", "subsystem": "API",
        "attack_class": "Access control",
        "starting_paths": ["src/router.ts", "src/authz.ts"],
        "ordinary_attack_class_block": "ATTACK-CLASSES.md#Access control",
        "selected_companion_blocks": [],
        "excluded_blocks": [{"block": "WEB-PROTOCOL-AND-AUTH.md#Cache behavior", "reason": "The route is not cached."}],
        "prior_status": "new", "attempts": [], "wave": 1, "status": "planned", "agent_id": null,
        "reviewed_paths": [], "local_checks": [], "result_fingerprints": [], "unresolved": []
    });
    let map: &mut Map<String, Value> = v.as_object_mut().unwrap();
    for (k, val) in overrides {
        map.insert(k, val);
    }
    map.insert("canonical_refs".into(), refs);
    v
}

fn source_check(agent: &str, over: Value) -> Value {
    let mut c = json!({"agent_id": agent, "reviewed_paths": ["src/router.ts"],
        "invariant": "The route checks object ownership.", "method": "source",
        "result": "The owner check applies before the update.", "artifact": null});
    for (k, v) in over.as_object().cloned().unwrap_or_default() {
        c[k] = v;
    }
    c
}

fn local_check(agent: &str, over: Value) -> Value {
    let mut c = source_check(
        agent,
        json!({"method": "local",
        "result": "The bounded fixture accepted the other owner's object.",
        "artifact": format!("agents/{agent}/artifacts/result.txt")}),
    );
    for (k, v) in over.as_object().cloned().unwrap_or_default() {
        c[k] = v;
    }
    c
}

fn archived(over: Value) -> Value {
    let mut a = json!({"wave": 1, "status": "blocked", "agent_id": "hunter-1",
        "reviewed_paths": ["src/router.ts"], "local_checks": [source_check("hunter-1", json!({}))],
        "result_fingerprints": [], "unresolved": ["The deployed policy is unavailable."],
        "reassignment_reason": "The critic found an unchecked parallel path."});
    for (k, v) in over.as_object().cloned().unwrap_or_default() {
        a[k] = v;
    }
    a
}

fn covered(extra: Value) -> Value {
    let mut base = json!({"status": "covered", "agent_id": "hunter-1", "reviewed_paths": ["src/router.ts"],
        "local_checks": [source_check("hunter-1", json!({}))]});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        base[k] = v;
    }
    unit(base)
}

fn errors_for(v: Value) -> Vec<String> {
    validate_document(&v)
}

fn has(errors: &[String], needle: &str) -> bool {
    errors.iter().any(|e| e.contains(needle))
}

#[test]
fn accepts_an_empty_ledger_and_complete_units() {
    assert!(errors_for(json!([])).is_empty());
    assert_eq!(errors_for(json!([unit(json!({}))])), Vec::<String>::new());
    let mut missing = unit(json!({}));
    missing.as_object_mut().unwrap().remove("attempts");
    assert!(has(
        &errors_for(json!([missing])),
        "missing required field \"attempts\""
    ));
    assert!(errors_for(json!([covered(json!({}))])).is_empty());
}

#[test]
fn run_gate_passes_a_complete_ledger_and_fails_hostile_input() {
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("coverage-ledger.json");
    std::fs::write(&ok, serde_json::to_string(&json!([unit(json!({}))])).unwrap()).unwrap();
    let out = run_gate(&ok);
    assert!(out.passed, "{}", out.render());
    assert!(out.summary.contains("1 coverage units valid"));

    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, format!("[{}]", "[".repeat(2_000_000))).unwrap();
    let out = run_gate(&bad);
    assert!(!out.passed);
    assert!(
        out.details
            .iter()
            .any(|d| d.contains("exceeds nesting depth limit 64")),
        "{:?}",
        out.details
    );
}

#[test]
fn text_preflight_ignores_structural_characters_inside_strings() {
    let v = unit(json!({
        "surface": "Route \\ slash [list] {object}, colon: quoted \"value\"",
        "excluded_blocks": [{"block": "COMPANION.md#Literal [brackets] {braces}",
                              "reason": "The text contains a backslash \\ before an escaped \"quote\"."}]
    }));
    let text = serde_json::to_string(&json!([v.clone()])).unwrap();
    preflight_ledger_text(&text).expect("preflight accepts it");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), json!([v]));
}

#[test]
fn text_preflight_enforces_structural_cardinality_limits() {
    let depth = NESTING_DEPTH;
    assert!(preflight_ledger_text(&format!("{}0{}", "[".repeat(depth), "]".repeat(depth))).is_ok());
    let e =
        preflight_ledger_text(&format!("{}0{}", "[".repeat(depth + 1), "]".repeat(depth + 1))).unwrap_err();
    assert!(e.to_string().contains("exceeds nesting depth limit 64"), "{e}");

    let too_many_units = format!("[{}null]", "null,".repeat(LEDGER_UNITS));
    assert!(preflight_ledger_text(&too_many_units)
        .unwrap_err()
        .to_string()
        .contains("exceeds 10000 top-level unit limit"));

    let too_many_items = format!("[[{}null]]", "null,".repeat(LEDGER_COLLECTION_ITEMS));
    assert!(preflight_ledger_text(&too_many_items)
        .unwrap_err()
        .to_string()
        .contains("exceeds 1000 item array limit"));

    let fields: Vec<String> = (0..=LEDGER_OBJECT_FIELDS)
        .map(|i| format!("\"field{i}\":null"))
        .collect();
    let obj = format!("[{{{}}}]", fields.join(","));
    assert!(preflight_ledger_text(&obj)
        .unwrap_err()
        .to_string()
        .contains("exceeds 1000 field object limit"));

    let full = format!("[{}null]", "null,".repeat(LEDGER_COLLECTION_ITEMS - 1));
    let needed = LEDGER_PREFLIGHT_VALUES / (LEDGER_COLLECTION_ITEMS + 1) + 1;
    let many = format!("[{}]", vec![full; needed].join(","));
    assert!(preflight_ledger_text(&many)
        .unwrap_err()
        .to_string()
        .contains("exceeds 500000 total value limit"));
}

#[test]
fn text_preflight_rejects_malformed_structural_truncation_cleanly() {
    assert!(preflight_ledger_text("[")
        .unwrap_err()
        .to_string()
        .contains("truncated JSON structure"));
    assert!(preflight_ledger_text("[\"unterminated")
        .unwrap_err()
        .to_string()
        .contains("unterminated JSON string"));
    assert!(preflight_ledger_text("[{\"field\":1]")
        .unwrap_err()
        .to_string()
        .contains("mismatched JSON containers"));
}

#[test]
fn derives_collision_free_canonical_ids_from_exact_utf8_references() {
    assert_eq!(
        encode_canonical_ref(&json!("route:POST /users")).unwrap(),
        "route%3APOST%20%2Fusers"
    );
    assert_ne!(
        encode_canonical_ref(&json!("route name")).unwrap(),
        encode_canonical_ref(&json!("route-name")).unwrap()
    );
    assert_eq!(
        canonical_coverage_id(
            &json!({"surface": "a", "boundary": "b", "subsystem": "c", "attack_class": "d",
                                       "lifecycle": "retry"})
        )
        .unwrap(),
        "a::b::c::d::retry"
    );
    for bad in ["e\u{301}", "bad\u{0}ref", "hidden\u{200b}ref"] {
        assert_eq!(
            encode_canonical_ref(&json!(bad)).unwrap_err(),
            "invalid canonical reference",
            "{bad:?}"
        );
    }
}

#[test]
fn rejects_noncanonical_duplicate_and_colliding_ids() {
    assert!(has(
        &errors_for(json!([unit(json!({"coverage_id": "display-label-slug"}))])),
        "expected canonical ID"
    ));
    assert!(has(
        &errors_for(json!([unit(json!({})), unit(json!({}))])),
        "duplicate coverage ID"
    ));
    let different = unit(json!({"surface": "Delete-user route"}));
    assert!(has(
        &errors_for(json!([unit(json!({})), different])),
        "canonical identity collision"
    ));
}

#[test]
fn requires_canonical_references_to_be_own_fields() {
    // A reference object missing a required field is the Rust analogue of an inherited object.
    let mut v = unit(json!({}));
    v["canonical_refs"].as_object_mut().unwrap().remove("surface");
    assert!(has(&errors_for(json!([v])), "missing required field"));
}

#[test]
fn rejects_aliases_for_one_semantic_tuple() {
    let first = unit(json!({}));
    let mut refs = default_refs();
    refs["surface"] = json!("src/alias.ts#updateUser");
    let alias = unit(json!({"canonical_refs": refs}));
    let mut ledger = vec![first, alias];
    ledger.sort_by(|a, b| a["coverage_id"].as_str().cmp(&b["coverage_id"].as_str()));
    assert!(has(
        &errors_for(Value::Array(ledger)),
        "semantic tuple already uses coverage ID"
    ));
}

#[test]
fn requires_lexicographic_order() {
    let mut refs = default_refs();
    refs["surface"] = json!("zzz");
    assert!(has(
        &errors_for(json!([unit(json!({"canonical_refs": refs})), unit(json!({}))])),
        "sorted lexicographically"
    ));
}

#[test]
fn validates_assignment_block_maps() {
    let overlap = unit(json!({"selected_companion_blocks": ["AI-AND-LLM.md#Tool calls"],
        "excluded_blocks": [{"block": "AI-AND-LLM.md#Tool calls", "reason": "Claimed irrelevant."}]}));
    assert!(has(&errors_for(json!([overlap])), "also selected"));
    let no_reason = unit(json!({"excluded_blocks": [{"block": "AI-AND-LLM.md#Tool calls", "reason": ""}]}));
    assert!(has(&errors_for(json!([no_reason])), "reason"));
}

#[test]
fn requires_owned_artifacts_for_local_checks_and_null_for_source_checks() {
    let local = covered(json!({"local_checks": [local_check("hunter-1", json!({}))]}));
    assert!(errors_for(json!([local])).is_empty());

    let independent = covered(json!({
        "reviewed_paths": ["src/router.ts", "src/authz.ts"],
        "local_checks": [source_check("hunter-1", json!({})),
                         local_check("verifier-1", json!({"reviewed_paths": ["src/authz.ts"]}))]}));
    assert_eq!(errors_for(json!([independent])), Vec::<String>::new());

    let unowned = covered(json!({"reviewed_paths": ["src/router.ts", "src/authz.ts"]}));
    assert!(has(&errors_for(json!([unowned])), "has no check owner"));

    let cases: [(Value, Value); 5] = [
        (Value::Null, json!("agents/hunter-1/artifacts/result.txt")),
        (json!("hunter-1"), Value::Null),
        (json!("hunter-1"), json!("result.txt")),
        (json!("hunter-1"), json!("agents/hunter-2/artifacts/result.txt")),
        (json!("../hunter"), json!("agents/../hunter/artifacts/result.txt")),
    ];
    for (agent, artifact) in cases {
        let mut check = local_check("hunter-1", json!({}));
        check["agent_id"] = agent.clone();
        check["artifact"] = artifact.clone();
        let v = covered(json!({"local_checks": [check]}));
        assert!(!errors_for(json!([v])).is_empty(), "{agent}: {artifact}");
    }

    let unowned_source = unit(json!({"status": "blocked", "reviewed_paths": ["src/router.ts"],
        "local_checks": [source_check("hunter-1", json!({}))],
        "unresolved": ["The boundary behavior is not source-visible."]}));
    assert!(has(
        &errors_for(json!([unowned_source])),
        "unit with status \"blocked\" requires a canonical lowercase agent ID"
    ));

    let with_artifact = covered(json!({"local_checks": [source_check("hunter-1",
        json!({"artifact": "agents/hunter-1/artifacts/source.txt"}))]}));
    assert!(has(
        &errors_for(json!([with_artifact])),
        "source-only check must use null"
    ));
}

#[test]
fn requires_canonical_lowercase_filesystem_safe_agent_ids() {
    for ok in ["hunter-1", "verifier_2", "a0"] {
        assert!(is_safe_agent_id(&json!(ok)), "{ok}");
    }
    for bad in [
        "Hunter-1",
        "hunter.1",
        "hunter-1.",
        "hunter ",
        "con",
        "prn",
        "aux",
        "nul",
        "com1",
        "lpt9",
        "../hunter",
    ] {
        assert!(!is_safe_agent_id(&json!(bad)), "{bad}");
    }
    let alias = unit(json!({"status": "in_progress", "agent_id": "Hunter-1"}));
    assert!(has(&errors_for(json!([alias])), "canonical lowercase agent ID"));
}

#[test]
fn enforces_state_evidence() {
    assert!(has(
        &errors_for(json!([unit(json!({"status": "in_progress"}))])),
        "unit with status \"in_progress\" requires"
    ));
    assert!(has(
        &errors_for(json!([unit(json!({"status": "blocked"}))])),
        "unresolved"
    ));
    assert!(has(
        &errors_for(json!([unit(json!({"status": "candidate"}))])),
        "reviewed_paths"
    ));
    assert!(errors_for(json!([unit(
        json!({"status": "in_progress", "agent_id": "hunter-1"})
    )]))
    .is_empty());

    let in_progress_evidence = unit(json!({"status": "in_progress", "agent_id": "hunter-1",
        "reviewed_paths": ["src/router.ts"], "local_checks": [source_check("hunter-1", json!({}))]}));
    assert!(has(
        &errors_for(json!([in_progress_evidence])),
        "must keep this array empty"
    ));

    let assigned_planned = unit(
        json!({"agent_id": "hunter-1", "reviewed_paths": ["src/router.ts"],
        "local_checks": [source_check("hunter-1", json!({}))]}),
    );
    assert!(has(
        &errors_for(json!([assigned_planned])),
        "planned unit must be unassigned"
    ));

    let candidate = unit(
        json!({"status": "candidate", "agent_id": "hunter-1", "reviewed_paths": ["src/router.ts"],
        "local_checks": [source_check("hunter-1", json!({"invariant": "Ownership is required.", "result": "No check exists."}))],
        "result_fingerprints": ["src-router-missing-owner-check"], "unresolved": ["validation_budget_exhausted"]}),
    );
    assert!(errors_for(json!([candidate])).is_empty());

    let blocked = unit(
        json!({"status": "blocked", "agent_id": "hunter-1", "reviewed_paths": ["src/router.ts"],
        "local_checks": [source_check("hunter-1", json!({}))], "unresolved": ["The deployed policy is unavailable."]}),
    );
    assert!(errors_for(json!([blocked.clone()])).is_empty());
    let mut blocked_fp = blocked;
    blocked_fp["result_fingerprints"] = json!(["forbidden-fingerprint"]);
    assert!(has(&errors_for(json!([blocked_fp])), "result_fingerprints"));

    for status in ["not_applicable", "out_of_scope", "deferred"] {
        assert!(errors_for(json!([unit(
            json!({"status": status, "unresolved": ["Reason recorded."]})
        )]))
        .is_empty());
        let invalid = unit(
            json!({"status": status, "agent_id": "hunter-1", "reviewed_paths": ["src/router.ts"],
            "local_checks": [source_check("hunter-1", json!({}))], "result_fingerprints": ["forbidden-fingerprint"],
            "unresolved": ["Reason recorded."]}),
        );
        let e = errors_for(json!([invalid]));
        assert!(has(&e, "must be unassigned"), "{status}");
        assert!(has(&e, "reviewed_paths"), "{status}");
        assert!(has(&e, "result_fingerprints"), "{status}");
    }

    let covered_fp = covered(json!({"result_fingerprints": ["forbidden-fingerprint"]}));
    assert!(has(&errors_for(json!([covered_fp])), "result_fingerprints"));
    let covered_unresolved = covered(json!({"unresolved": ["Unexpected unresolved claim."]}));
    assert!(has(&errors_for(json!([covered_unresolved])), "unresolved"));
}

#[test]
fn archives_prior_evidence_when_a_critic_assigns_a_fresh_owner() {
    let reassigned = unit(
        json!({"attempts": [archived(json!({}))], "wave": 2, "status": "in_progress", "agent_id": "hunter-2"}),
    );
    assert_eq!(errors_for(json!([reassigned])), Vec::<String>::new());
    let closure = unit(
        json!({"attempts": [archived(json!({}))], "wave": 2, "status": "covered", "agent_id": "hunter-2",
        "reviewed_paths": ["src/authz.ts"],
        "local_checks": [source_check("hunter-2", json!({"reviewed_paths": ["src/authz.ts"]}))]}),
    );
    assert_eq!(errors_for(json!([closure])), Vec::<String>::new());
}

#[test]
fn preserves_candidate_provenance_when_reassignment_must_be_deferred() {
    let attempt = archived(
        json!({"status": "candidate", "result_fingerprints": ["src-router-missing-owner-check"],
        "unresolved": ["validation_budget_exhausted"]}),
    );
    let deferred = unit(json!({"attempts": [attempt], "wave": 2, "status": "deferred",
        "unresolved": ["quick_profile_final_critic"]}));
    assert_eq!(errors_for(json!([deferred])), Vec::<String>::new());
}

#[test]
fn rejects_reassignment_owner_reuse_and_evidence_mixing() {
    let reused = unit(
        json!({"attempts": [archived(json!({}))], "wave": 2, "status": "in_progress", "agent_id": "hunter-1"}),
    );
    assert!(has(
        &errors_for(json!([reused])),
        "current assignment owner must be fresh"
    ));

    let mixed = unit(
        json!({"attempts": [archived(json!({"local_checks": [local_check("hunter-1", json!({}))]}))],
        "wave": 2, "status": "covered", "agent_id": "hunter-2", "reviewed_paths": ["src/router.ts"],
        "local_checks": [local_check("hunter-1", json!({}))]}),
    );
    let e = errors_for(json!([mixed]));
    assert!(has(&e, "prior assignment owner evidence must remain"));
    assert!(has(&e, "artifact from an archived attempt cannot be reused"));

    let history = unit(json!({"attempts": [
            archived(json!({"local_checks": [local_check("hunter-1", json!({}))]})),
            archived(json!({"wave": 2, "agent_id": "hunter-2", "local_checks": [local_check("hunter-1", json!({}))]}))],
        "wave": 3, "status": "in_progress", "agent_id": "hunter-3"}));
    let e = errors_for(json!([history]));
    assert!(has(
        &e,
        "prior assignment owner evidence must remain in its earlier attempt"
    ));
    assert!(has(&e, "artifact from an earlier attempt cannot be reused"));

    let unordered = unit(json!({"attempts": [archived(json!({})),
            archived(json!({"wave": 1, "agent_id": "hunter-2", "local_checks": [source_check("hunter-2", json!({}))]}))],
        "wave": 3, "status": "in_progress", "agent_id": "hunter-3"}));
    assert!(has(&errors_for(json!([unordered])), "strictly increasing"));
}

#[test]
fn rejects_unsafe_paths_and_malformed_fingerprints() {
    let bad = [
        "/etc/passwd",
        "../src/file.js",
        "src/../file.js",
        "src/con.txt",
        "src/PRN",
        "src/AUX.c",
        "src/NUL",
        "src/CLOCK$.txt",
        "src/conin$.txt",
        "src/conout$",
        "src/COM1.log",
        "src/lpt9",
        "src/COM\u{b9}.log",
        "src/COM\u{b2}.log",
        "src/COM\u{b3}.log",
        "src/lpt\u{b9}",
        "src/lpt\u{b2}",
        "src/lpt\u{b3}",
        "src/file.js.",
        "C:/src/file.js",
        "src/file\n.js",
        "src/file\u{85}.js",
        "src/file\u{2028}.js",
        "src/file\u{200b}.js",
        "src/file\u{34f}.js",
        "src/file\u{fe0f}.js",
        // the Kelvin sign case-folds to k: this is CLOCK$ under Unicode case-insensitive matching
        "src/cloc\u{212a}$.txt",
    ];
    for p in bad {
        assert!(!is_safe_relative_path(&json!(p)), "{p:?}");
    }
    assert!(is_safe_relative_path(&json!("src/handler.js")));
    assert!(is_safe_relative_path(&json!("src/caf\u{e9}/handler.js")));
    assert!(has(
        &errors_for(json!([unit(json!({"starting_paths": ["../src/router.ts"]}))])),
        "repository-relative path"
    ));
    let candidate = unit(
        json!({"status": "candidate", "agent_id": "hunter-1", "reviewed_paths": ["src/router.ts"],
        "local_checks": [source_check("hunter-1", json!({"invariant": "Ownership is required.", "result": "No check exists."}))],
        "result_fingerprints": ["not stable"]}),
    );
    assert!(has(&errors_for(json!([candidate])), "invalid fingerprint"));
}

#[test]
fn rejects_format_default_ignorable_and_invalid_scalar_prose() {
    for invisible in [
        "\u{200b}".to_owned(),
        "\u{34f}".to_owned(),
        "\u{fe0f}".to_owned(),
        LONE_SURROGATE_SENTINEL.to_string(),
    ] {
        assert!(
            has(
                &errors_for(json!([unit(json!({"surface": invisible}))])),
                "surface"
            ),
            "{invisible:?}"
        );
        let v = unit(
            json!({"excluded_blocks": [{"block": "ATTACK-CLASSES.md#Access control", "reason": invisible}]}),
        );
        assert!(has(&errors_for(json!([v])), "reason"), "{invisible:?}");
    }
}

#[test]
fn quotes_input_derived_controls_in_validation_errors() {
    let payload = "\u{1b}\u{7}\u{85}\u{202e}";
    let v = unit(
        json!({"status": format!("invalid-{payload}"), "agent_id": "hunter-1",
        "reviewed_paths": [format!("src/{payload}.js")], "local_checks": [source_check("hunter-1", json!({}))],
        "result_fingerprints": ["force-state-error"]}),
    );
    let output = errors_for(json!([v])).join("\n");
    assert!(output.contains("$[0].status") && output.contains("$[0].reviewed_paths"));
    for esc in ["\\u001b", "\\u0007", "\\u0085", "\\u202e"] {
        assert!(output.contains(esc), "{esc}");
    }
    for raw in ['\u{1b}', '\u{7}', '\u{85}', '\u{202e}'] {
        assert!(!output.contains(raw));
    }
}

#[test]
fn gate_never_reflects_controls_or_parser_text_and_refuses_unsafe_files() {
    let dir = tempfile::tempdir().unwrap();
    let malformed = dir.path().join("m.json");
    std::fs::write(&malformed, "[\u{1b}\u{7}\u{85}\u{202e}]").unwrap();
    let out = run_gate(&malformed);
    assert!(
        out.details[0].contains("Failed to parse coverage ledger"),
        "{:?}",
        out.details
    );
    assert!(!out.render().contains('\u{1b}'));

    let missing = dir.path().join("missing-\u{1b}\u{7}.json");
    let out = run_gate(&missing);
    assert_eq!(
        out.details,
        vec!["Failed to read coverage ledger: input could not be opened or read safely".to_owned()]
    );

    let invalid_utf8 = dir.path().join("u.json");
    let mut bytes = serde_json::to_vec(&json!([unit(json!({}))])).unwrap();
    let at = bytes.windows(17).position(|w| w == b"Update-user route").unwrap();
    bytes[at] = 0x80;
    std::fs::write(&invalid_utf8, bytes).unwrap();
    assert!(run_gate(&invalid_utf8).details[0].contains("input is not valid UTF-8"));

    // symlink: refused without following it
    let target = dir.path().join("target.json");
    std::fs::write(&target, serde_json::to_string(&json!([unit(json!({}))])).unwrap()).unwrap();
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(run_gate(&link).details[0].contains("input must not be a symlink"));

    // FIFO: refused without blocking
    let fifo = dir.path().join("fifo.json");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    assert!(run_gate(&fifo).details[0].contains("input must be a regular file"));

    // oversize
    let big = dir.path().join("big.json");
    std::fs::write(&big, vec![b' '; 5 * 1024 * 1024 + 1]).unwrap();
    assert!(run_gate(&big).details[0].contains("input exceeds 5242880 byte limit"));
}

#[test]
fn caps_malformed_ten_thousand_unit_output() {
    let nulls = Value::Array(vec![Value::Null; LEDGER_UNITS]);
    assert_eq!(errors_for(nulls).len(), VALIDATION_ERRORS);
}

#[test]
fn rejects_malformed_top_level_data_and_excessive_counts() {
    assert_eq!(
        errors_for(json!({"units": []})),
        vec!["$: expected a top-level array".to_owned()]
    );
    let too_many = Value::Array(vec![Value::Null; LEDGER_UNITS + 1]);
    assert_eq!(
        errors_for(too_many),
        vec!["$: exceeds 10000 coverage units".to_owned()]
    );
    let oversized = unit(json!({"extra": vec![Value::Null; LEDGER_COLLECTION_ITEMS + 1]}));
    assert!(has(&errors_for(json!([oversized])), "exceeds 1000 entries"));
}

#[test]
fn accepts_a_canonical_id_derived_from_near_maximum_multibyte_references() {
    let refs = json!({
        "surface": "\u{6f22}".repeat(1024), "boundary": "\u{e9}".repeat(1024), "subsystem": "packages/api",
        "attack_class": format!("{}\u{e9}", "\u{6f22}".repeat(1023))});
    let v = unit(json!({"canonical_refs": refs}));
    let id_len = v["coverage_id"].as_str().unwrap().len();
    assert!(id_len > 16384 && id_len <= 65536, "{id_len}");
    assert!(errors_for(json!([v])).is_empty());
}
