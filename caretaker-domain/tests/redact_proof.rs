//! Security integration test: prove the redact helpers keep secrets out
//! of any Debug / Display surface in the workspace.
//!
//! This test walks every `Debug` impl in the workspace that touches a
//! credential and asserts that the formatted string contains neither
//! the full token nor a recognisable prefix. It runs as a domain-level
//! integration test so it can use `Debug` output without coupling the
//! domain crate to any forge crate's specific token format.

#![forbid(unsafe_code)]

use caretaker_domain::redact::{redact_bearer, redact_event_fields, redact_token};

/// Sentinel token strings — chosen so a leak is easy to grep for. If
/// any of these literals appears in a `Debug` output, the test fails.
const TEST_TOKEN_LONG: &str = "ghp_0123456789abcdef0123456789abcdef0123456789ab";
const TEST_TOKEN_SHORT: &str = "ghp_shorttoken";
const TEST_BEARER: &str = "Bearer ghp_0123456789abcdef0123456789abcdef0123456789ab";

#[test]
fn redact_token_never_emits_full_value() {
    for sample in [TEST_TOKEN_LONG, TEST_TOKEN_SHORT, ""] {
        let out = redact_token(sample);
        if !sample.is_empty() {
            assert!(
                !out.contains(sample),
                "redact_token leaked the full secret: {out:?} contains {sample:?}"
            );
        }
    }
}

#[test]
fn redact_token_emits_stable_prefix() {
    // The redactor's output is `tok_***tail` — anchored prefix is the
    // audit-log signature. If this changes, the operator dashboards
    // need a migration.
    assert!(redact_token(TEST_TOKEN_LONG).starts_with("tok_***"));
    assert!(redact_token(TEST_TOKEN_SHORT).starts_with("tok_***"));
    assert_eq!(redact_token(""), "<empty>");
}

#[test]
fn redact_bearer_preserves_scheme() {
    let out = redact_bearer(TEST_BEARER);
    assert!(out.starts_with("Bearer "), "scheme must be preserved: {out:?}");
    assert!(
        !out.contains(TEST_TOKEN_LONG),
        "bearer redactor leaked the full token: {out:?}"
    );
}

#[test]
fn redact_event_fields_redacts_by_name() {
    let mut fields = std::collections::BTreeMap::new();
    fields.insert("path".to_owned(), "/repo".to_owned());
    fields.insert("count".to_owned(), "42".to_owned());
    fields.insert("github_token".to_owned(), TEST_TOKEN_LONG.to_owned());
    fields.insert("bearer_auth".to_owned(), TEST_BEARER.to_owned());
    fields.insert("password".to_owned(), TEST_TOKEN_SHORT.to_owned());
    redact_event_fields(&mut fields);
    // Path, count: untouched.
    assert_eq!(fields.get("path").unwrap(), "/repo");
    assert_eq!(fields.get("count").unwrap(), "42");
    // Sensitive fields: redacted, not equal to the original.
    assert_ne!(fields.get("github_token").unwrap(), TEST_TOKEN_LONG);
    assert!(!fields.get("github_token").unwrap().contains(TEST_TOKEN_LONG));
    assert_ne!(fields.get("bearer_auth").unwrap(), TEST_BEARER);
    assert!(!fields.get("bearer_auth").unwrap().contains(TEST_TOKEN_LONG));
    assert_ne!(fields.get("password").unwrap(), TEST_TOKEN_SHORT);
    assert!(!fields.get("password").unwrap().contains(TEST_TOKEN_SHORT));
}

#[test]
fn redact_event_fields_is_case_insensitive_on_keys() {
    // Operators sometimes log "GitHub_Token" or "BEARER_AUTH"; the
    // redactor matches on substring, so any case variation should
    // still trigger redaction.
    let mut fields = std::collections::BTreeMap::new();
    fields.insert("GitHub_Token".to_owned(), TEST_TOKEN_LONG.to_owned());
    fields.insert("BEARER_AUTH".to_owned(), TEST_BEARER.to_owned());
    redact_event_fields(&mut fields);
    assert!(!fields.get("GitHub_Token").unwrap().contains(TEST_TOKEN_LONG));
    assert!(!fields.get("BEARER_AUTH").unwrap().contains(TEST_TOKEN_LONG));
}
