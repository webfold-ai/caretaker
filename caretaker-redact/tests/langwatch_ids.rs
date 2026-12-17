//! The fork's prefixed KSUID ids are not secrets.
//!
//! The LangWatch fork writes `[env_]resource_` followed by 29 base62 characters
//! (21 bytes, a 48-bit timestamp in bytes 2..8). The fixture is the fork's own
//! generator output, 200 full ids, committed verbatim from the shared core's
//! `tests/fixtures/langwatch-ksuid-ids.txt` (item 625's audit; `audit.mjs mode
//! fixed-id-controls`). Zero of the 200 may change.
//!
//! The adversarial half is the reason the prefix is an allowlist and not a
//! character class: a credential word in front of a KSUID-shaped suffix must
//! still be redacted.

use caretaker_redact::{redact_text, PLACEHOLDER};

const IDS: &str = include_str!("fixtures/langwatch-ksuid-ids.txt");

/// The suffix of the first fixture id: plausible timestamp, fixed.
const SUFFIX: &str = "000000DSl7KYOs2ASeEz4Z9ws6YaG";

#[test]
fn the_forks_prefixed_ids_are_zero_of_two_hundred_changed() {
    let ids: Vec<&str> = IDS.lines().filter(|line| !line.trim().is_empty()).collect();
    assert_eq!(ids.len(), 200, "the fixture is 200 full ids");
    let mut changed = Vec::new();
    for id in &ids {
        assert!(id.len() > 29, "{id}");
        let out = redact_text(id);
        if &out != id {
            changed.push(format!("{id} -> {out}"));
        }
    }
    assert!(
        changed.is_empty(),
        "{} of 200 changed: {changed:#?}",
        changed.len()
    );
}

#[test]
fn a_credential_word_before_a_ksuid_suffix_is_still_redacted() {
    // Mutation control: the same suffix with a resource prefix is left alone
    // above, so the allowlist, not the suffix's character class, is what keeps
    // these ids. A credential word is not a resource.
    for prefix in ["token", "apikey", "secret", "bearer", "key"] {
        let input = format!("{prefix}_{SUFFIX}");
        let out = redact_text(&input);
        assert!(!out.contains(SUFFIX), "{input} -> {out}");
        assert!(out.contains(PLACEHOLDER), "{input} -> {out}");
    }
}
