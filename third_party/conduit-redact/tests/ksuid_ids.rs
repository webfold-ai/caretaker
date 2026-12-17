//! The KSUID controls: the LangWatch fork's own ids are not secrets.
//!
//! The item 625 audit found a real false positive in the shared core: `TenantId`,
//! `EventId` and `IdempotencyKey` are KSUIDs, and the entropy layer changed 41 of
//! 200 deterministically generated, round-tripped ids. This test builds the same
//! ids and requires 0 changed.
//!
//! # Two generators, two formats
//!
//! The first control is the standard KSUID: 27 base62 characters encoding 20
//! bytes (`work/item625/staging-finding.md`, `audit.mjs` mode `id-controls`).
//!
//! The second is the fork's own form, and it is the acceptance input: the real
//! `packages/ksuid` (`validation.ts`: `DECODED_LEN = 21`, `ENCODED_LEN = 29`,
//! `KSUID_REGEX = /^(?:([a-z\d]+)_)?([a-z\d]+)_([a-zA-Z\d]{29})$/`) writes
//! `[env_]resource_` followed by 29 base62 characters encoding 21 bytes - a
//! 48-bit timestamp at bytes 2..8, a 9-byte instance at 8..17 and a 4-byte
//! sequence at 17..21 (`ksuid.ts` `toString`). The committed fixture
//! `fixtures/langwatch-ksuid-ids.txt` is the fork's own output for `project` and
//! `event`, `i` in `0..100` (`audit.mjs` mode `fixed-id-controls`: environment
//! `prod`, timestamp `1797494400 + i`, `RANDOM` scheme `82`, instance identifier
//! the first eight bytes of SHA-256 of `item625/<i>`, `sequenceId` `i`). The
//! generator below reproduces every one of those 200 strings exactly, so the
//! fixture is checked against its constructor and not only stored.
//!
//! Every id here is synthetic; no credential is involved.

use conduit_redact::{redact_output, PLACEHOLDER};
use sha2::{Digest, Sha256};

const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Encode a big-endian byte value as fixed-width base62.
fn encode(mut bytes: Vec<u8>, digits: usize) -> String {
    let mut out = vec![b'0'; digits];
    for slot in out.iter_mut().rev() {
        let mut remainder = 0u32;
        for byte in bytes.iter_mut() {
            let current = (remainder << 8) | u32::from(*byte);
            *byte = (current / 62) as u8;
            remainder = current % 62;
        }
        *slot = ALPHABET[remainder as usize];
    }
    String::from_utf8(out).expect("base62 is ASCII")
}

/// Decode base62 into exactly `N` big-endian bytes, or `None` when a character is
/// outside the alphabet or the value is wider than `N`.
fn decode<const N: usize>(id: &str) -> Option<[u8; N]> {
    let mut value = [0u8; N];
    for c in id.bytes() {
        let mut carry = ALPHABET.iter().position(|a| *a == c)? as u32;
        for byte in value.iter_mut().rev() {
            let current = u32::from(*byte) * 62 + carry;
            *byte = (current & 0xff) as u8;
            carry = current >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(value)
}

/// A standard KSUID (27 chars, 20 bytes, a 32-bit timestamp first), exactly as
/// the first control built it before this follow-up.
fn ksuid(resource: &str, i: usize) -> String {
    let hash = Sha256::digest(format!("item625/{i}").as_bytes());
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&(1_797_494_400u32 + i as u32).to_be_bytes());
    value[4] = 82; // RANDOM scheme
    value[5..9].copy_from_slice(&(i as u32).to_be_bytes()); // sequenceId
    value[9..17].copy_from_slice(&hash[..8]);
    value[17] = match resource {
        "project" => 1,
        _ => 2,
    };
    value[18] = 0; // environment: prod
    value[19] = i as u8;
    encode(value.to_vec(), 27)
}

fn standard_ids() -> Vec<(&'static str, String)> {
    let mut all = Vec::with_capacity(200);
    for resource in ["project", "event"] {
        for i in 0..100 {
            all.push((resource, ksuid(resource, i)));
        }
    }
    all
}

/// The LangWatch fork's id: `resource_` plus 29 base62 chars over 21 bytes.
fn langwatch_id(resource: &str, i: usize) -> String {
    let mut value = [0u8; 21];
    // 48-bit timestamp in bytes 2..8; bytes 0..2 stay zero.
    value[2..8].copy_from_slice(&(1_797_494_400u64 + i as u64).to_be_bytes()[2..8]);
    value[8] = 82; // RANDOM scheme
    value[9..17].copy_from_slice(&Sha256::digest(format!("item625/{i}").as_bytes())[..8]);
    value[17..21].copy_from_slice(&(i as u32).to_be_bytes());
    format!("{resource}_{}", encode(value.to_vec(), 29))
}

#[test]
fn the_ksuid_control_is_zero_of_two_hundred() {
    let all = standard_ids();
    assert_eq!(all.len(), 200);
    let mut changed = 0;
    for (resource, id) in &all {
        assert_eq!(id.len(), 27, "{resource}: {id}");
        let decoded = decode::<20>(id).unwrap_or_else(|| panic!("{id} does not round-trip"));
        let timestamp = u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]);
        assert!(
            (1_797_494_400..1_797_494_500).contains(&timestamp),
            "{id}: {timestamp}"
        );
        if redact_output(id).counts.total() != 0 {
            changed += 1;
            println!("CHANGED {resource}: {id}");
        }
    }
    println!("KSUID_CHANGED={changed} of 200");
    assert_eq!(changed, 0, "the audit's 41 of 200 must be 0");
}

#[test]
fn the_langwatch_prefixed_control_is_zero_of_two_hundred() {
    let raw = include_str!("fixtures/langwatch-ksuid-ids.txt");
    let fixture: Vec<&str> = raw
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(fixture.len(), 200, "the fixture is 100 project + 100 event");
    let mut changed = 0;
    for (i, id) in fixture.iter().enumerate() {
        let resource = if i < 100 { "project" } else { "event" };
        let index = i % 100;
        // The generator is checked against the fork's own output, not assumed.
        assert_eq!(&langwatch_id(resource, index), id, "generator mismatch");
        let encoded = id.rsplit_once('_').expect("prefix_encoded").1;
        let decoded = decode::<21>(encoded).unwrap_or_else(|| panic!("{id} does not round-trip"));
        let timestamp = decoded[2..8]
            .iter()
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
        assert!(
            (1_797_494_400..1_797_494_500).contains(&timestamp),
            "{id}: {timestamp}"
        );
        if redact_output(id).counts.total() != 0 {
            changed += 1;
            println!("CHANGED {id} -> {}", redact_output(id).text);
        }
    }
    println!("LANGWATCH_KSUID_CHANGED={changed} of 200");
    assert_eq!(changed, 0, "the staging audit's 41 of 200 must be 0");
}

#[test]
fn a_ksuid_in_a_credential_context_is_still_redacted() {
    // Narrowing the bare-id entropy rule must not weaken a context that names a
    // credential: the label, the bearer header and the userinfo are the evidence.
    let id = langwatch_id("project", 0);
    for (name, text) in [
        ("token=", format!("token={id}")),
        ("api_key", format!("api_key: {id}")),
        ("Bearer", format!("Authorization: Bearer {id}")),
        ("userinfo", format!("https://user:{id}@host.example/x")),
    ] {
        let out = redact_output(&text);
        assert!(!out.text.contains(&id), "{name} leaked: {}", out.text);
        assert!(out.text.contains(PLACEHOLDER), "{name}: {}", out.text);
    }
}

#[test]
fn a_credential_word_before_a_ksuid_suffix_is_redacted() {
    // The adversary the narrow review found: the suffix is the fixture's own,
    // so only the prefix can decide - and a credential word is not a resource.
    let suffix = langwatch_id("project", 0)
        .rsplit_once('_')
        .expect("prefix_encoded")
        .1
        .to_string();
    for prefix in ["token", "apikey", "secret", "bearer", "key"] {
        let text = format!("{prefix}_{suffix}");
        let out = redact_output(&text);
        assert!(
            out.counts.total() >= 1,
            "exempted a credential prefix: {text}"
        );
        assert!(!out.text.contains(&suffix), "{prefix}: {}", out.text);
    }
}

#[test]
fn a_base62_word_without_a_timestamp_is_still_flagged() {
    // A leading `0` keeps the decoded value below 62^26, so its leading four
    // bytes cannot reach a plausible timestamp - it is not KSUID-shaped.
    let token = "0zZ9xQ7wE2rT4yU6iO8pA1sD3fG";
    assert_eq!(token.len(), 27);
    let out = redact_output(token);
    assert!(
        out.counts.total() >= 1,
        "a 27-char opaque word was exempted: {token}"
    );
}
