//! The KSUID control: the LangWatch fork's own ids are not secrets.
//!
//! The item 625 audit found a real false positive in the shared core: `TenantId`,
//! `EventId` and `IdempotencyKey` are KSUIDs - 27-character base62 ids - and the
//! entropy layer changed 41 of 200 deterministically generated, round-tripped
//! ids. This test generates the same 200 and requires 0 changed.
//!
//! # The generator
//!
//! Per `work/item625/staging-finding.md` and `audit.mjs`: resource `project` /
//! `event`, environment `prod`, timestamp `1797494400 + i`, `sequenceId` `i`,
//! `RANDOM` scheme `82`, and the first eight bytes of SHA-256 of `item625/<i>`
//! for `i` in `0..100`. One correction is recorded here rather than hidden: the
//! finding says a 4-byte timestamp plus a 17-byte payload, but 21 bytes is 168
//! bits and 27 base62 digits hold only 160.7, so a fixed-width 27-character
//! value is 20 bytes. The reconstruction is therefore the standard KSUID
//! layout, 4 timestamp bytes plus a 16-byte payload, and it round-trips.
//!
//! The values are built here, never stored: no credential is involved and every
//! id is synthetic.

use conduit_redact::{redact_output, PLACEHOLDER};
use sha2::{Digest, Sha256};

const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Encode a 20-byte value as the fixed-width 27-digit base62 a KSUID uses.
fn encode(value: [u8; 20]) -> String {
    let mut bytes = value;
    let mut out = [b'0'; 27];
    for slot in out.iter_mut().rev() {
        let mut remainder = 0u32;
        for byte in bytes.iter_mut() {
            let current = (remainder << 8) | u32::from(*byte);
            *byte = (current / 62) as u8;
            remainder = current % 62;
        }
        *slot = ALPHABET[remainder as usize];
    }
    String::from_utf8(out.to_vec()).expect("base62 is ASCII")
}

/// Decode a 27-digit base62 KSUID back to its 20 bytes, or `None` if it is not
/// one (bad character, or a value too wide).
fn decode(id: &str) -> Option<[u8; 20]> {
    if id.len() != 27 {
        return None;
    }
    let mut value = [0u8; 20];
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

/// One KSUID for a resource and index, as the fork's constructor builds it.
fn ksuid(resource: &str, i: usize) -> String {
    let timestamp = 1_797_494_400u32 + i as u32;
    let hash = Sha256::digest(format!("item625/{i}").as_bytes());
    let mut payload = [0u8; 16];
    payload[0] = 82; // RANDOM scheme
    payload[1..5].copy_from_slice(&(i as u32).to_be_bytes()); // sequenceId
    payload[5..13].copy_from_slice(&hash[..8]);
    payload[13] = match resource {
        "project" => 1,
        _ => 2,
    };
    payload[14] = 0; // environment: prod
    payload[15] = i as u8;
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&timestamp.to_be_bytes());
    value[4..].copy_from_slice(&payload);
    encode(value)
}

fn ids() -> Vec<(&'static str, String)> {
    let mut all = Vec::with_capacity(200);
    for resource in ["project", "event"] {
        for i in 0..100 {
            all.push((resource, ksuid(resource, i)));
        }
    }
    all
}

#[test]
fn the_ksuid_control_is_zero_of_two_hundred() {
    let all = ids();
    assert_eq!(all.len(), 200);
    let mut changed = 0;
    for (resource, id) in &all {
        assert_eq!(id.len(), 27, "{resource}: {id}");
        let decoded = decode(id).unwrap_or_else(|| panic!("{id} does not round-trip"));
        let timestamp = u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]);
        assert!(
            (1_797_494_400..1_797_494_500).contains(&timestamp),
            "{id}: {timestamp}"
        );
        let out = redact_output(id);
        if out.counts.total() != 0 {
            changed += 1;
            println!(
                "CHANGED {resource}: {id} -> {} {:?}",
                out.text,
                out.counts.entries()
            );
        }
    }
    println!("KSUID_CHANGED={changed} of 200");
    assert_eq!(changed, 0, "the audit's 41 of 200 must be 0");
}

#[test]
fn a_ksuid_in_a_labelled_assignment_or_url_userinfo_is_still_redacted() {
    // Narrowing the bare-id entropy rule must not weaken a context that names a
    // credential: the label and the userinfo are the evidence.
    let id = &ids()[0].1;
    let labelled = redact_output(&format!("api_key: {id}"));
    assert!(!labelled.text.contains(id.as_str()), "{}", labelled.text);
    assert!(labelled.text.contains(PLACEHOLDER));
    let url = redact_output(&format!("https://user:{id}@host.example/x"));
    assert!(!url.text.contains(id.as_str()), "{}", url.text);
    assert!(url.text.contains(PLACEHOLDER));
}

#[test]
fn a_twenty_seven_char_base62_word_without_a_timestamp_is_still_flagged() {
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
