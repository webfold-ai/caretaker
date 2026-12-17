//! Layer 7 - the terredactal secret detector.
//!
//! `pii-core` (webfold-ai/terredactal) is the fleet's PII/secret detector: one
//! deterministic web sweep over format-anchored, checksum-validated
//! recognisers. This layer takes only its credential classes - a key with a
//! provider prefix (`API_KEY`), a JWT, a PEM private key, and a
//! credential-shaped `SECRET` assignment - and leaves its PII classes (email,
//! phone, IP, national ids) alone. Those are a different policy with a
//! different owner: a tool result that printed an e-mail address is not a
//! leaked credential, and redacting it here would destroy ordinary output for
//! no security gain.
//!
//! It is a *layer*, not a replacement: the vendored corpus, the provider
//! prefixes, the entropy pass and the URI/DSN passes above it each catch shapes
//! this one misses, and the merge in [`crate::region::apply`] counts one
//! replacement per span however many layers agree.

use crate::placeholder::is_real_secret_value;
use crate::region::Region;
use crate::Category;

/// The `pii-core` entity types that name a credential. Anything else it finds
/// (an e-mail, an AU TFN, a phone number) is PII, and PII is not this crate's
/// job.
const SECRET_TYPES: [&str; 4] = ["API_KEY", "JWT", "PRIVATE_KEY", "SECRET"];

pub(crate) fn detect(input: &str) -> Vec<Region> {
    if input.is_empty() {
        return Vec::new();
    }
    pii_core::detect::scan(input)
        .into_iter()
        .filter(|span| SECRET_TYPES.contains(&span.entity_type.as_ref()))
        .filter(|span| span.start < span.end && span.end <= input.len())
        // Before trimming: our own placeholder is not a secret, and trimming
        // its closing bracket first would make `[REDACTED]` look like a value.
        .filter(|span| is_real_secret_value(&input[span.start..span.end]))
        .filter_map(|span| {
            let (start, end) = trim_edges(input, span.start, span.end);
            (start < end).then(|| Region::new(start, end, Category::Terredactal))
        })
        // Our own placeholder is not a secret: a second pass must be a no-op
        // (the idempotence the whole crate promises).
        .filter(|region| is_real_secret_value(&input[region.start..region.end]))
        .collect()
}

/// Pull a span's edges in to the token itself.
///
/// `pii-core`'s value patterns are greedy over the surrounding syntax
/// (`SECRET=hunter2]` ends after the bracket), and a replacement that eats the
/// closing bracket turns valid text into something else. The detector's answer
/// is kept; only the punctuation it swept in is given back.
fn trim_edges(input: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    const EDGE: &[char] = &[
        ']', ')', '}', '>', '"', '\'', ',', ';', '.', ':', ' ', '\t', '\n', '\r',
    ];
    while start < end {
        match input[start..].chars().next() {
            Some(c) if EDGE.contains(&c) => start += c.len_utf8(),
            _ => break,
        }
    }
    while end > start {
        match input[..end].chars().next_back() {
            Some(c) if EDGE.contains(&c) => end -= c.len_utf8(),
            _ => break,
        }
    }
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assembled at runtime so no complete token literal lives in the source -
    /// the same rule the provider layer's tests follow.
    fn token(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }

    fn spans(input: &str) -> Vec<&str> {
        detect(input)
            .into_iter()
            .map(|r| &input[r.start..r.end])
            .collect()
    }

    #[test]
    fn a_jwt_is_a_secret_and_is_flagged() {
        let jwt = format!(
            "{}.{}.{}",
            token("eyJ", "hbGciOiJIUzI1NiJ9"),
            token("eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0"),
            token("dozjgNryP4J3jVmNHl0w5N", "X_MnYUBVLMCJa-_Qm4tZ")
        );
        assert_eq!(
            spans(&format!("Authorization: Bearer {jwt}")),
            vec![jwt.as_str()]
        );
    }

    #[test]
    fn an_email_address_is_pii_not_a_secret_and_is_not_flagged() {
        assert!(spans("write to someone@example.com about it").is_empty());
    }

    #[test]
    fn a_phone_number_is_pii_not_a_secret_and_is_not_flagged() {
        assert!(spans("call +1 415 555 0132").is_empty());
    }
}
