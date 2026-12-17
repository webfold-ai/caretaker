//! Layer 3b - `Authorization: Bearer <token>` (and the `Token` scheme).
//!
//! The vendored corpus has a composite rule for a curl header, but a bearer
//! token pasted into prose, a JSON field or a log line has no `curl` around it.
//! The scheme word is the anchor; the token is the redacted span, so
//! `Bearer [REDACTED]` still reads as a header.
//!
//! LOCAL ADDITION to the vendored conduit source (see `UPSTREAM.md`): the
//! shared core is the one place this rule may live, and it is recorded there
//! to be upstreamed rather than forked per consumer.

use std::sync::OnceLock;

use regex::Regex;

use crate::region::Region;
use crate::Category;

fn bearer() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:Bearer|Token)\s+([A-Za-z0-9._~+/=-]{8,})").expect("static pattern")
    })
}

pub(crate) fn detect(input: &str) -> Vec<Region> {
    bearer()
        .captures_iter(input)
        .filter_map(|captures| {
            let token = captures.get(1)?;
            Some(Region::new(
                token.start(),
                token.end(),
                Category::ProviderToken,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(input: &str) -> Vec<&str> {
        detect(input)
            .into_iter()
            .map(|region| &input[region.start..region.end])
            .collect()
    }

    #[test]
    fn a_bearer_header_flags_only_the_token() {
        assert_eq!(
            spans("Authorization: Bearer abcdefgh12345678"),
            vec!["abcdefgh12345678"]
        );
    }

    #[test]
    fn the_scheme_word_alone_is_left_alone() {
        assert!(spans("the Bearer scheme is defined in RFC 6750").is_empty());
    }
}
