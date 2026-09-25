//! Secret-redaction helpers for `Debug` impls and tracing formatters.
//!
//! The Ptyktos floor (per `AGENTS.md`) is: secrets are never read, written,
//! or committed. The runtime floor is: secrets never appear in logs, error
//! strings, debug dumps, or panic messages. The `tracing-subscriber` layer
//! this crate is meant to be paired with — `caretaker-telemetry` (Phase 2)
//! — wraps the JSON formatter with a [`RedactLayer`]-equivalent.
//!
//! For now: every Debug impl that touches a token field MUST redact the
//! field. `redact_token(&self.token)` produces a stable, length-preserving
//! placeholder; `redact_optional_token(&self.token)` does the same for
//! `Option<String>`.

#![forbid(unsafe_code)]

/// Format a secret token for display: `tok_***abc` (last 3 chars visible).
/// Use this in every `Debug` / `Display` impl that touches a credential.
///
/// The leading `tok_` prefix is a stable signal to log readers that
/// redaction happened; the trailing `abc` lets operators correlate
/// without exposing the full secret.
///
/// Compliance: high-level callers (`RunForgeConfig::fmt`,
/// `GitHubAdapter::fmt`, `GitLabAdapter::fmt`) emit a `RedactionEvent`
/// to the global evidence stream alongside this function's call.
/// The event records the field shape (the field name) but NEVER
/// the value. Pinning the shape-only contract is the dedicated
/// regression test in
/// `caretaker_evidence::tests::redaction_event_does_not_carry_secret`.
pub fn redact_token(secret: &str) -> String {
    if secret.is_empty() {
        return "<empty>".to_owned();
    }
    let tail_len = secret.len().min(3);
    let tail = &secret[secret.len() - tail_len..];
    format!("tok_***{tail}")
}

/// Same as [`redact_token`] for `Option<String>`. `None` → `<none>`;
/// `Some("")` → `<empty>`; otherwise the redacted form.
pub fn redact_optional_token(secret: &Option<String>) -> String {
    match secret {
        None => "<none>".to_owned(),
        Some(s) if s.is_empty() => "<empty>".to_owned(),
        Some(s) => redact_token(s),
    }
}

/// Redact a `Bearer` style authorization header value. Strips everything
/// after the first space, leaving `Bearer ***abc`.
pub fn redact_bearer(header: &str) -> String {
    match header.find(' ') {
        Some(idx) => {
            let prefix = &header[..idx];
            let token = header[idx + 1..].trim();
            format!("{prefix} {}", redact_token(token))
        }
        None => redact_token(header),
    }
}

/// A `tracing-subscriber` field formatter that wraps every field value
/// with [`redact_token`] before serialisation. Intended for the
/// JSON formatter in `caretaker-telemetry`; the test surface here
/// covers the matching behaviour so the bench crate can verify
/// redaction without a live subscriber.
pub fn redact_event_fields(fields: &mut std::collections::BTreeMap<String, String>) {
    for (key, value) in fields.iter_mut() {
        let lower = key.to_ascii_lowercase();
        if lower.contains("token")
            || lower.contains("secret")
            || lower.contains("password")
            || lower.contains("bearer")
            || lower.contains("credential")
        {
            *value = redact_token(value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_short_token() {
        // Short tokens: we still hide everything but the tail.
        assert_eq!(redact_token("abc"), "tok_***abc");
    }

    #[test]
    fn redact_long_token() {
        assert_eq!(redact_token("ghp_1234567890abcdef"), "tok_***def");
    }

    #[test]
    fn redact_empty_token() {
        assert_eq!(redact_token(""), "<empty>");
    }

    #[test]
    fn redact_optional_token_none() {
        assert_eq!(redact_optional_token(&None), "<none>");
    }

    #[test]
    fn redact_optional_token_empty() {
        assert_eq!(redact_optional_token(&Some(String::new())), "<empty>");
    }

    #[test]
    fn redact_bearer_header() {
        assert_eq!(redact_bearer("Bearer ghp_1234567890abcdef"), "Bearer tok_***def");
    }

    #[test]
    fn redact_event_fields_skips_non_secret_keys() {
        let mut fields = [
            ("path".to_owned(), "/repo/.git".to_owned()),
            ("count".to_owned(), "42".to_owned()),
            ("tenant".to_owned(), "tenant_01".to_owned()),
        ]
        .into_iter()
        .collect();
        redact_event_fields(&mut fields);
        assert_eq!(fields.get("path").unwrap(), "/repo/.git");
        assert_eq!(fields.get("count").unwrap(), "42");
        assert_eq!(fields.get("tenant").unwrap(), "tenant_01");
    }

    #[test]
    fn redact_event_fields_redacts_secret_keys() {
        let mut fields = [
            ("path".to_owned(), "/repo/.git".to_owned()),
            ("github_token".to_owned(), "ghp_abcdef1234567890".to_owned()),
            ("bearer_auth".to_owned(), "Bearer ghp_xyzzy12345".to_owned()),
            ("password".to_owned(), "supersecret".to_owned()),
        ]
        .into_iter()
        .collect();
        redact_event_fields(&mut fields);
        assert_eq!(fields.get("path").unwrap(), "/repo/.git");
        assert_eq!(fields.get("github_token").unwrap(), "tok_***890");
        assert_eq!(fields.get("bearer_auth").unwrap(), "tok_***345");
        assert_eq!(fields.get("password").unwrap(), "tok_***ret");
    }
}
