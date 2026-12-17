//! Layer 4 — credentialed URIs.
//!
//! `postgres://user:hunter2@db.internal/app`, `redis://:pass@cache:6379/0`,
//! `https://token:x-oauth-basic@github.com/org/repo`. The password sits in
//! userinfo, is frequently a memorable low-entropy word, and belongs to no
//! vendor's key format — so the three layers above all pass over it.
//!
//! The whole URI is replaced rather than just the password. The host and
//! database name in an internal connection string are themselves infrastructure
//! detail, and splicing a placeholder into the middle produces a string that
//! still *looks* usable, which invites someone to try to use it.

use std::sync::OnceLock;

use regex::Regex;

use crate::placeholder::is_real_secret_value;
use crate::region::Region;
use crate::Category;

/// `scheme://userinfo:password@host…`, stopping at whitespace and the quoting
/// characters that bound a URI inside prose, JSON, or a shell command.
fn credentialed_uri() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b[a-z][a-z0-9+.-]{1,31}://[^\s/?#@"'`<>:]*:([^\s/?#@"'`<>]+)@[^\s"'`<>]+"#,
        )
        .expect("static pattern")
    })
}

pub(crate) fn detect(input: &str) -> Vec<Region> {
    let mut regions = Vec::new();
    for captures in credentialed_uri().captures_iter(input) {
        let whole = captures.get(0).expect("group 0 always present");
        // `postgres://user:<password>@host` in a README is documentation, not a
        // leak, and redacting it makes the docs unreadable for no gain.
        let password = captures.get(1).map(|m| m.as_str()).unwrap_or_default();
        if !is_real_secret_value(password) {
            continue;
        }
        regions.push(Region::new(
            whole.start(),
            whole.end(),
            Category::CredentialedUri,
        ));
    }
    regions
}

/// Flag only the userinfo password of each credentialed URI, leaving the rest
/// of the link intact.
///
/// The whole-URI replacement above is right for prose, where a half-redacted
/// connection string invites reuse — but in a JSON `url` field the link *is*
/// the datum, and destroying it destroys the record. There the password is the
/// only part that must go.
pub(crate) fn detect_userinfo_passwords(input: &str) -> Vec<Region> {
    let mut regions = Vec::new();
    for captures in credentialed_uri().captures_iter(input) {
        let Some(password) = captures.get(1) else {
            continue;
        };
        if !is_real_secret_value(password.as_str()) {
            continue;
        }
        regions.push(Region::new(
            password.start(),
            password.end(),
            Category::CredentialedUri,
        ));
    }
    regions
}

/// Flag the whole userinfo of each credentialed URI, so the replacement reads
/// `scheme://[REDACTED]@host` and the host, port and path survive.
///
/// This is the output seam's rule (the spec's `scheme://user:secret@host ->
/// scheme://[REDACTED]@host`): the user name is part of the credential pair and
/// is frequently the account, so it goes with the password, while the link
/// itself stays useful. [`detect`] keeps its whole-URI rule for prose, where a
/// half-redacted connection string invites reuse.
pub(crate) fn detect_userinfo(input: &str) -> Vec<Region> {
    let mut regions = Vec::new();
    for captures in credentialed_uri().captures_iter(input) {
        let whole = captures.get(0).expect("group 0 always present");
        let Some(password) = captures.get(1) else {
            continue;
        };
        if !is_real_secret_value(password.as_str()) {
            continue;
        }
        // The regex starts at the scheme, so the userinfo begins after `://`.
        let Some(authority) = input[whole.start()..whole.end()]
            .find("://")
            .map(|i| whole.start() + i + 3)
        else {
            continue;
        };
        let Some(at) = input[authority..whole.end()]
            .find('@')
            .map(|i| authority + i)
        else {
            continue;
        };
        if authority < at {
            regions.push(Region::new(authority, at, Category::CredentialedUri));
        }
    }
    regions
}

/// Flag a userinfo that a truncation cut before its closing `@` or host.
///
/// Tool output is routinely capped, and a cap can land mid-URL:
///
/// ```text
/// $ git clone https://deploy:S3cr3tP4ssw0rd
/// ```
///
/// [`detect_userinfo`] cannot see that - its pattern needs the `@host` - so the
/// secret fragment would survive exactly where the envelope was too long to be
/// read whole. This rule matches `scheme://user:secret` at the end of a line
/// with no `@` after it, and flags the userinfo so the replacement reads
/// `scheme://[REDACTED]`.
///
/// The port is not a secret: a fragment that is all digits (or shorter than six
/// characters, or a documentation placeholder) is left alone, so
/// `https://example.com:8080` stays intact.
pub(crate) fn detect_truncated_userinfo(input: &str) -> Vec<Region> {
    let mut regions = Vec::new();
    for captures in truncated_userinfo().captures_iter(input) {
        let whole = captures.get(0).expect("group 0 always present");
        let Some(secret) = captures.get(1) else {
            continue;
        };
        if !is_real_secret_value(secret.as_str())
            || secret.as_str().len() < 6
            || secret.as_str().bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        let Some(authority) = input[whole.start()..whole.end()]
            .find("://")
            .map(|i| whole.start() + i + 3)
        else {
            continue;
        };
        regions.push(Region::new(
            authority,
            whole.end(),
            Category::CredentialedUri,
        ));
    }
    regions
}

/// `scheme://user:secret` with no `@` after it, at a line end. `@` is excluded
/// from both classes so a complete URL can never be matched by its prefix.
fn truncated_userinfo() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?im)\b[a-z][a-z0-9+.-]{1,31}://[^\s/?#@"'`<>:]*:([^\s/?#@"'`<>]+)$"#)
            .expect("static pattern")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(input: &str) -> Vec<&str> {
        detect(input)
            .into_iter()
            .map(|r| &input[r.start..r.end])
            .collect()
    }

    #[test]
    fn a_postgres_url_with_a_password_is_flagged_whole() {
        assert_eq!(
            spans("db is postgres://app:hunter2@db.internal:5432/prod now"),
            vec!["postgres://app:hunter2@db.internal:5432/prod"]
        );
    }

    #[test]
    fn a_passwordless_url_is_left_alone() {
        assert!(spans("clone https://github.com/tryatlas/atlas.git").is_empty());
    }

    #[test]
    fn a_documented_placeholder_password_is_left_alone() {
        assert!(spans("postgres://user:<password>@localhost/db").is_empty());
        assert!(spans("redis://:${REDIS_PASSWORD}@cache:6379/0").is_empty());
    }

    #[test]
    fn an_empty_userinfo_password_form_is_still_caught() {
        assert_eq!(
            spans("redis://:s3cr3tpass@cache:6379/0"),
            vec!["redis://:s3cr3tpass@cache:6379/0"]
        );
    }

    fn userinfo(input: &str) -> Vec<&str> {
        detect_userinfo(input)
            .into_iter()
            .map(|r| &input[r.start..r.end])
            .collect()
    }

    #[test]
    fn the_output_rule_replaces_the_userinfo_and_keeps_the_link() {
        let input = "clone https://deploy:S3cr3tP4ss@git.example.com/org/repo.git now";
        assert_eq!(userinfo(input), vec!["deploy:S3cr3tP4ss"]);
        let out = crate::redact_output(input);
        assert_eq!(
            out.text,
            "clone https://[REDACTED]@git.example.com/org/repo.git now"
        );
    }

    #[test]
    fn the_output_rule_leaves_a_passwordless_url_alone() {
        assert!(userinfo("https://github.com/webfold-ai/telos.git").is_empty());
    }

    #[test]
    fn a_userinfo_cut_by_truncation_is_still_redacted() {
        let input = "$ git clone https://deploy:S3cr3tP4ssw0rd";
        let out = crate::redact_output(input);
        assert!(!out.text.contains("S3cr3tP4ssw0rd"), "{}", out.text);
        assert_eq!(out.text, "$ git clone https://[REDACTED]");
    }

    #[test]
    fn a_truncated_host_and_port_is_not_a_secret() {
        for input in [
            "connect to https://example.com:8080",
            "connect to https://example.com:443",
        ] {
            let out = crate::redact_output(input);
            assert_eq!(out.text, input, "over-redacted: {}", out.text);
        }
    }
}
