//! The ONE redaction function every caretaker emission seam calls, plus the
//! field-level helpers `Debug` impls use.
//!
//! # One implementation
//!
//! The secret-recognition rules are not written here. They are
//! `conduit-redact` (vendored verbatim from conduit at a pinned commit; see
//! `third_party/conduit-redact/UPSTREAM.md`), which carries the credential and DSN
//! rules, the URL-userinfo rule and the provider token shapes. The detector is
//! terredactal's `pii-core`, composed exactly as conduit composes it: secrets
//! first, then PII.
//!
//! [`redact_text`] and [`redact_json_text`] are the composition and the only
//! entry points. A seam that needs to scrub a record calls one of them; it never
//! grows a pattern list of its own.
//!
//! # Field-level helpers
//!
//! The Webfold floor (per `AGENTS.md`) is: secrets are never read, written, or
//! committed. The runtime floor is: secrets never appear in logs, error
//! strings, debug dumps, or panic messages. [`redact_token`] is a blind,
//! field-level mask for a `Debug` impl that already knows a field is a
//! credential; it is not a payload scrubber and must never stand in for
//! [`redact_text`] on an emission path.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;

use serde_json::Value;

/// The marker conduit replaces a secret with.
pub use conduit_redact::PLACEHOLDER;

/// Every redaction category the core can report.
pub use conduit_redact::Category;

/// A scrubbed string and the tally of what was taken out of it.
pub use conduit_redact::Redacted;

/// The deterministic PII/secret detector, configured the way conduit uses it
/// for the non-model pass: regex and checksum recognisers only. NER (a model
/// download), the identity denylist (operator data) and the resonance model are
/// off, so this is pure, fast and needs no environment.
fn pii_engine() -> pii_core::Engine {
    pii_core::Engine::new(
        pii_core::PassConfig {
            regex: true,
            ner: false,
            identity: false,
            resonance: false,
        },
        None,
        None,
    )
}

fn redact_pii(input: &str) -> String {
    pii_engine().redact(input).redacted_text
}

/// Redact one string: the shared secret core first (credential/DSN rules, URL
/// userinfo, token shapes), then the PII detector over what is left.
///
/// This is the function every emission seam calls. It is pure and total: it
/// never fails and never needs a credential of its own.
#[must_use]
pub fn redact_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let secrets = conduit_redact::redact(input);
    redact_pii(&secrets.text)
}

/// Redact every string leaf of a JSON value in place, keeping the structure and
/// the field names. Arrays and objects are walked; numbers, booleans and null
/// are untouched.
pub fn redact_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_text(text),
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        Value::Object(fields) => fields.values_mut().for_each(redact_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Redact a JSON document (or JSONL) with the shared core's JSON-aware walk,
/// then the PII detector on every string leaf. Input that is not JSON goes
/// through [`redact_text`] as one string, so nothing is ever dropped.
#[must_use]
pub fn redact_json_text(input: &str) -> String {
    let secrets = conduit_redact::redact_json(input);
    match serde_json::from_str::<Value>(&secrets.text) {
        Ok(mut value) => {
            redact_pii_value(&mut value);
            serde_json::to_string(&value).unwrap_or(secrets.text)
        }
        Err(_) => redact_pii(&secrets.text),
    }
}

/// Like [`redact_json_text`] but pretty-prints a JSON document (the SBOM stage
/// writes a human-readable artefact). Non-JSON falls back to [`redact_text`].
#[must_use]
pub fn redact_json_pretty(input: &str) -> String {
    let secrets = conduit_redact::redact_json(input);
    match serde_json::from_str::<Value>(&secrets.text) {
        Ok(mut value) => {
            redact_pii_value(&mut value);
            serde_json::to_string_pretty(&value).unwrap_or(secrets.text)
        }
        Err(_) => redact_pii(&secrets.text),
    }
}

fn redact_pii_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_pii(text),
        Value::Array(items) => items.iter_mut().for_each(redact_pii_value),
        Value::Object(fields) => fields.values_mut().for_each(redact_pii_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// A `std::io::Write` that redacts complete lines before forwarding them.
///
/// A formatter writes one event as several `write` calls, so redacting each call
/// separately could miss a value split across two of them. This buffers until a
/// newline, redacts the whole line, and writes it in one go; whatever is left
/// when the writer is dropped is flushed redacted too.
///
/// Pair it with a tracing subscriber:
/// `fmt::layer().with_writer(|| RedactingWriter::new(std::io::stderr()))`.
pub struct RedactingWriter<W: Write> {
    inner: W,
    pending: Vec<u8>,
}

impl<W: Write> std::fmt::Debug for RedactingWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactingWriter")
            .field("pending_len", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
        }
    }

    fn drain_lines(&mut self) -> std::io::Result<()> {
        while let Some(at) = self.pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=at).collect();
            let text = String::from_utf8_lossy(&line);
            let redacted = redact_text(&text);
            self.inner.write_all(redacted.as_bytes())?;
        }
        Ok(())
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.pending.extend_from_slice(buf);
        self.drain_lines()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.pending.is_empty() {
            let text = String::from_utf8_lossy(&self.pending).into_owned();
            self.pending.clear();
            self.inner.write_all(redact_text(&text).as_bytes())?;
        }
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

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

/// Mask the values of fields whose *names* say they are credentials.
///
/// A `tracing-subscriber` field formatter can use this on a structured field
/// map; it is name-based and blind, which is why it complements rather than
/// replaces [`redact_text`].
pub fn redact_event_fields(fields: &mut BTreeMap<String, String>) {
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

/// Redact every free-text field of an evidence record in place, keeping the
/// typed shape. This is the evidence-record half of the global policy: the
/// sinks cover the signed stream and this covers the `Evidence` rows a
/// verification profile returns (which `caretakerctl` prints and writes).
pub fn redact_evidence(evidence: &mut crate::evidence::Evidence) {
    evidence.summary = redact_text(&evidence.summary);
    if let Some(environment) = &mut evidence.subject.environment {
        *environment = redact_text(environment);
    }
    evidence.producer.name = redact_text(&evidence.producer.name);
    if let Some(version) = &mut evidence.producer.version {
        *version = redact_text(version);
    }
    for artifact in &mut evidence.artifacts {
        artifact.kind = redact_text(&artifact.kind);
        if let Some(uri) = &mut artifact.storage_uri {
            *uri = redact_text(uri);
        }
        if let Some(content_type) = &mut artifact.content_type {
            *content_type = redact_text(content_type);
        }
    }
    if let Some(attestation) = &mut evidence.attestation {
        attestation.kind = redact_text(&attestation.kind);
        if let Some(uri) = &mut attestation.signature_uri {
            *uri = redact_text(uri);
        }
    }
    if let Some(url) = &evidence.details_url {
        let redacted = redact_text(url.as_str());
        if redacted != url.as_str() {
            // A redacted URL may no longer parse; dropping it is safer than
            // keeping the original.
            evidence.details_url = url::Url::parse(&redacted).ok();
        }
    }
    let labels = std::mem::take(&mut evidence.labels);
    evidence.labels = labels
        .into_iter()
        .map(|(key, value)| (redact_text(&key), redact_text(&value)))
        .collect();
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

    // ---- the ONE function -------------------------------------------------

    /// The three synthetic shapes, deliberately fake, used by every seam's
    /// test. A real value is never written here.
    pub(crate) const SYNTHETIC_TOKEN: &str = "ghp_SYNTHETIC0000000000000000000000000000";
    pub(crate) const SYNTHETIC_URL: &str = "https://user:SYNTHETIC-password-000@example.invalid/repo.git";
    pub(crate) const SYNTHETIC_BEARER: &str = "Bearer SYNTHETIC-bearer-000000000000000000000000";

    fn assert_scrubbed(original: &str, out: &str) {
        for needle in [
            "SYNTHETIC0000000000000000000000000000",
            "SYNTHETIC-password-000",
            "SYNTHETIC-bearer-000000000000000000000000",
        ] {
            assert!(
                !out.contains(needle),
                "the seam leaked {needle:?}: {out:?} (from {original:?})"
            );
        }
        assert!(
            out.contains(PLACEHOLDER) || out.contains("[GITHUB_TOKEN]"),
            "no redaction marker in {out:?}"
        );
    }

    #[test]
    fn the_one_function_redacts_a_token_a_userinfo_url_and_a_bearer_header() {
        let input = format!("token {SYNTHETIC_TOKEN} url {SYNTHETIC_URL} header {SYNTHETIC_BEARER}");
        let out = redact_text(&input);
        assert_scrubbed(&input, &out);
        // The mutation control: the raw string DOES carry each value, so the
        // assertion above is sensitive to the seam being removed.
        assert!(input.contains("SYNTHETIC0000000000000000000000000000"));
        assert!(input.contains("SYNTHETIC-password-000"));
        assert!(input.contains("SYNTHETIC-bearer-000000000000000000000000"));
    }

    #[test]
    fn json_redaction_keeps_the_structure_and_redacts_the_leaves() {
        let input = format!(
            r#"{{"id":"abc","token":"{SYNTHETIC_TOKEN}","url":"{SYNTHETIC_URL}","header":"{SYNTHETIC_BEARER}","n":3}}"#
        );
        let out = redact_json_text(&input);
        assert_scrubbed(&input, &out);
        let value: Value = serde_json::from_str(&out).expect("redacted output is still JSON");
        assert_eq!(value["id"], "abc");
        assert_eq!(value["n"], 3);
    }

    #[test]
    fn an_sbom_fragment_is_redacted_and_its_hashes_survive() {
        // A CycloneDX-shaped fragment: the synthetic secret sits in a property
        // value and the purl, while every component hash is a non-secret that
        // must survive untouched.
        let sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let input = format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{{"type":"library","name":"pii-core","version":"0.1.2","purl":"pkg:cargo/pii-core@0.1.2","hashes":[{{"alg":"SHA-256","content":"{sha}"}}],"properties":[{{"name":"caretaker:note","value":"token {SYNTHETIC_TOKEN} url {SYNTHETIC_URL} header {SYNTHETIC_BEARER}"}}]}}]}}"#
        );
        let out = redact_json_pretty(&input);
        assert_scrubbed(&input, &out);
        assert!(out.contains(sha), "the SBOM's non-secret hash was touched: {out}");
        assert!(out.contains("pkg:cargo/pii-core@0.1.2"));
    }

    #[test]
    fn an_evidence_record_is_redacted_field_by_field() {
        use crate::digest::Digest;
        use crate::evaluation::EvaluationSubject;
        use crate::evaluation::ProfileId;
        use crate::evidence::{Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity};
        use crate::identifier::{EvidenceId, GitSha, PatchId, RepositoryId};

        let subject = EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("4fe2b0c"),
            base_sha: GitSha::new("3c5e8ca"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("policy"),
            profile_digest: Digest::sha256_hex("profile"),
            environment: Some(format!("prod {SYNTHETIC_TOKEN}")),
        };
        let mut ev = Evidence {
            id: EvidenceId::generate(),
            subject,
            producer: ProducerIdentity {
                name: format!("producer {SYNTHETIC_BEARER}"),
                version: Some(format!("1.2.3 {SYNTHETIC_URL}")),
                config_digest: None,
            },
            profile_id: ProfileId::new("caretaker-default".to_owned()),
            kind: EvidenceKind::Sbom,
            status: EvidenceStatus::Passed,
            conclusion: None,
            started_at: chrono::Utc::now(),
            completed_at: None,
            artifacts: Vec::new(),
            summary: format!("token {SYNTHETIC_TOKEN} url {SYNTHETIC_URL} header {SYNTHETIC_BEARER}"),
            details_url: None,
            attestation: None,
            labels: [("note".to_owned(), SYNTHETIC_TOKEN.to_owned())]
                .into_iter()
                .collect(),
        };
        let raw = serde_json::to_string(&ev).unwrap();
        assert!(raw.contains("SYNTHETIC0000000000000000000000000000"));
        redact_evidence(&mut ev);
        let out = serde_json::to_string(&ev).unwrap();
        assert_scrubbed(&raw, &out);
    }

    #[test]
    fn the_writer_redacts_across_a_split_write_and_keeps_clean_lines() {
        let mut out = Vec::new();
        {
            let mut w = RedactingWriter::new(&mut out);
            // a value split across two writes, then a clean line
            w.write_all(b"deploy with token ghp_SYNTHET").unwrap();
            w.write_all(b"IC0000000000000000000000000000\npath /repo/.git\n")
                .unwrap();
        }
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("SYNTHETIC0000000000000000000000000000"), "{text}");
        assert!(text.contains("/repo/.git"));
        assert!(
            text.contains(PLACEHOLDER) || text.contains("[GITHUB_TOKEN]"),
            "{text}"
        );
    }

    // ---- no false positives ----------------------------------------------

    /// 200 non-secrets of the shapes caretaker's evidence is full of. The
    /// shared core must leave every one untouched.
    #[test]
    fn two_hundred_non_secret_shapes_pass_untouched() {
        let mut shapes: Vec<String> = Vec::new();
        for i in 0..40u32 {
            shapes.push(format!(
                "{:064x}",
                u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            )); // sha256
            shapes.push(format!("{:040x}", u64::from(i).wrapping_mul(0x1234_5678))); // commit sha
            shapes.push(format!(
                "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
                i,
                i % 0xffff,
                i % 0xfff,
                i % 0xfff,
                u64::from(i) * 0xabcdef
            )); // UUID-style
            shapes.push(format!("CT{}", 100 + i)); // guest id
            shapes.push(format!("{}.{}.{}-rc.{}", i % 10, i % 7, i % 5, i % 3));
            // version
        }
        assert_eq!(shapes.len(), 200);
        for shape in &shapes {
            let out = redact_text(shape);
            assert_eq!(&out, shape, "a non-secret was redacted: {shape:?} -> {out:?}");
        }
    }
}
