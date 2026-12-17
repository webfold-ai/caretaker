//! The ONE redaction function every caretaker emission seam calls.
//!
//! # One implementation, two owners of rules
//!
//! The secret-recognition rules are `conduit-redact` (vendored verbatim from
//! telos main; see `third_party/conduit-redact/UPSTREAM.md`): credential and
//! DSN rules, URL userinfo, provider token shapes and the terredactal
//! credential classes. The PII classes it deliberately leaves alone (an email,
//! a national id, a phone number) are terredactal's `pii-core`, run here over
//! what the secret core left. Neither rule set is reimplemented here: this
//! crate is the composition, and [`redact_text`] / [`redact_json_text`] are the
//! only entry points a seam uses.
//!
//! # Why an output seam and not a transcript seam
//!
//! Caretaker emits artefacts: evidence records, release notes, SBOMs, registry
//! metadata, log lines. A URL in one of them keeps its host and loses its
//! userinfo; a digest keeps its shape. The secret core's `redact_output` is
//! exactly that rule, so this composition calls it rather than `redact`.

#![forbid(unsafe_code)]

use serde_json::Value;

/// The marker a replaced secret becomes.
pub use conduit_redact::PLACEHOLDER;

/// Which layer flagged a replacement.
pub use conduit_redact::Category;

/// A scrubbed string and the tally of what was taken out of it.
pub use conduit_redact::Redacted;

/// The deterministic PII detector, configured the way the output seam uses it:
/// regex and checksum recognisers only. NER (a model download), the identity
/// denylist (operator data) and the resonance model are off, so this is pure,
/// fast and needs no environment.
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
    // The detector must not run across a placeholder the secret core just
    // emitted: `[REDACTED]@host` reads as an e-mail local part to it, and it
    // would rewrite the marker (measured: `[URL]]@host`). Redact each gap
    // between placeholders on its own and put the markers back verbatim.
    let mut out = String::new();
    for (index, part) in input.split(PLACEHOLDER).enumerate() {
        if index > 0 {
            out.push_str(PLACEHOLDER);
        }
        out.push_str(&pii_engine().redact(part).redacted_text);
    }
    out
}

/// Redact one string at an output seam: the shared core's output rule first
/// (secrets, userinfo, token shapes, terredactal's credential classes), then
/// the PII detector over what is left.
///
/// This is the function every emission seam calls. It is pure and total: it
/// never fails and never needs a credential of its own.
#[must_use]
pub fn redact_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let secrets = conduit_redact::redact_output(input);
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

/// Redact a JSON document (or JSONL) with the shared core's JSON-aware output
/// walk, then the PII detector on every string leaf. Input that is not JSON
/// goes through [`redact_text`] as one string, so nothing is ever dropped.
#[must_use]
pub fn redact_json_text(input: &str) -> String {
    let secrets = conduit_redact::redact_output_json(input);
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
    let secrets = conduit_redact::redact_output_json(input);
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

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SYNTHETIC_TOKEN: &str = "ghp_SYNTHETIC0000000000000000000000000000";
    pub(crate) const SYNTHETIC_URL: &str = "https://user:SYNTHETIC-password-000@example.invalid/repo.git";
    pub(crate) const SYNTHETIC_BEARER: &str = "Bearer SYNTHETIC-bearer-000000000000000000000000";
    /// A bare 40-hex userinfo token: no provider prefix, no entropy worth
    /// speaking of, and the shape the item names.
    pub(crate) const SYNTHETIC_OPAQUE_USERINFO: &str =
        "https://a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2@github.invalid/o/r";
    pub(crate) const SYNTHETIC_EMAIL: &str = "jane.doe@example.com";
    pub(crate) const SYNTHETIC_SSN: &str = "123-45-6789";

    fn assert_scrubbed(original: &str, out: &str) {
        for needle in [
            "SYNTHETIC0000000000000000000000000000",
            "SYNTHETIC-password-000",
            "SYNTHETIC-bearer-000000000000000000000000",
            "a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2",
            SYNTHETIC_EMAIL,
            SYNTHETIC_SSN,
        ] {
            assert!(
                !out.contains(needle),
                "the seam leaked {needle:?}: {out:?} (from {original:?})"
            );
        }
    }

    pub(crate) fn probe() -> String {
        format!(
            "token {SYNTHETIC_TOKEN} url {SYNTHETIC_URL} header {SYNTHETIC_BEARER} \
             opaque {SYNTHETIC_OPAQUE_USERINFO} mail {SYNTHETIC_EMAIL} ssn {SYNTHETIC_SSN}"
        )
    }

    #[test]
    fn the_one_function_redacts_every_synthetic_shape() {
        let input = probe();
        let out = redact_text(&input);
        assert_scrubbed(&input, &out);
        // Mutation control: the raw string carries every shape, so the
        // assertion above is sensitive to the seam being removed.
        assert!(input.contains("a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2"));
    }

    #[test]
    fn json_redaction_keeps_the_structure_and_redacts_the_leaves() {
        let input = format!(
            r#"{{"id":"abc","token":"{SYNTHETIC_TOKEN}","url":"{SYNTHETIC_URL}","header":"{SYNTHETIC_BEARER}","opaque":"{SYNTHETIC_OPAQUE_USERINFO}","mail":"{SYNTHETIC_EMAIL}","ssn":"{SYNTHETIC_SSN}","n":3}}"#
        );
        let out = redact_json_text(&input);
        assert_scrubbed(&input, &out);
        let value: Value = serde_json::from_str(&out).expect("redacted output is still JSON");
        assert_eq!(value["id"], "abc");
        assert_eq!(value["n"], 3);
    }

    #[test]
    fn the_userinfo_rule_is_load_bearing_for_a_low_entropy_password() {
        // No other layer can see this one: hunter2 carries no provider prefix,
        // no checksum and no entropy, and terredactal does not call it a
        // credential. Disabling the userinfo rule leaves it in, so this test
        // goes red; keeping the marker but not the secret also goes red.
        let input = "https://deploy:hunter2@example.invalid/repo.git";
        let out = redact_text(input);
        assert!(!out.contains("hunter2"), "the userinfo secret survived: {out:?}");
        assert!(out.contains("[REDACTED]"), "no marker: {out:?}");
        // The link stays useful at an output seam: host and path survive.
        assert!(out.contains("example.invalid/repo.git"), "{out:?}");
    }

    #[test]
    fn a_github_token_is_reported_by_the_provider_class() {
        // The vendor corpus may also match; the point is that the provider
        // class itself is pinned, so dropping it turns this red.
        let categories = conduit_redact::detect_output_categories(SYNTHETIC_TOKEN);
        assert!(categories.contains(&Category::ProviderToken), "{categories:?}");
    }

    #[test]
    fn an_sbom_fragment_is_redacted_and_its_hashes_survive() {
        // A CycloneDX-shaped fragment: the synthetic shapes sit in a property
        // value while every component hash is a non-secret that must survive.
        let sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let input = format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{{"type":"library","name":"pii-core","version":"0.1.2","purl":"pkg:cargo/pii-core@0.1.2","hashes":[{{"alg":"SHA-256","content":"{sha}"}}],"properties":[{{"name":"caretaker:note","value":"{probe}"}}]}}]}}"#,
            probe = probe()
        );
        let out = redact_json_pretty(&input);
        assert_scrubbed(&input, &out);
        assert!(out.contains(sha), "the SBOM's non-secret hash was touched: {out}");
        assert!(out.contains("pkg:cargo/pii-core@0.1.2"));
    }

    /// 64 real-output shapes that are not secrets. Every one must come back
    /// byte-identical through the full function.
    #[test]
    fn sixty_four_real_output_shapes_pass_untouched() {
        let mut shapes: Vec<String> = Vec::new();
        // lockfile integrity hashes (SRI): real digest widths, so the base64
        // is a digest and not a high-entropy sentence.
        let sri512 =
            "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==";
        let sri256 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
        let sri384 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8w";
        let sris = [sri512, sri256, sri384];
        let labels = ["sha512", "sha256", "sha384"];
        for n in 0..8usize {
            let mut bytes = sris[n % 3].as_bytes().to_vec();
            // Vary one base64 character in the body: same decoded length.
            bytes[8] = b'A' + (n as u8 % 26);
            shapes.push(format!("{}-{}", labels[n % 3], String::from_utf8(bytes).unwrap()));
        }
        // image layer digests, full and truncated
        for i in 0..4 {
            let hex = format!("{:064x}", i * 7919 + 1);
            shapes.push(format!("sha256:{hex}"));
            shapes.push(format!("sha256:{}", &hex[..12]));
        }
        // short git shas
        for i in 0..6 {
            shapes.push(format!("{:07x}", i * 1_234_567 + 9));
            shapes.push(format!("{:012x}", i * 7_654_321 + 3));
        }
        // cargo checksum lines
        for i in 0..4 {
            shapes.push(format!("checksum = \"{:064x}\"", i + 17));
        }
        // UUIDs
        for i in 0..4 {
            shapes.push(format!("550e8400-e29b-41d4-a716-44665544000{i}"));
        }
        // semvers
        for v in [
            "1.2.3",
            "0.1.0-alpha.1",
            "2.0.0+build.5",
            "2026.12.17",
            "v0.17.14",
        ] {
            shapes.push(v.to_string());
        }
        // guest ids
        for v in ["guest-5900", "vmid-5901", "vmid-14400", "tool exec 6210"] {
            shapes.push(v.to_string());
        }
        // base64 digests and a truncated image layer
        for v in [
            "XUFAKrxLKna5cZ2REBfFkg==",
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            "image sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm",
        ] {
            shapes.push(v.to_string());
        }
        // key fingerprints
        for v in [
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
            "MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
        ] {
            shapes.push(v.to_string());
        }
        // timestamps, paths, sizes, platforms, filesystems
        for v in [
            "2026-12-17T08:53:44Z",
            "1765932824",
            "/home/user/Development/atlas/src/lib.rs",
            "12.4 MB",
            "x86_64-unknown-linux-gnu",
            "ext4",
            "W/\"XUFAKrxLKna5cZ2REBfFkg==\"",
            "content-md5: XUFAKrxLKna5cZ2REBfFkg==",
            "pkg:cargo/serde@1.0.230",
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "crc32: 3610a686",
        ] {
            shapes.push(v.to_string());
        }
        // SRI/Go module forms the brief calls out by name
        shapes.push("sha384-YnB0bU5vYmFzZTY0ZGF0YQ".to_string());
        shapes.push("h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_string());
        assert_eq!(shapes.len(), 64, "{shapes:#?}");

        let mut bad = Vec::new();
        for shape in &shapes {
            let out = redact_text(shape);
            if &out != shape {
                bad.push(format!("{shape:?} -> {out:?}"));
            }
        }
        assert!(bad.is_empty(), "{} false positive(s): {bad:#?}", bad.len());
    }
}
