// SPDX-License-Identifier: Apache-2.0
// Lifted from summcr/summ summ-server at 1b1604b943e951e278477294b783d72d5707eec7; see UPSTREAM.md
//! The HTTP layer: the `/v2/` Distribution Spec surface, the spec error model,
//! and the request validation that has to happen before any storage is touched.
//!
//! Everything below the wire is reached through [`seam::Registry`], a single
//! narrow trait. That is deliberate: the spec's sharp edges - the two
//! `Content-Range` grammars, `Docker-Content-Digest`, out-of-order chunk
//! rejection, pagination `Link` headers, the name grammar - are all decided
//! here, above storage, so they can be tested without one. [`backend`] is the
//! real implementation of that trait - `summ-registry` over `summ-meta`, with
//! `summ-storage` holding the bytes - and [`memory`] is a second one, kept
//! because a trait with one implementation is not a seam.
//!
//! Two things the middleware stack deliberately does *not* have, both
//! dictated by what real clients do:
//!
//! - **No compression layer.** A blob's digest is over its plaintext bytes;
//!   any transform of the body breaks it. There is no path on which a
//!   `CompressionLayer` would be safe, so there is none anywhere.
//! - **No rate limiter returning `429`.** containerd retries `429` immediately,
//!   five times, ignoring `Retry-After`, so it amplifies load rather than
//!   shedding it. Throttling, if it is ever needed, belongs at the connection
//!   or accept level.
//!
//! The one thing that *is* a layer is [`auth`], and it is a layer because there
//! is no route it does not apply to - the `/v2/` surface, the discovery API and
//! the UI are one registry behind one credential. It is attached only when
//! authentication is switched on, which by default it is not.

pub mod app;
pub mod auth;
pub mod backend;
pub mod config;
pub mod counters;
pub mod error;
pub mod handlers;
pub mod memory;
pub mod pagination;
pub mod query;
pub mod range;
pub mod reference;
pub mod seam;
pub mod ui;

pub use app::{router, AppState};
pub use auth::AuthPolicy;
pub use config::ServerConfig;
pub use counters::PullCounters;
pub use error::{ApiError, ErrorCode};

/// Redact an annotation map that a registry API response publishes.
///
/// Manifest bodies stay byte-for-byte: a client's digest is a contract over
/// them, and a registry that rewrites a body serves something nobody asked
/// for. The metadata the registry derives from a body (referrers descriptors,
/// manifest info, discovery rows) is an emission, and it passes the shared
/// secret-redaction core like every other emission seam.
#[must_use]
pub fn redact_annotations(
    annotations: std::collections::BTreeMap<String, String>,
) -> std::collections::BTreeMap<String, String> {
    annotations
        .into_iter()
        .map(|(key, value)| {
            (
                caretaker_redact::redact_text(&key),
                caretaker_redact::redact_text(&value),
            )
        })
        .collect()
}

#[cfg(test)]
mod redaction_tests {
    use super::redact_annotations;
    use std::collections::BTreeMap;

    #[test]
    fn a_published_annotation_map_carries_no_synthetic_secret() {
        // Mutation control: the raw map carries the shapes, so removing the
        // redaction turns this test red.
        let mut raw = BTreeMap::new();
        raw.insert(
            "org.opencontainers.image.revision".to_owned(),
            "ghp_SYNTHETIC0000000000000000000000000000".to_owned(),
        );
        raw.insert(
            "org.example.source".to_owned(),
            "https://user:SYNTHETIC-password-000@example.invalid/repo.git".to_owned(),
        );
        raw.insert(
            "org.example.auth".to_owned(),
            "Bearer SYNTHETIC-bearer-000000000000000000000000".to_owned(),
        );
        raw.insert(
            "org.example.opaque".to_owned(),
            "https://a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2@github.invalid/o/r".to_owned(),
        );
        raw.insert(
            "org.example.mail".to_owned(),
            "jane.doe@example.com".to_owned(),
        );
        raw.insert("org.example.ssn".to_owned(), "123-45-6789".to_owned());
        let raw_json = serde_json::to_string(&raw).unwrap();
        assert!(raw_json.contains("SYNTHETIC0000000000000000000000000000"));
        assert!(raw_json.contains("jane.doe@example.com"));
        assert!(raw_json.contains("123-45-6789"));

        let out = serde_json::to_string(&redact_annotations(raw)).unwrap();
        for needle in [
            "SYNTHETIC0000000000000000000000000000",
            "SYNTHETIC-password-000",
            "SYNTHETIC-bearer-000000000000000000000000",
            "a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2",
            "jane.doe@example.com",
            "123-45-6789",
        ] {
            assert!(
                !out.contains(needle),
                "the registry payload leaked {needle:?}: {out}"
            );
        }
        assert!(
            out.contains(caretaker_redact::PLACEHOLDER),
            "no marker: {out}"
        );
        // The key survives; the value is what is scrubbed.
        assert!(out.contains("org.opencontainers.image.revision"));
    }
}
