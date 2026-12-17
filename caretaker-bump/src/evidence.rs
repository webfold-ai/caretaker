//! §3.2 authorizer-verdict evidence emission for the bump.
//! Routes through `caretaker-evidence::emit(SignedEvidence)` so the
//! audit-log carries a `VersionBumpEvent` for every release.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use caretaker_evidence::{emit, install_sink, reset_sink, EventSink, JsonlFileSink, Signer};

use crate::crates::CrateReceipt;
use crate::image::ImageDigest;

/// What we put on the wire. `kind = "version_bump"` is a new
/// variant — the auditor's `select(.kind=="version_bump") | .next`
/// query lands on this row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionBumpEvent {
    pub ts: chrono::DateTime<chrono::Utc>,
    pub package: String,
    pub from: String,
    pub to: String,
    pub bump: String,
    pub commits: u32,
    pub principal: String,
    pub runner: String,
    /// Set when the bump proceeded under an explicit `--allow-unverified-registry` override so the
    /// reason is cryptographically signed into the release evidence log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_note: Option<String>,
    /// OCI images pushed for this release, each with its digest. Empty when no image target is
    /// configured; the digest is what makes the published image identifiable later.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<ImageDigest>,
    /// Crates published for this release, each with its version and digest. Empty when no crate
    /// target is configured; the digest is the packaged artefact's sha256.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crates: Vec<CrateReceipt>,
}

impl VersionBumpEvent {
    pub fn new(package: &str, from: &str, to: &str, bump: &str, commits: u32) -> Self {
        Self {
            ts: chrono::Utc::now(),
            package: package.to_owned(),
            from: from.to_owned(),
            to: to.to_owned(),
            bump: bump.to_owned(),
            commits,
            principal: "release-bot".to_owned(),
            runner: std::env::var("CARETAKER_EVIDENCE_RUNNER").unwrap_or_else(|_| "ci".to_owned()),
            registry_note: None,
            images: Vec::new(),
            crates: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_registry_note(mut self, note: Option<String>) -> Self {
        self.registry_note = note;
        self
    }

    #[must_use]
    pub fn with_images(mut self, images: Vec<ImageDigest>) -> Self {
        self.images = images;
        self
    }

    #[must_use]
    pub fn with_crates(mut self, crates: Vec<CrateReceipt>) -> Self {
        self.crates = crates;
        self
    }
}

/// Send the event through the global sink. Caller is responsible
/// for `install_sink` first; we don't auto-install to avoid
/// surprising side effects in tests.
pub fn emit_bump(event: &VersionBumpEvent) -> Result<(), String> {
    emit(&bump_evidence_event(event));
    Ok(())
}

/// The evidence event a bump writes. Exposed so a test can send it through the real
/// [`caretaker_evidence::JsonlFileSink`] instead of hand-writing a line the sink would never produce.
pub fn bump_evidence_event(event: &VersionBumpEvent) -> caretaker_evidence::EvidenceEvent {
    // The evidence crate uses serde_json to round-trip; for version
    // bump we co-opt the `AuthorizerVerdictEvent` schema and
    // override `action = "version_bump"` so the §3.2 query lands
    // cleanly. The schema is documented in docs/COMPLIANCE.md §3.2.
    use caretaker_evidence::AuthorizerVerdictEvent;
    let mut detail = match &event.registry_note {
        Some(note) => format!("from {} to {} ({}); {note}", event.from, event.to, event.bump),
        None => format!("from {} to {} ({})", event.from, event.to, event.bump),
    };
    for image in &event.images {
        detail.push_str(&format!("; image {image}"));
    }
    for krate in &event.crates {
        detail.push_str(&format!("; crate {krate}"));
    }
    let verdict = AuthorizerVerdictEvent::allow(
        &event.principal,
        "version_bump",
        detail,
        "release_published",
        "caretakers-bump",
        &event.runner,
        &event.package,
        &event.to,
    );
    caretaker_evidence::EvidenceEvent::AuthorizerVerdict(verdict)
}

/// Install a file-backed sink for use in tests or for callers
/// that want the bump event on disk.
pub fn install_file_sink(path: impl AsRef<std::path::Path>, signer: Signer) -> Result<()> {
    reset_sink();
    let sink = JsonlFileSink::open(path, signer).context("opening evidence sink")?;
    install_sink(std::sync::Arc::new(sink) as std::sync::Arc<dyn EventSink>);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_event_from_inputs() {
        let e = VersionBumpEvent::new("caretaker-bump", "0.1.0", "0.2.0", "minor", 4);
        assert_eq!(e.from, "0.1.0");
        assert_eq!(e.to, "0.2.0");
        assert_eq!(e.bump, "minor");
        assert_eq!(e.commits, 4);
        assert_eq!(e.principal, "release-bot");
        assert_eq!(e.registry_note, None);
        assert!(e.images.is_empty());
    }
}
