//! The ML-DSA-87 update manifest layer on the updater side (Operately item 785, slice 2).
//!
//! The owner's ruling (`ml-DSA/kem pls`) makes the ML-DSA-87 anchor the owner's signing
//! identity: the Ed25519 key the transport uses is the carrier's, never his. The updater's order
//! is therefore fixed and is the order this module implements:
//!
//! 1. the ML-DSA-87 manifest signature under the **embedded anchor public key** (the owner's);
//! 2. the carrier's Ed25519 signature over the bundle under the **embedded carrier public key**;
//! 3. the version law ([`crate::selfupdate_law`]): guard dissent, then installed ordering;
//! 4. and only then the write.
//!
//! Every refusal in steps 1-3 happens before the writer is touched. The manifest and carrier
//! checks live in `caretaker_bump::publish_seam` (the same code the publishing side runs to read
//! its own artefacts back), so the two sides cannot drift.
//!
//! ## Embedded public halves (build-time inputs, no private half ever here)
//!
//! * `CARETAKER_UPDATE_ANCHOR_PUBKEY` - the item-654 anchor's raw ML-DSA-87 public key, hex.
//!   This is the SAME anchor the policy records use; no new owner key is created for the manifest.
//! * `CARETAKER_CARRIER_UPDATE_PUBKEY` - the seam-owned carrier Ed25519 public key, hex.
//!
//! Both default to inert placeholders (the anchor is absent; the carrier is the Ed25519 identity
//! point), so an unconfigured build refuses and nothing can update.
//!
//! The module compiles under `cfg(any(test, feature = "self-update"))` like the law it extends:
//! a default non-test build contains neither.

use std::path::Path;

use anyhow::{Context, Result};
use caretaker_bump::publish_seam::parse_bundle;
use caretaker_bump::publish_seam::{
    carrier_public_key_from_hex, is_carrier_placeholder, verify_published_update, ManifestRefusal,
    SignedUpdateManifest, ANCHOR_PUBKEY_ENV, BUNDLE_FILE, CARRIER_PUBKEY_ENV, CARRIER_SIGNATURE_FILE,
    MANIFEST_FILE, PLACEHOLDER_CARRIER_PUBKEY_HEX,
};

use crate::selfupdate_law::{apply, BundleWriter, CandidateBundle, GuardVerdict, Refusal, SemVer};

/// The anchor placeholder: no public half compiled in. There is no valid ML-DSA key that must not
/// verify here, because an empty key is refused by length before any signature is tried.
pub const PLACEHOLDER_ANCHOR_PUBKEY_HEX: &str = "";

/// The anchor public half compiled into this binary, hex. It is the item-654 anchor's public
/// half when the release build sets it; the placeholder otherwise.
pub const COMPILED_ANCHOR_PUBKEY_HEX: &str = match option_env!("CARETAKER_UPDATE_ANCHOR_PUBKEY") {
    Some(key) => key,
    None => PLACEHOLDER_ANCHOR_PUBKEY_HEX,
};

/// The carrier public half compiled into this binary, hex (the same key rustpatcher's embed uses,
/// in the manifest layer's encoding).
pub const COMPILED_CARRIER_PUBKEY_HEX: &str = match option_env!("CARETAKER_CARRIER_UPDATE_PUBKEY") {
    Some(key) => key,
    None => PLACEHOLDER_CARRIER_PUBKEY_HEX,
};

/// The embedded ML-DSA-87 anchor, or [`ManifestRefusal::AnchorPlaceholder`] while it is absent.
pub fn embedded_anchor_public_key() -> std::result::Result<Vec<u8>, ManifestRefusal> {
    if COMPILED_ANCHOR_PUBKEY_HEX.trim().is_empty() {
        return Err(ManifestRefusal::AnchorPlaceholder);
    }
    let bytes = hex::decode(COMPILED_ANCHOR_PUBKEY_HEX.trim())
        .map_err(|e| ManifestRefusal::Malformed(format!("{ANCHOR_PUBKEY_ENV} is not hex: {e}")))?;
    if bytes.len() != caretaker_harness_policy::openbao::ML_DSA_87_PUBLIC_KEY_BYTES {
        return Err(ManifestRefusal::Malformed(format!(
            "{ANCHOR_PUBKEY_ENV} is {} bytes, not the {} of ML-DSA-87",
            bytes.len(),
            caretaker_harness_policy::openbao::ML_DSA_87_PUBLIC_KEY_BYTES
        )));
    }
    Ok(bytes)
}

/// The embedded carrier Ed25519 public key, or [`ManifestRefusal::CarrierPlaceholder`].
pub fn embedded_carrier_public_key() -> std::result::Result<Vec<u8>, ManifestRefusal> {
    if is_carrier_placeholder(COMPILED_CARRIER_PUBKEY_HEX) {
        return Err(ManifestRefusal::CarrierPlaceholder);
    }
    carrier_public_key_from_hex(COMPILED_CARRIER_PUBKEY_HEX)
        .map_err(|e| ManifestRefusal::Malformed(format!("{CARRIER_PUBKEY_ENV}: {e}")))
}

/// The three artefacts an updater receives for one release: the anchor-signed manifest, the
/// carrier bundle, and the carrier's signature over it. The artifact member is read back from the
/// bundle (the bundle is what the transport carries), unless a caller overrides it to test a
/// tampered member.
#[derive(Debug, Clone)]
pub struct PublishedCandidate {
    pub signed_manifest: SignedUpdateManifest,
    pub artifact: Vec<u8>,
    pub bundle: Vec<u8>,
    pub carrier_signature: Vec<u8>,
}

impl PublishedCandidate {
    /// Read the artefacts from the release's update-evidence directory.
    pub fn read_dir(dir: &Path) -> Result<Self> {
        let manifest_path = dir.join(MANIFEST_FILE);
        let signed_manifest = SignedUpdateManifest::from_json(
            &std::fs::read(&manifest_path).with_context(|| format!("reading {}", manifest_path.display()))?,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let bundle_path = dir.join(BUNDLE_FILE);
        let bundle =
            std::fs::read(&bundle_path).with_context(|| format!("reading {}", bundle_path.display()))?;
        let signature_path = dir.join(CARRIER_SIGNATURE_FILE);
        let carrier_signature = hex::decode(
            std::fs::read_to_string(&signature_path)
                .with_context(|| format!("reading {}", signature_path.display()))?
                .trim(),
        )
        .with_context(|| format!("{} is not hex", signature_path.display()))?;
        let artifact = parse_bundle(&bundle)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .artifact;
        Ok(Self {
            signed_manifest,
            artifact,
            bundle,
            carrier_signature,
        })
    }
}

/// The law's `CandidateBundle` for a candidate whose bytes the ML-DSA manifest and the carrier
/// signature already bound: the law's own signature slot is the transport's, checked above.
struct ManifestedBundle {
    version: SemVer,
}

impl CandidateBundle for ManifestedBundle {
    fn candidate_version(&self) -> std::result::Result<SemVer, Refusal> {
        Ok(self.version.clone())
    }

    fn verify_signature(&self) -> std::result::Result<(), String> {
        Ok(())
    }
}

/// The updater entry point with the compiled keys: manifest, carrier, then the version law.
pub fn apply_published(
    candidate: &PublishedCandidate,
    installed: SemVer,
    guard: &GuardVerdict,
    writer: &dyn BundleWriter,
) -> Result<SemVer> {
    let anchor = embedded_anchor_public_key().map_err(anyhow::Error::new)?;
    let carrier = embedded_carrier_public_key().map_err(anyhow::Error::new)?;
    apply_published_with_keys(candidate, &anchor, &carrier, installed, guard, writer)
}

/// The same ordering with explicit public keys (a test, or an anchor passed by a deployment).
pub fn apply_published_with_keys(
    candidate: &PublishedCandidate,
    anchor_public_key: &[u8],
    carrier_public_key: &[u8],
    installed: SemVer,
    guard: &GuardVerdict,
    writer: &dyn BundleWriter,
) -> Result<SemVer> {
    // 1 + 2: the owner's ML-DSA manifest first, then the carrier signature, then the artifact.
    let manifest = verify_published_update(
        &candidate.signed_manifest,
        anchor_public_key,
        carrier_public_key,
        &candidate.artifact,
        &candidate.bundle,
        &candidate.carrier_signature,
    )
    .map_err(anyhow::Error::new)?;
    // 3 + 4: the version law, then the write.
    let version = semver_from_manifest(&manifest.version).map_err(anyhow::Error::new)?;
    apply(&ManifestedBundle { version }, installed, guard, writer)
}

/// The manifest's version as the law's [`SemVer`]. It is written by the release cutter from its
/// own `SemVer`, so a component that does not fit is malformed, never clamped.
fn semver_from_manifest(version: &str) -> std::result::Result<SemVer, Refusal> {
    let malformed = || Refusal::MalformedVersion {
        described: version.to_owned(),
    };
    let mut parts = version.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed());
    };
    let parse = |s: &str| s.parse::<i32>().map_err(|_| malformed());
    SemVer::from_components(parse(major)?, parse(minor)?, parse(patch)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_bump::publish_seam::{publish_update, CarrierKey, PublishSeamRequest, CARRIER_KEY_ENV};
    use caretaker_evidence::Signer;
    use std::cell::Cell;

    const ANCHOR_SEED: &str = "0000000000000000000000000000000000000000000000000000000000000007";
    const CARRIER_SEED: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn anchor() -> Signer {
        Signer::from_seed_hex(ANCHOR_SEED).unwrap()
    }

    fn carrier() -> CarrierKey {
        CarrierKey::from_seed_hex(CARRIER_SEED).unwrap()
    }

    fn anchor_public_key() -> Vec<u8> {
        anchor().public_key()
    }

    fn carrier_public_key() -> Vec<u8> {
        hex::decode(carrier().public_key_hex()).unwrap()
    }

    /// Publish a real candidate into a temp dir and read it back the way the updater does.
    fn published(dir: &Path, version: &str) -> PublishedCandidate {
        let artifact = b"the caretakerctl release binary, built at the released head";
        let anchor = anchor();
        let carrier = carrier();
        publish_update(PublishSeamRequest {
            version,
            platform: "linux-x86_64",
            artifact,
            base_artifact: Some(b"the previous release binary"),
            carrier: &carrier,
            anchor: &anchor,
            out_dir: dir,
        })
        .expect("the seam publishes");
        PublishedCandidate::read_dir(dir).expect("the updater reads it back")
    }

    struct SpyWriter {
        writes: Cell<usize>,
    }

    impl SpyWriter {
        fn new() -> Self {
            Self { writes: Cell::new(0) }
        }
    }

    impl BundleWriter for SpyWriter {
        fn write_and_replace(&self, _bundle: &dyn CandidateBundle) -> Result<()> {
            self.writes.set(self.writes.get() + 1);
            Ok(())
        }
    }

    #[test]
    fn the_compiled_key_entry_refuses_while_the_anchor_is_a_placeholder() {
        const ANCHOR_SET: bool = option_env!("CARETAKER_UPDATE_ANCHOR_PUBKEY").is_some();
        if ANCHOR_SET {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let candidate = published(dir.path(), "0.6.1");
        let spy = SpyWriter::new();
        let error = apply_published(&candidate, SemVer::new(0, 6, 0), &GuardVerdict::bless(), &spy)
            .expect_err("no anchor, no update");
        assert_eq!(
            error.downcast_ref::<ManifestRefusal>(),
            Some(&ManifestRefusal::AnchorPlaceholder),
            "{error:#}"
        );
        assert_eq!(spy.writes.get(), 0);
    }

    #[test]
    fn the_manifest_is_verified_before_the_version_law() {
        // Installed 9.0.0 would be a Downgrade if the law ran; the unsigned manifest must be
        // the refusal, proving the manifest comes first.
        let dir = tempfile::tempdir().unwrap();
        let mut candidate = published(dir.path(), "0.6.1");
        candidate.signed_manifest.signature.clear();
        let spy = SpyWriter::new();
        let error = apply_published_with_keys(
            &candidate,
            &anchor_public_key(),
            &carrier_public_key(),
            SemVer::new(9, 0, 0),
            &GuardVerdict::bless(),
            &spy,
        )
        .expect_err("an unsigned manifest is refused");
        assert_eq!(
            error.downcast_ref::<ManifestRefusal>(),
            Some(&ManifestRefusal::Unsigned),
            "{error:#}"
        );
        assert_eq!(spy.writes.get(), 0, "no write before the manifest verifies");
    }

    #[test]
    fn a_tampered_artifact_digest_fails_the_verify() {
        let dir = tempfile::tempdir().unwrap();
        let mut candidate = published(dir.path(), "0.6.1");
        candidate.artifact[0] ^= 1;
        let spy = SpyWriter::new();
        let error = apply_published_with_keys(
            &candidate,
            &anchor_public_key(),
            &carrier_public_key(),
            SemVer::new(0, 6, 0),
            &GuardVerdict::bless(),
            &spy,
        )
        .expect_err("a tampered artifact is refused");
        assert!(
            matches!(
                error.downcast_ref::<ManifestRefusal>(),
                Some(ManifestRefusal::ArtifactDigestMismatch { .. })
            ),
            "{error:#}"
        );
        assert_eq!(spy.writes.get(), 0);
    }

    #[test]
    fn the_carrier_signature_is_checked_before_the_version_law() {
        // A valid ML-DSA manifest, a broken carrier signature, and a version the law would call
        // a Downgrade: the carrier refusal must win.
        let dir = tempfile::tempdir().unwrap();
        let mut candidate = published(dir.path(), "0.6.1");
        candidate.carrier_signature = vec![0u8; 64];
        let spy = SpyWriter::new();
        let error = apply_published_with_keys(
            &candidate,
            &anchor_public_key(),
            &carrier_public_key(),
            SemVer::new(9, 0, 0),
            &GuardVerdict::bless(),
            &spy,
        )
        .expect_err("a bad carrier signature is refused");
        assert!(
            matches!(
                error.downcast_ref::<ManifestRefusal>(),
                Some(ManifestRefusal::BadCarrierSignature(_))
            ),
            "{error:#}"
        );
        assert_eq!(spy.writes.get(), 0);
    }

    #[test]
    fn a_downgrade_after_the_manifest_verifies_is_the_law_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let candidate = published(dir.path(), "0.6.1");
        let spy = SpyWriter::new();
        let error = apply_published_with_keys(
            &candidate,
            &anchor_public_key(),
            &carrier_public_key(),
            SemVer::new(0, 7, 0),
            &GuardVerdict::bless(),
            &spy,
        )
        .expect_err("the law refuses a downgrade");
        assert!(
            matches!(error.downcast_ref::<Refusal>(), Some(Refusal::Downgrade { .. })),
            "{error:#}"
        );
        assert_eq!(spy.writes.get(), 0);
    }

    #[test]
    fn guard_dissent_after_the_manifest_verifies_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let candidate = published(dir.path(), "0.6.1");
        let spy = SpyWriter::new();
        let error = apply_published_with_keys(
            &candidate,
            &anchor_public_key(),
            &carrier_public_key(),
            SemVer::new(0, 6, 0),
            &GuardVerdict::dissent("registry-ahead-of-history"),
            &spy,
        )
        .expect_err("the law refuses a dissented version");
        assert!(
            matches!(
                error.downcast_ref::<Refusal>(),
                Some(Refusal::GuardDissent { .. })
            ),
            "{error:#}"
        );
        assert_eq!(spy.writes.get(), 0);
    }

    #[test]
    fn the_bless_path_writes_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let candidate = published(dir.path(), "0.6.1");
        let spy = SpyWriter::new();
        let blessed = apply_published_with_keys(
            &candidate,
            &anchor_public_key(),
            &carrier_public_key(),
            SemVer::new(0, 6, 0),
            &GuardVerdict::bless(),
            &spy,
        )
        .expect("a verified, strictly newer, guard-blessed update is applied");
        assert_eq!(blessed, SemVer::new(0, 6, 1));
        assert_eq!(spy.writes.get(), 1);
    }

    #[test]
    fn a_wrong_carrier_key_is_refused_before_the_law() {
        let dir = tempfile::tempdir().unwrap();
        let candidate = published(dir.path(), "0.6.1");
        let other = CarrierKey::from_seed_hex(&"22".repeat(32)).unwrap();
        let spy = SpyWriter::new();
        let error = apply_published_with_keys(
            &candidate,
            &anchor_public_key(),
            &hex::decode(other.public_key_hex()).unwrap(),
            SemVer::new(0, 6, 0),
            &GuardVerdict::bless(),
            &spy,
        )
        .expect_err("another carrier key is refused");
        assert!(
            matches!(
                error.downcast_ref::<ManifestRefusal>(),
                Some(ManifestRefusal::CarrierKeyMismatch { .. })
                    | Some(ManifestRefusal::BadCarrierSignature(_))
            ),
            "{error:#}"
        );
        assert_eq!(spy.writes.get(), 0);
    }

    #[test]
    fn the_compiled_keys_are_placeholders_until_the_build_sets_them() {
        const ANCHOR_SET: bool = option_env!("CARETAKER_UPDATE_ANCHOR_PUBKEY").is_some();
        const CARRIER_SET: bool = option_env!("CARETAKER_CARRIER_UPDATE_PUBKEY").is_some();
        assert_eq!(
            embedded_anchor_public_key().is_err(),
            !ANCHOR_SET,
            "{ANCHOR_PUBKEY_ENV}"
        );
        assert_eq!(
            embedded_carrier_public_key().is_err(),
            !CARRIER_SET,
            "{CARRIER_PUBKEY_ENV}"
        );
        // The carrier placeholder is the identity point, and it is what an unset build carries.
        if !CARRIER_SET {
            assert!(is_carrier_placeholder(COMPILED_CARRIER_PUBKEY_HEX));
        }
        // The carrier slot env is the one the publish CLI reads.
        assert_eq!(CARRIER_KEY_ENV, "CARETAKER_UPDATE_CARRIER_KEY_FILE");
    }

    #[test]
    fn a_manifest_version_with_a_component_that_does_not_fit_is_malformed() {
        assert_eq!(semver_from_manifest("0.6.1").unwrap(), SemVer::new(0, 6, 1));
        for bad in ["0.6", "0.6.1.2", "0.6.-1", "0.6.x", ""] {
            assert!(
                matches!(semver_from_manifest(bad), Err(Refusal::MalformedVersion { .. })),
                "{bad:?}"
            );
        }
        assert!(matches!(
            semver_from_manifest("2147483648.0.0"),
            Err(Refusal::MalformedVersion { .. })
        ));
    }
}
