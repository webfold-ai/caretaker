//! The version law for the `caretakerctl self-update` path (Operately item 785, slice 1).
//!
//! The law restated: the updater applies only owner-signed releases at versions the registry
//! guard would bless — a downgrade, an unsigned bundle, a version below the installed one, and a
//! guard-dissented version are each refused, and every check runs **before any write**.
//!
//! This module is deliberately free of the rustpatcher dependency: it compiles and tests in the
//! default build (it is compiled under `cfg(any(test, feature = "self-update"))`, so the default
//! non-test binary is byte-identical to the build before this slice). The rustpatcher glue that
//! wires it to the real updater lives in `selfupdate.rs` under `cfg(feature = "self-update")`;
//! its build is upstream-blocked — see `.item-785/design-record.md`, "Resolution boundary".
//!
//! The signature-law test double below reproduces rustpatcher 0.2.2's `Patch::verify`
//! construction exactly (`sha512(version || sha512(data)[..32] || size)`, ed25519
//! `verify_strict` against the compiled owner key, plus data-hash and size equality) so the
//! wrong-key / unsigned / tampered refusals are tested against real signatures on the stable
//! ed25519-dalek 2.x stack, independent of the blocked pre-release stack.

use anyhow::{Context, Result};
use std::fmt;
/// A released version on the update path. Ordering is tuple order, which agrees with
/// rustpatcher 0.2.1's weighted-sum ordering on the realistic release domain (components far
/// below the `i32::MAX` weight boundary; the crate's one divergence there — `(0, MAX, MAX)` vs
/// `(1, 0, 0)` — is pinned by test); negative components (the crate's `Version` is three
/// `i32`s) are refused as malformed before any comparison.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: i32,
    pub minor: i32,
    pub patch: i32,
}

impl SemVer {
    pub fn new(major: i32, minor: i32, patch: i32) -> Self {
        Self { major, minor, patch }
    }

    /// The glue's conversion from rustpatcher's `Version` components. Negative components are a
    /// malformed version, refused before any ordering is applied.
    pub fn from_components(major: i32, minor: i32, patch: i32) -> std::result::Result<Self, Refusal> {
        if major < 0 || minor < 0 || patch < 0 {
            return Err(Refusal::MalformedVersion {
                described: format!("{major}.{minor}.{patch}"),
            });
        }
        Ok(Self::new(major, minor, patch))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// The committed placeholder owner key: the z-base-32 encoding of the ed25519 identity point
/// (compressed Edwards y = 1, sign bit clear). It decodes to a valid verifying key, but **no
/// signature ever verifies against it** — `verify_strict` refuses small-order public keys — and no
/// private half of it exists anywhere. It is not a key: it is the slot the owner's real public
/// half lands in, and it is refused at runtime while it is in place.
pub const PLACEHOLDER_OWNER_PUB_KEY: &str = "yryyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy";

/// The build-time input: the owner's z-base-32 public half, set on the release build with
/// `CARETAKER_OWNER_UPDATE_PUBKEY=<z32> cargo build --release --features self-update`. Unset or
/// still the placeholder, the verb refuses before `spawn` (nothing can update).
pub const COMPILED_OWNER_PUB_KEY: &str = match option_env!("CARETAKER_OWNER_UPDATE_PUBKEY") {
    Some(key) => key,
    None => PLACEHOLDER_OWNER_PUB_KEY,
};

/// True when the given key string is the committed placeholder.
pub fn is_placeholder(key: &str) -> bool {
    key == PLACEHOLDER_OWNER_PUB_KEY
}

/// The registry guard's verdict on a candidate version (caretaker's 530 law: published versions
/// come only from `caretakers-bump apply`, fail-closed; `docs/RELEASE.md`). The updater consults
/// this verdict before any write.
#[derive(Debug, Clone)]
pub struct GuardVerdict {
    /// The guard blesses this candidate.
    pub blessed: bool,
    /// When the guard does not bless: the typed reason (e.g. `registry-ahead-of-history`).
    pub dissent_reason: Option<String>,
}

impl GuardVerdict {
    /// The guard blesses the candidate.
    pub fn bless() -> Self {
        Self {
            blessed: true,
            dissent_reason: None,
        }
    }

    /// The guard dissents, naming why. A dissented version is refused whatever its position.
    pub fn dissent(reason: impl Into<String>) -> Self {
        Self {
            blessed: false,
            dissent_reason: Some(reason.into()),
        }
    }
}

/// A bundle offered to the updater. The glue implements this for rustpatcher's `Patch`; the tests
/// implement it with real ed25519 signatures built per the crate's own construction.
pub trait CandidateBundle {
    /// The version the bundle advertises; a malformed one refuses before any ordering.
    fn candidate_version(&self) -> std::result::Result<SemVer, Refusal>;

    /// The signature law, checked first: verify the bundle against the compiled owner key. The
    /// returned string is the verifier's own reason (unsigned, wrong key, malformed, tampered).
    fn verify_signature(&self) -> std::result::Result<(), String>;
}

/// The write seam: the ONLY place the law allows a write. Slice 1 defines and tests it; the live
/// write (a staged bundle + self-replace) joins when the write path is ours — the automatic
/// path's write is inside rustpatcher 0.2.2, whose pre-write checks are the signature and the
/// strict-newer filter, and whose guard-dissent re-check awaits an upstream pre-write hook (see
/// the design record, (c)).
pub trait BundleWriter {
    /// Write the verified bundle to a staging location and replace the running binary.
    fn write_and_replace(&self, bundle: &dyn CandidateBundle) -> Result<()>;
}

/// A typed refusal on the self-update path. Every variant is decided **before any write**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The bundle's signature does not verify against the compiled owner key (unsigned, wrong
    /// key, malformed, or tampered content).
    Signature(String),
    /// The bundle's advertised version is not a sane release version.
    MalformedVersion { described: String },
    /// The candidate is older than the installed version.
    Downgrade { candidate: SemVer, installed: SemVer },
    /// The candidate equals the installed version.
    EqualVersion { candidate: SemVer },
    /// The registry guard would not bless this version.
    GuardDissent {
        candidate: SemVer,
        reason: Option<String>,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(why) => write!(
                f,
                "self-update refused: the bundle's signature does not verify against the \
                 compiled owner key (unsigned, wrong key, malformed or tampered): {why}"
            ),
            Self::MalformedVersion { described } => write!(
                f,
                "self-update refused: the bundle's advertised version is malformed ({described})"
            ),
            Self::Downgrade { candidate, installed } => write!(
                f,
                "self-update refused: {candidate} is below the installed {installed} (downgrade)"
            ),
            Self::EqualVersion { candidate } => {
                write!(f, "self-update refused: {candidate} equals the installed version")
            }
            Self::GuardDissent { candidate, reason } => match reason {
                Some(why) => write!(
                    f,
                    "self-update refused: the registry guard dissents for {candidate} ({why})"
                ),
                None => write!(
                    f,
                    "self-update refused: the registry guard dissents for {candidate}"
                ),
            },
        }
    }
}

impl std::error::Error for Refusal {}

/// The version-law judgment. Order is part of the law: guard dissent first (a dissented version is
/// refused whatever its position), then the installed-version ordering. A strictly newer,
/// guard-blessed candidate is blessed.
pub fn judge(
    candidate: SemVer,
    installed: SemVer,
    guard: &GuardVerdict,
) -> std::result::Result<SemVer, Refusal> {
    if !guard.blessed {
        return Err(Refusal::GuardDissent {
            candidate,
            reason: guard.dissent_reason.clone(),
        });
    }
    if candidate < installed {
        return Err(Refusal::Downgrade { candidate, installed });
    }
    if candidate == installed {
        return Err(Refusal::EqualVersion { candidate });
    }
    Ok(candidate)
}

/// The full apply path: signature law first (the bundle's own verification against the compiled
/// owner key), then the version law (guard dissent, then installed ordering), then — and only
/// then — the write. Every refusal returns before the writer is touched.
pub fn apply(
    bundle: &dyn CandidateBundle,
    installed: SemVer,
    guard: &GuardVerdict,
    writer: &dyn BundleWriter,
) -> Result<SemVer> {
    // 1. signature law: the bundle's verification against the compiled owner key.
    bundle
        .verify_signature()
        .map_err(Refusal::Signature)
        .map_err(anyhow::Error::new)?;
    // 2. version law: malformed advertised version, guard dissent, installed ordering.
    let candidate = bundle.candidate_version().map_err(anyhow::Error::new)?;
    let blessed = judge(candidate, installed, guard).map_err(anyhow::Error::new)?;
    // 3. and only then the write.
    writer
        .write_and_replace(bundle)
        .context("self-update: the write failed after every check passed")?;
    Ok(blessed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustpatcher_0_2_1_vendored;
    use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
    use sha2::Digest;
    use std::cmp::Ordering;

    // ---- the signature-law double runs the VENDORED verify path --------------------
    //
    // rustpatcher 0.2.1 cannot compile in this workspace (the pre-release dalek stack; design
    // record, "Resolution boundary"), so its real verify code is vendored byte-identically into
    // `rustpatcher_0_2_1_vendored.rs` (checksum-pinned by the test below) and the bundles below
    // carry a REAL embed region: `verify_signature` cuts it with the vendored
    // `cut_embed_section`, hashes the cut body, and verifies with the vendored verify body - the
    // same statements the feature's build compiles against 3.0.0-pre.1. The sign side (what
    // stamped the region) stays test-side: it belongs to the publish seam, not to the law.

    struct TestBundle {
        version: SemVer,
        data: Vec<u8>,
        size: u64,
        hash: [u8; 32],
        signature: ed25519_dalek::Signature,
        owner: VerifyingKey,
    }

    impl TestBundle {
        /// Build a bundle shaped like a signed release binary: body + embed region + body,
        /// where the region is the real 176-byte layout built from the vendored constants.
        /// The signature is constructed exactly as `Patch::sign` builds it - over the cut body
        /// (`version || sha512(cut)[..32] || size`). `sign_over_correct_message = false` signs
        /// something else (the unsigned/malformed family); `tamper_body` flips a body byte
        /// after signing.
        fn build(
            version: SemVer,
            owner: &SigningKey,
            signer: &SigningKey,
            sign_over_correct_message: bool,
            tamper_body: Option<usize>,
        ) -> Self {
            let cut_body = {
                let mut b = Vec::new();
                b.extend_from_slice(PREFIX);
                b.extend_from_slice(SUFFIX);
                b
            };
            let mut hasher = sha2::Sha512::new();
            hasher.update(&cut_body);
            let data_hash: [u8; 32] = hasher.finalize()[..32].try_into().expect("32-byte truncation");

            let version_str =
                rustpatcher_0_2_1_vendored::Version(version.major, version.minor, version.patch).to_string();

            let mut sign_hasher = sha2::Sha512::new();
            sign_hasher.update(&version_str);
            sign_hasher.update(data_hash);
            sign_hasher.update((cut_body.len() as u64).to_le_bytes());
            let sign_hash = sign_hasher.finalize();

            let signature = if sign_over_correct_message {
                signer.sign(&sign_hash)
            } else {
                signer.sign(b"not the sign hash this bundle would carry")
            };

            let region = embed_region(
                data_hash,
                cut_body.len() as u64,
                signature.to_bytes(),
                &version_str,
            );
            let mut data = Vec::new();
            data.extend_from_slice(PREFIX);
            data.extend_from_slice(&region);
            data.extend_from_slice(SUFFIX);
            if let Some(at) = tamper_body {
                data[at] = data[at].wrapping_add(1);
            }

            Self {
                version,
                size: cut_body.len() as u64,
                data,
                hash: data_hash,
                signature,
                owner: owner.verifying_key(),
            }
        }
    }

    impl CandidateBundle for TestBundle {
        fn candidate_version(&self) -> std::result::Result<SemVer, Refusal> {
            Ok(self.version.clone())
        }

        /// The REAL vendored verify path: cut the embed region, hash the cut body, rebuild the
        /// sign hash, `verify_strict` against the owner key, hash and size equality - the same
        /// statements rustpatcher's `Patch::verify` runs.
        fn verify_signature(&self) -> std::result::Result<(), String> {
            let patch = rustpatcher_0_2_1_vendored::Patch {
                info: rustpatcher_0_2_1_vendored::PatchInfo {
                    version: rustpatcher_0_2_1_vendored::Version(
                        self.version.major,
                        self.version.minor,
                        self.version.patch,
                    ),
                    size: self.size,
                    hash: self.hash,
                    signature: self.signature,
                },
                data: self.data.clone(),
            };
            patch.verify_with_owner(&self.owner).map_err(|e| e.to_string())
        }
    }

    struct SpyWriter {
        writes: std::cell::Cell<usize>,
    }

    impl SpyWriter {
        fn new() -> Self {
            Self {
                writes: std::cell::Cell::new(0),
            }
        }
    }

    impl BundleWriter for SpyWriter {
        fn write_and_replace(&self, _bundle: &dyn CandidateBundle) -> Result<()> {
            self.writes.set(self.writes.get() + 1);
            Ok(())
        }
    }

    const PREFIX: &[u8] = b"caretaker item-785 synthetic release body: ";
    const SUFFIX: &[u8] = b" :end of the signed body";

    /// The embed region a signed release binary carries: bounds + hash + size + signature +
    /// version field + bounds, built from the vendored constants and cut back out by the
    /// vendored `cut_embed_section` inside `verify_with_owner`.
    fn embed_region(hash: [u8; 32], size: u64, sig: [u8; 64], version: &str) -> Vec<u8> {
        assert!(version.len() <= 16, "version must fit the 16-byte field");
        let mut region = Vec::with_capacity(rustpatcher_0_2_1_vendored::EMBED_REGION_LEN);
        region.extend_from_slice(rustpatcher_0_2_1_vendored::EMBED_BOUNDS);
        region.extend_from_slice(&hash);
        region.extend_from_slice(&size.to_le_bytes());
        region.extend_from_slice(&sig);
        let mut vfield = [0u8; 16];
        vfield[..version.len()].copy_from_slice(version.as_bytes());
        region.extend_from_slice(&vfield);
        region.extend_from_slice(rustpatcher_0_2_1_vendored::EMBED_BOUNDS);
        assert_eq!(region.len(), rustpatcher_0_2_1_vendored::EMBED_REGION_LEN);
        region
    }

    // ---- the placeholder ------------------------------------------------------------

    #[test]
    fn placeholder_is_the_identity_point_and_is_inert() {
        let bytes = z32::decode(PLACEHOLDER_OWNER_PUB_KEY.as_bytes()).expect("z32 decode");
        let mut identity = vec![1u8];
        identity.resize(32, 0u8);
        assert_eq!(bytes, identity, "the placeholder is the ed25519 identity point");

        let vk = VerifyingKey::from_bytes(identity.as_slice().try_into().expect("32-byte key"))
            .expect("the placeholder decodes to a valid verifying key");
        let probe = b"caretaker placeholder inertness probe";
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let sig = sk.sign(probe);
        assert!(
            vk.verify(probe, &sig).is_err(),
            "no signature verifies against the identity point"
        );
        assert!(
            vk.verify_strict(probe, &sig).is_err(),
            "verify_strict refuses the small-order key outright"
        );
    }

    #[test]
    fn the_placeholder_gate_separates_placeholder_from_any_other_key() {
        assert!(is_placeholder(PLACEHOLDER_OWNER_PUB_KEY));
        assert!(!is_placeholder("not-even-z32-sentinel"));
        assert!(!is_placeholder(
            "axegnqus3miex47g1kxf1j7j8spczbc57go7jgpeixq8nxjfz7gy"
        ));
    }

    #[test]
    fn the_compiled_key_is_the_placeholder_exactly_while_the_env_is_unset() {
        const ENV_SET: bool = option_env!("CARETAKER_OWNER_UPDATE_PUBKEY").is_some();
        assert_eq!(
            is_placeholder(COMPILED_OWNER_PUB_KEY),
            !ENV_SET,
            "with the env unset the build compiles the placeholder; with it set the owner's key"
        );
    }

    // ---- signature law (real signatures, real verification) --------------------------

    #[test]
    fn wrong_public_key_refused_before_any_write() {
        // Signed correctly, by a key that is not the owner's, verified against the owner key.
        let owner = SigningKey::from_bytes(&[42u8; 32]);
        let other = SigningKey::from_bytes(&[11u8; 32]);
        let bundle = TestBundle::build(SemVer::new(0, 6, 1), &owner, &other, true, None);
        let spy = SpyWriter::new();
        let err = apply(&bundle, SemVer::new(0, 6, 0), &GuardVerdict::bless(), &spy)
            .expect_err("a non-owner signature is refused");
        assert!(
            matches!(err.downcast_ref::<Refusal>(), Some(Refusal::Signature(_))),
            "wrong key is a Signature refusal, got: {err:#}"
        );
        assert_eq!(spy.writes.get(), 0, "no write on a signature refusal");
    }

    #[test]
    fn unsigned_and_tampered_bundles_refused_before_any_write() {
        let owner = SigningKey::from_bytes(&[42u8; 32]);
        let signer = SigningKey::from_bytes(&[12u8; 32]);
        let spy = SpyWriter::new();

        // A valid signature over the wrong message: the bundle carries no signature for itself.
        let unsigned = TestBundle::build(SemVer::new(0, 6, 1), &owner, &signer, false, None);
        let err = apply(&unsigned, SemVer::new(0, 6, 0), &GuardVerdict::bless(), &spy)
            .expect_err("unsigned refused");
        assert!(matches!(
            err.downcast_ref::<Refusal>(),
            Some(Refusal::Signature(_))
        ));
        assert_eq!(spy.writes.get(), 0);

        // A body byte flipped after signing: the hash no longer matches the content.
        let tampered = TestBundle::build(SemVer::new(0, 6, 1), &owner, &owner, true, Some(3));
        let err = apply(&tampered, SemVer::new(0, 6, 0), &GuardVerdict::bless(), &spy)
            .expect_err("tampered refused");
        assert!(matches!(
            err.downcast_ref::<Refusal>(),
            Some(Refusal::Signature(_))
        ));
        assert_eq!(spy.writes.get(), 0, "still no write");
    }

    // ---- version law ----------------------------------------------------------------

    #[test]
    fn downgrade_refused() {
        let refusal = judge(SemVer::new(0, 5, 9), SemVer::new(0, 6, 0), &GuardVerdict::bless())
            .expect_err("a downgrade is refused");
        assert_eq!(
            refusal,
            Refusal::Downgrade {
                candidate: SemVer::new(0, 5, 9),
                installed: SemVer::new(0, 6, 0),
            }
        );
    }

    #[test]
    fn equal_version_refused() {
        let refusal = judge(SemVer::new(0, 6, 0), SemVer::new(0, 6, 0), &GuardVerdict::bless())
            .expect_err("the installed version itself is refused");
        assert_eq!(
            refusal,
            Refusal::EqualVersion {
                candidate: SemVer::new(0, 6, 0),
            }
        );
    }

    #[test]
    fn guard_dissent_refused_and_wins_over_a_downgrade() {
        let guard = GuardVerdict::dissent("registry-ahead-of-history");
        let refusal =
            judge(SemVer::new(0, 6, 1), SemVer::new(0, 6, 0), &guard).expect_err("guard dissent is refused");
        assert_eq!(
            refusal,
            Refusal::GuardDissent {
                candidate: SemVer::new(0, 6, 1),
                reason: Some("registry-ahead-of-history".to_string()),
            }
        );
        // The check order is part of the law: a dissented version is refused as dissent
        // whatever its position.
        let refusal = judge(SemVer::new(0, 5, 0), SemVer::new(0, 6, 0), &guard)
            .expect_err("dissent wins over a downgrade");
        assert!(matches!(refusal, Refusal::GuardDissent { .. }));
    }

    // ---- refuse-before-write ordering -------------------------------------------------

    #[test]
    fn the_bless_path_writes_exactly_once() {
        // A real owner-signed bundle: the double signs with the OWNER key over the correct
        // message, so the signature law passes for real and the law reaches the writer.
        let owner = SigningKey::from_bytes(&[42u8; 32]);
        let bundle = TestBundle::build(SemVer::new(0, 6, 1), &owner, &owner, true, None);
        let spy = SpyWriter::new();
        let blessed = apply(&bundle, SemVer::new(0, 6, 0), &GuardVerdict::bless(), &spy)
            .expect("a strictly newer, guard-blessed, owner-signed bundle is blessed");
        assert_eq!(blessed, SemVer::new(0, 6, 1));
        assert_eq!(spy.writes.get(), 1, "the write happens exactly once");
    }

    #[test]
    fn every_refusal_returns_before_the_writer() {
        let owner = SigningKey::from_bytes(&[42u8; 32]);
        let spy = SpyWriter::new();

        // Downgrade: owner-signed, guard-blessed, but below the installed version.
        let older = TestBundle::build(SemVer::new(0, 5, 9), &owner, &owner, true, None);
        let err = apply(&older, SemVer::new(0, 6, 0), &GuardVerdict::bless(), &spy)
            .expect_err("downgrade refused before any write");
        assert!(matches!(
            err.downcast_ref::<Refusal>(),
            Some(Refusal::Downgrade { .. })
        ));

        // Guard dissent: owner-signed, strictly newer, but not blessed.
        let newer = TestBundle::build(SemVer::new(0, 6, 1), &owner, &owner, true, None);
        let err = apply(
            &newer,
            SemVer::new(0, 6, 0),
            &GuardVerdict::dissent("registry-tag-history-never-earned"),
            &spy,
        )
        .expect_err("guard dissent refused before any write");
        assert!(matches!(
            err.downcast_ref::<Refusal>(),
            Some(Refusal::GuardDissent { .. })
        ));

        // And the signature law refuses first, before the version law is even consulted.
        let other = SigningKey::from_bytes(&[11u8; 32]);
        let wrongkey = TestBundle::build(SemVer::new(0, 6, 1), &owner, &other, true, None);
        let err = apply(&wrongkey, SemVer::new(0, 6, 0), &GuardVerdict::bless(), &spy)
            .expect_err("the signature law refuses first");
        assert!(matches!(
            err.downcast_ref::<Refusal>(),
            Some(Refusal::Signature(_))
        ));
        assert_eq!(spy.writes.get(), 0, "no write on any refusal path");
    }

    #[test]
    fn version_ordering_agrees_with_the_vendored_cmp() {
        // The law's tuple order against rustpatcher 0.2.1's real weighted-sum `Ord::cmp`
        // (vendored byte-identically into the fixture). Agreement holds on the realistic
        // release domain - components far below the i32::MAX weight boundary - and the law
        // refuses negatives before any comparison.
        let triples = [
            (0, 0, 0),
            (0, 0, 1),
            (0, 1, 0),
            (1, 0, 0),
            (1, 0, 1),
            (0, 5, 9),
            (0, 6, 0),
            (0, 6, 1),
            (0, 9, 99),
            (0, 10, 0),
            (0, 999_999, 999_999),
            (1, 999_999, 0),
        ];
        for a in triples {
            for b in triples {
                let sa = SemVer::from_components(a.0, a.1, a.2).expect("non-negative");
                let sb = SemVer::from_components(b.0, b.1, b.2).expect("non-negative");
                let va = rustpatcher_0_2_1_vendored::Version(a.0, a.1, a.2);
                let vb = rustpatcher_0_2_1_vendored::Version(b.0, b.1, b.2);
                assert_eq!(
                    sa.cmp(&sb),
                    va.cmp(&vb),
                    "tuple order disagrees with the vendored weighted-sum cmp for {a:?} vs {b:?}"
                );
            }
        }
        // The one divergence, pinned rather than hidden: at the weight boundary the crate's
        // weighted sum ranks (0, MAX, MAX) ABOVE (1, 0, 0), where tuple order does not. No real
        // release carries an i32::MAX minor or patch, and the glue refuses malformed versions
        // before any comparison, but the disagreement is a fact about the crate's ordering and
        // is recorded here so a re-vendor re-derives it.
        let sa = SemVer::from_components(0, i32::MAX, i32::MAX).expect("non-negative");
        let sb = SemVer::from_components(1, 0, 0).expect("non-negative");
        assert_eq!(sa.cmp(&sb), Ordering::Less);
        assert_eq!(
            rustpatcher_0_2_1_vendored::Version(0, i32::MAX, i32::MAX)
                .cmp(&rustpatcher_0_2_1_vendored::Version(1, 0, 0)),
            Ordering::Greater
        );
    }

    /// The fixture file IS the dependency's real code; its sha256 is recorded here so any edit
    /// is a deliberate re-vendor against a new tarball, never a silent drift.
    const VENDORED_FIXTURE_SHA256: &str = "a0d4ee168ffa6627525675936ec351048a63e8b1c27253092cba0668588a0233";

    #[test]
    fn the_vendored_verify_path_is_pinned_by_checksum() {
        let digest = sha2::Sha256::digest(include_str!("rustpatcher_0_2_1_vendored.rs").as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex, VENDORED_FIXTURE_SHA256,
            "the vendored verify fixture changed - re-vendor deliberately from the rustpatcher\
             0.2.1 tarball and update the recorded hash"
        );
    }

    #[test]
    fn negative_components_are_a_malformed_version() {
        let refusal = SemVer::from_components(-1, 0, 0).expect_err("negative major refused");
        assert_eq!(
            refusal,
            Refusal::MalformedVersion {
                described: "-1.0.0".to_string(),
            }
        );
        assert!(matches!(
            SemVer::from_components(0, -2, 0),
            Err(Refusal::MalformedVersion { .. })
        ));
        assert_eq!(
            SemVer::from_components(0, 6, 1).expect("non-negative components pass"),
            SemVer::new(0, 6, 1)
        );
    }
}
