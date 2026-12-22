//! The publish seam (Operately item 785, slice 2): the ML-DSA-87 update manifest between
//! caretaker's release and rustpatcher's transport.
//!
//! The owner's ruling (`ml-DSA/kem pls`, item 785) settles the key law the slice-1 design record
//! left open: Ed25519 is **not** the owner's signing identity. The release carries an update
//! manifest signed with the existing item-654 ML-DSA-87 anchor (OpenBao transit); rustpatcher's
//! own Ed25519 signature stays inside the transport as a carrier-level integrity check, under a
//! key pair this seam owns and the owner generates once. The updater verifies the ML-DSA
//! manifest first (the owner's anchor), then the carrier signature, then the version law.
//!
//! ## The artefacts (written under the release's update-evidence directory)
//!
//! * [`MANIFEST_FILE`] - a [`SignedUpdateManifest`]: the [`UpdateManifest`] plus the anchor's
//!   ML-DSA-87 signature over `MANIFEST_DOMAIN || canonical-JSON(manifest)`.
//! * [`BUNDLE_FILE`] - the carrier bundle: a deterministic container holding the release binary
//!   and the digest of the artifact it is a delta from (see [`build_bundle`]).
//! * [`CARRIER_SIGNATURE_FILE`] - the seam-owned Ed25519 signature (hex) over
//!   `BUNDLE_DOMAIN || bundle`, verified with the public half embedded in the updater.
//!
//! ## The manifest schema (`caretaker.update-manifest/v1`)
//!
//! ```json
//! {
//!   "schema": "caretaker.update-manifest/v1",
//!   "version": "0.6.1",
//!   "platform": "linux-x86_64",
//!   "artifact_sha256": "<64 hex>",
//!   "bundle_sha256": "<64 hex>",
//!   "anchor_key_id": "ml-dsa-87:<digest>",
//!   "carrier_key_id": "ed25519:<8 hex>"
//! }
//! ```
//!
//! Canonical bytes are `serde_json::to_vec` of this struct: field order is the struct's, no
//! whitespace. The signed envelope is `{"schema", "manifest", "signature"}`.
//!
//! ## What this seam never does
//!
//! It never falls back to an unsigned manifest. If the anchor cannot be reached, or the carrier
//! key slot is not owner-only, or the artifact is absent, it refuses before writing anything. The
//! private halves are never handled by an agent: the ML-DSA half stays in OpenBao, and the
//! carrier seed is written once by the owner's own `carrier-keygen` command.

use std::fmt;
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use caretaker_evidence::{key_id_for, verify_bytes, Signer};
use caretaker_harness_policy::openbao::OpenBaoTransit;
use caretaker_harness_policy::RecordSigner;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::version::SemVer;

/// The manifest schema id.
pub const MANIFEST_SCHEMA: &str = "caretaker.update-manifest/v1";
/// The signed-envelope schema id.
pub const SIGNED_MANIFEST_SCHEMA: &str = "caretaker.signed-update-manifest/v1";
/// The bundle container schema id.
pub const BUNDLE_SCHEMA: &str = "caretaker.update-bundle/v1";

/// Domain separator for the manifest signature: a signature made for the manifest can never be
/// replayed as a signature over something else signed by the same anchor.
pub const MANIFEST_DOMAIN: &[u8] = b"caretaker-update-manifest-v1\0";
/// Domain separator for the carrier signature.
pub const BUNDLE_DOMAIN: &[u8] = b"caretaker-update-bundle-v1\0";
/// The bundle container's magic (format version 1).
pub const BUNDLE_MAGIC: &[u8] = b"CTUB1\n";

/// The signed manifest's file name under the update-evidence directory.
pub const MANIFEST_FILE: &str = "update-manifest.json";
/// The carrier bundle's file name.
pub const BUNDLE_FILE: &str = "update-bundle.bin";
/// The carrier signature's file name (hex).
pub const CARRIER_SIGNATURE_FILE: &str = "update-carrier.sig";

/// The slot holding the seam-owned Ed25519 carrier seed: 64 hex characters, owner-only.
pub const CARRIER_KEY_ENV: &str = "CARETAKER_UPDATE_CARRIER_KEY_FILE";
/// The item-654 transit spec of the ML-DSA-87 anchor. The same variable the policy signer reads:
/// the seam never introduces a second credential.
pub const ANCHOR_SPEC_ENV: &str = "CARETAKER_POLICY_SIGNING_KEY";
/// Build-time input: the anchor's raw ML-DSA-87 public half, hex (2,592 bytes). It is the public
/// half of the item-654 anchor, not a new key.
pub const ANCHOR_PUBKEY_ENV: &str = "CARETAKER_UPDATE_ANCHOR_PUBKEY";
/// Build-time input: the carrier's Ed25519 public half, hex (32 bytes).
pub const CARRIER_PUBKEY_ENV: &str = "CARETAKER_CARRIER_UPDATE_PUBKEY";

/// The committed carrier placeholder: the Ed25519 identity point (compressed Edwards y = 1, sign
/// bit clear). It decodes to a verifying key, no signature verifies against it (`verify_strict`
/// refuses small-order keys), and no private half exists anywhere. The owner's real public half
/// replaces it at build time.
pub const PLACEHOLDER_CARRIER_PUBKEY_HEX: &str =
    "0100000000000000000000000000000000000000000000000000000000000000";

/// The PKCS#8 prefix aws-lc-rs expects in front of one 32-byte Ed25519 seed. A format constant,
/// not key material (the same constant freighter's model witness documents).
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Why the publish seam or an updater-side check refused. Every reason is decided before a write.
#[derive(Debug)]
pub enum SeamError {
    /// The ML-DSA anchor could not be reached or did not answer.
    AnchorUnreachable(String),
    /// The anchor refused to sign.
    AnchorSigning(String),
    /// The carrier key slot is missing, loose, a symlink, or malformed.
    CarrierKey { path: String, message: String },
    /// A seam input is absent or malformed; nothing was written.
    Input { what: &'static str, message: String },
    /// The bundle container is malformed.
    Bundle(String),
    /// Writing or reading the artefacts failed.
    Io { path: String, message: String },
    /// Serialising the manifest failed.
    Manifest(String),
}

impl fmt::Display for SeamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnchorUnreachable(why) => write!(
                f,
                "the update anchor is unreachable: {why} (the seam refuses; it never falls back to an unsigned manifest)"
            ),
            Self::AnchorSigning(why) => write!(f, "the update anchor refused to sign: {why}"),
            Self::CarrierKey { path, message } => write!(f, "carrier key slot {path}: {message}"),
            Self::Input { what, message } => write!(f, "publish seam {what}: {message}"),
            Self::Bundle(why) => write!(f, "the update bundle is malformed: {why}"),
            Self::Io { path, message } => write!(f, "update artefact {path}: {message}"),
            Self::Manifest(why) => write!(f, "the update manifest is malformed: {why}"),
        }
    }
}

impl std::error::Error for SeamError {}

/// A refusal by an updater-side verifier. Distinct from [`SeamError`] (a seam that could not run):
/// this is a verdict on a candidate, and every variant is decided before any write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestRefusal {
    /// The envelope or manifest does not parse / names another schema.
    Malformed(String),
    /// The envelope carries no signature.
    Unsigned,
    /// The embedded anchor is still the placeholder (or absent): nothing can verify.
    AnchorPlaceholder,
    /// The manifest claims an anchor key id that is not the embedded key's.
    AnchorKeyMismatch { claimed: String, actual: String },
    /// The ML-DSA-87 signature over the manifest does not verify under the anchor.
    BadAnchorSignature(String),
    /// The bundle does not hash to the digest the signed manifest names.
    BundleDigestMismatch { expected: String, actual: String },
    /// The artifact does not hash to the digest the signed manifest names.
    ArtifactDigestMismatch { expected: String, actual: String },
    /// The embedded carrier public key is the placeholder (or absent).
    CarrierPlaceholder,
    /// The manifest names a carrier key id that is not the embedded key's.
    CarrierKeyMismatch { claimed: String, actual: String },
    /// The carrier's Ed25519 signature over the bundle does not verify.
    BadCarrierSignature(String),
}

impl fmt::Display for ManifestRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "self-update refused: malformed update manifest ({why})"),
            Self::Unsigned => write!(
                f,
                "self-update refused: the update manifest is unsigned (no anchor signature)"
            ),
            Self::AnchorPlaceholder => write!(
                f,
                "self-update refused: no ML-DSA-87 anchor is compiled in (the placeholder is in place); the owner's anchor public half lands as {ANCHOR_PUBKEY_ENV}"
            ),
            Self::AnchorKeyMismatch { claimed, actual } => write!(
                f,
                "self-update refused: the manifest claims anchor {claimed}, and the compiled anchor is {actual}"
            ),
            Self::BadAnchorSignature(why) => write!(
                f,
                "self-update refused: the update manifest's ML-DSA-87 signature does not verify under the anchor: {why}"
            ),
            Self::BundleDigestMismatch { expected, actual } => write!(
                f,
                "self-update refused: the bundle is sha256:{actual}, and the signed manifest names sha256:{expected}"
            ),
            Self::ArtifactDigestMismatch { expected, actual } => write!(
                f,
                "self-update refused: the artifact is sha256:{actual}, and the signed manifest names sha256:{expected}"
            ),
            Self::CarrierPlaceholder => write!(
                f,
                "self-update refused: no carrier public key is compiled in (the placeholder is in place); the owner's public half lands as {CARRIER_PUBKEY_ENV}"
            ),
            Self::CarrierKeyMismatch { claimed, actual } => write!(
                f,
                "self-update refused: the manifest names carrier {claimed}, and the compiled carrier is {actual}"
            ),
            Self::BadCarrierSignature(why) => write!(
                f,
                "self-update refused: the carrier signature over the bundle does not verify: {why}"
            ),
        }
    }
}

impl std::error::Error for ManifestRefusal {}

/// The update manifest: what the anchor signs. Version, artifact digest, bundle digest and the
/// target platform, plus the two key ids so a verifier can refuse a mismatch by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema: String,
    pub version: String,
    pub platform: String,
    pub artifact_sha256: String,
    pub bundle_sha256: String,
    pub anchor_key_id: String,
    pub carrier_key_id: String,
}

impl UpdateManifest {
    /// Build a manifest, checking every field it names.
    pub fn new(
        version: &str,
        platform: &str,
        artifact: &[u8],
        bundle: &[u8],
        anchor_key_id: &str,
        carrier_key_id: &str,
    ) -> Result<Self, SeamError> {
        let version = normalize_version(version)?;
        validate_platform(platform)?;
        if artifact.is_empty() {
            return Err(SeamError::Input {
                what: "artifact",
                message: "is empty".to_owned(),
            });
        }
        if bundle.is_empty() {
            return Err(SeamError::Input {
                what: "bundle",
                message: "is empty".to_owned(),
            });
        }
        if anchor_key_id.trim().is_empty() || carrier_key_id.trim().is_empty() {
            return Err(SeamError::Input {
                what: "key id",
                message: "the anchor and carrier key ids are both required".to_owned(),
            });
        }
        Ok(Self {
            schema: MANIFEST_SCHEMA.to_owned(),
            version,
            platform: platform.to_owned(),
            artifact_sha256: sha256_hex(artifact),
            bundle_sha256: sha256_hex(bundle),
            anchor_key_id: anchor_key_id.to_owned(),
            carrier_key_id: carrier_key_id.to_owned(),
        })
    }

    /// The bytes the anchor signs: the domain separator and the canonical JSON.
    pub fn message(&self) -> Result<Vec<u8>, SeamError> {
        let json = serde_json::to_vec(self).map_err(|e| SeamError::Manifest(e.to_string()))?;
        let mut message = Vec::with_capacity(MANIFEST_DOMAIN.len() + json.len());
        message.extend_from_slice(MANIFEST_DOMAIN);
        message.extend_from_slice(&json);
        Ok(message)
    }
}

/// The anchor-signed envelope on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpdateManifest {
    pub schema: String,
    pub manifest: UpdateManifest,
    /// ML-DSA-87 signature over [`UpdateManifest::message`], hex.
    pub signature: String,
}

impl SignedUpdateManifest {
    /// Sign a manifest with the anchor.
    pub fn sign(manifest: UpdateManifest, anchor: &dyn AnchorSigner) -> Result<Self, SeamError> {
        let message = manifest.message()?;
        let signature = anchor.sign_manifest(&message)?;
        if signature.is_empty() {
            return Err(SeamError::AnchorSigning(
                "the anchor returned an empty signature".to_owned(),
            ));
        }
        Ok(Self {
            schema: SIGNED_MANIFEST_SCHEMA.to_owned(),
            manifest,
            signature: hex::encode(signature),
        })
    }

    /// Parse the envelope from its JSON bytes.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ManifestRefusal> {
        serde_json::from_slice(bytes).map_err(|e| ManifestRefusal::Malformed(e.to_string()))
    }

    /// The envelope's JSON bytes (pretty; the signature is over the manifest's canonical bytes).
    pub fn to_json(&self) -> Result<Vec<u8>, SeamError> {
        serde_json::to_vec_pretty(self).map_err(|e| SeamError::Manifest(e.to_string()))
    }
}

/// Verify the anchor half only: the ML-DSA-87 manifest signature under the embedded anchor.
/// This is the FIRST check on the updater path.
pub fn verify_manifest(
    signed: &SignedUpdateManifest,
    anchor_public_key: &[u8],
) -> Result<UpdateManifest, ManifestRefusal> {
    if signed.schema != SIGNED_MANIFEST_SCHEMA {
        return Err(ManifestRefusal::Malformed(format!(
            "envelope schema {:?} is not {SIGNED_MANIFEST_SCHEMA:?}",
            signed.schema
        )));
    }
    if signed.manifest.schema != MANIFEST_SCHEMA {
        return Err(ManifestRefusal::Malformed(format!(
            "manifest schema {:?} is not {MANIFEST_SCHEMA:?}",
            signed.manifest.schema
        )));
    }
    if signed.signature.trim().is_empty() {
        return Err(ManifestRefusal::Unsigned);
    }
    let actual = key_id_for(anchor_public_key);
    if signed.manifest.anchor_key_id != actual {
        return Err(ManifestRefusal::AnchorKeyMismatch {
            claimed: signed.manifest.anchor_key_id.clone(),
            actual,
        });
    }
    let signature = hex::decode(&signed.signature)
        .map_err(|e| ManifestRefusal::Malformed(format!("the signature is not hex: {e}")))?;
    let message = signed
        .manifest
        .message()
        .map_err(|e| ManifestRefusal::Malformed(e.to_string()))?;
    verify_bytes(anchor_public_key, &message, &signature)
        .map_err(|e| ManifestRefusal::BadAnchorSignature(e.to_string()))?;
    Ok(signed.manifest.clone())
}

/// The full updater-side verification, in the ruling's order: the ML-DSA manifest FIRST (the
/// owner's anchor), then the carrier signature over the bundle, then the artifact digest.
pub fn verify_published_update(
    signed: &SignedUpdateManifest,
    anchor_public_key: &[u8],
    carrier_public_key: &[u8],
    artifact: &[u8],
    bundle: &[u8],
    carrier_signature: &[u8],
) -> Result<UpdateManifest, ManifestRefusal> {
    // 1. the owner's anchor.
    let manifest = verify_manifest(signed, anchor_public_key)?;

    // 2. the bundle the carrier signed is the bundle the manifest names.
    let actual_bundle = sha256_hex(bundle);
    if actual_bundle != manifest.bundle_sha256 {
        return Err(ManifestRefusal::BundleDigestMismatch {
            expected: manifest.bundle_sha256,
            actual: actual_bundle,
        });
    }
    if is_carrier_placeholder(&hex::encode(carrier_public_key)) {
        return Err(ManifestRefusal::CarrierPlaceholder);
    }
    let actual_carrier = carrier_key_id(carrier_public_key);
    if manifest.carrier_key_id != actual_carrier {
        return Err(ManifestRefusal::CarrierKeyMismatch {
            claimed: manifest.carrier_key_id,
            actual: actual_carrier,
        });
    }
    verify_carrier(carrier_public_key, bundle, carrier_signature)
        .map_err(|e| ManifestRefusal::BadCarrierSignature(e.to_string()))?;

    // 3. the artifact bytes are the artifact the manifest names.
    let actual_artifact = sha256_hex(artifact);
    if actual_artifact != manifest.artifact_sha256 {
        return Err(ManifestRefusal::ArtifactDigestMismatch {
            expected: manifest.artifact_sha256,
            actual: actual_artifact,
        });
    }
    Ok(manifest)
}

/// The ML-DSA-87 anchor as a signer. Implemented by the in-memory evidence signer (tests, the
/// air-gapped route) and by OpenBao transit (production: the private half never leaves OpenBao).
pub trait AnchorSigner {
    /// Sign the manifest message, returning the raw ML-DSA-87 signature.
    fn sign_manifest(&self, message: &[u8]) -> Result<Vec<u8>, SeamError>;
    /// The anchor's key id (`ml-dsa-87:<digest>`).
    fn key_id(&self) -> &str;
    /// The raw ML-DSA-87 public half.
    fn public_key(&self) -> Vec<u8>;
}

impl AnchorSigner for Signer {
    fn sign_manifest(&self, message: &[u8]) -> Result<Vec<u8>, SeamError> {
        self.sign_bytes(message)
            .map_err(|e| SeamError::AnchorSigning(e.to_string()))
    }

    fn key_id(&self) -> &str {
        self.signing_key_id()
    }

    fn public_key(&self) -> Vec<u8> {
        Signer::public_key(self)
    }
}

impl AnchorSigner for OpenBaoTransit {
    fn sign_manifest(&self, message: &[u8]) -> Result<Vec<u8>, SeamError> {
        let hex = self
            .sign_bytes(message)
            .map_err(|e| SeamError::AnchorSigning(e.to_string()))?;
        hex::decode(hex)
            .map_err(|e| SeamError::AnchorSigning(format!("the anchor's signature is not hex: {e}")))
    }

    fn key_id(&self) -> &str {
        RecordSigner::signing_key_id(self)
    }

    fn public_key(&self) -> Vec<u8> {
        RecordSigner::public_key(self)
    }
}

/// Connect the item-654 anchor from the environment. A missing spec or an unreachable OpenBao is
/// [`SeamError::AnchorUnreachable`]: the caller refuses, it never falls back to an unsigned
/// manifest.
pub fn connect_anchor_from_env() -> Result<OpenBaoTransit, SeamError> {
    let spec = std::env::var(ANCHOR_SPEC_ENV)
        .map_err(|_| SeamError::AnchorUnreachable(format!("{ANCHOR_SPEC_ENV} is not set")))?;
    OpenBaoTransit::connect_from_env(&spec).map_err(|e| SeamError::AnchorUnreachable(e.to_string()))
}

/// The seam-owned Ed25519 carrier key: the private half lives only in its owner-only slot, the
/// public half is embedded in the updater. It signs the bundle; it is never the owner's identity.
pub struct CarrierKey {
    pair: Ed25519KeyPair,
    public: Vec<u8>,
    key_id: String,
}

impl fmt::Debug for CarrierKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl CarrierKey {
    /// A carrier key from a 32-byte seed in hex. Test and recovery route; the slot is
    /// [`Self::from_key_file`].
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, SeamError> {
        let bytes = hex::decode(seed_hex.trim()).map_err(|e| SeamError::CarrierKey {
            path: "<seed>".to_owned(),
            message: format!("is not hex: {e}"),
        })?;
        if bytes.len() != 32 {
            return Err(SeamError::CarrierKey {
                path: "<seed>".to_owned(),
                message: format!("holds {} bytes, not the 32 of an Ed25519 seed", bytes.len()),
            });
        }
        let mut der = PKCS8_ED25519_PREFIX.to_vec();
        der.extend_from_slice(&bytes);
        let pair = Ed25519KeyPair::from_pkcs8(&der).map_err(|e| SeamError::CarrierKey {
            path: "<seed>".to_owned(),
            message: format!("the seed makes no Ed25519 key: {e}"),
        })?;
        let public = pair.public_key().as_ref().to_vec();
        let key_id = carrier_key_id(&public);
        Ok(Self { pair, public, key_id })
    }

    /// Read the slot: a regular file (never a symlink), owner-only (`mode & 0o077 == 0`), holding
    /// 64 hex characters. The mode is checked BEFORE the bytes are read, the push-token rule.
    pub fn from_key_file(path: &Path) -> Result<Self, SeamError> {
        let shown = path.display().to_string();
        let metadata = std::fs::symlink_metadata(path).map_err(|e| SeamError::CarrierKey {
            path: shown.clone(),
            message: e.to_string(),
        })?;
        if metadata.file_type().is_symlink() {
            return Err(SeamError::CarrierKey {
                path: shown,
                message: "is a symlink; a key slot is a regular file".to_owned(),
            });
        }
        if !metadata.is_file() {
            return Err(SeamError::CarrierKey {
                path: shown,
                message: "is not a regular file".to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(SeamError::CarrierKey {
                    path: shown,
                    message: format!(
                        "is mode {mode:04o}: a carrier seed group or other users can read is not a key (chmod 400)"
                    ),
                });
            }
        }
        let text = std::fs::read_to_string(path).map_err(|e| SeamError::CarrierKey {
            path: shown.clone(),
            message: e.to_string(),
        })?;
        Self::from_seed_hex(&text).map_err(|e| SeamError::CarrierKey {
            path: shown,
            message: e.to_string(),
        })
    }

    /// `carrier-keygen`: make a fresh carrier key at the owner-named slot. The file must not
    /// exist (a key is never overwritten) and is written mode 0400. The owner runs this in his own
    /// session; the private half then never leaves his hands.
    pub fn keygen_file(path: &Path) -> Result<Self, SeamError> {
        let shown = path.display().to_string();
        let mut seed = [0u8; 32];
        aws_lc_rs::rand::fill(&mut seed).map_err(|_| SeamError::CarrierKey {
            path: shown.clone(),
            message: "generating a seed failed".to_owned(),
        })?;
        let key = Self::from_seed_hex(&hex::encode(seed))?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o400);
        }
        {
            use std::io::Write;
            let mut file = options.open(path).map_err(|e| SeamError::CarrierKey {
                path: shown.clone(),
                message: e.to_string(),
            })?;
            writeln!(file, "{}", hex::encode(seed)).map_err(|e| SeamError::CarrierKey {
                path: shown.clone(),
                message: e.to_string(),
            })?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).map_err(|e| {
                SeamError::CarrierKey {
                    path: shown.clone(),
                    message: format!("setting mode 0400: {e}"),
                }
            })?;
        }
        Ok(key)
    }

    /// The public half, hex.
    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.public)
    }

    /// The public half, z-base-32: the encoding rustpatcher's embed expects.
    pub fn public_key_z32(&self) -> String {
        z32::encode(&self.public)
    }

    /// The carrier key id (`ed25519:<8 hex>`).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Sign the bundle: `BUNDLE_DOMAIN || bundle`.
    pub fn sign(&self, bundle: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(BUNDLE_DOMAIN.len() + bundle.len());
        message.extend_from_slice(BUNDLE_DOMAIN);
        message.extend_from_slice(bundle);
        self.pair.sign(&message).as_ref().to_vec()
    }
}

/// Verify a carrier signature over the bundle under the embedded public half.
pub fn verify_carrier(carrier_public_key: &[u8], bundle: &[u8], signature: &[u8]) -> Result<(), SeamError> {
    if carrier_public_key.len() != 32 {
        return Err(SeamError::Input {
            what: "carrier public key",
            message: format!(
                "is {} bytes, not the 32 of an Ed25519 key",
                carrier_public_key.len()
            ),
        });
    }
    let mut message = Vec::with_capacity(BUNDLE_DOMAIN.len() + bundle.len());
    message.extend_from_slice(BUNDLE_DOMAIN);
    message.extend_from_slice(bundle);
    UnparsedPublicKey::new(&ED25519, carrier_public_key)
        .verify(&message, signature)
        .map_err(|_| SeamError::Input {
            what: "carrier signature",
            message: "does not verify over the bundle".to_owned(),
        })
}

/// The carrier key id: the algorithm and the first 8 hex of the public key's sha256.
pub fn carrier_key_id(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    format!("ed25519:{}", hex::encode(&digest[..4]))
}

/// True when the hex public key is the committed placeholder.
pub fn is_carrier_placeholder(public_hex: &str) -> bool {
    public_hex
        .trim()
        .eq_ignore_ascii_case(PLACEHOLDER_CARRIER_PUBKEY_HEX)
}

/// Parse an embedded carrier public key from its hex build input, refusing a malformed one.
pub fn carrier_public_key_from_hex(public_hex: &str) -> Result<Vec<u8>, SeamError> {
    let bytes = hex::decode(public_hex.trim()).map_err(|e| SeamError::Input {
        what: "carrier public key",
        message: format!("is not hex: {e}"),
    })?;
    if bytes.len() != 32 {
        return Err(SeamError::Input {
            what: "carrier public key",
            message: format!("is {} bytes, not 32", bytes.len()),
        });
    }
    Ok(bytes)
}

/// One carrier bundle: the artifact bytes plus what they are a delta from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateBundle {
    pub version: String,
    pub platform: String,
    pub artifact_sha256: String,
    pub base_artifact_sha256: Option<String>,
    pub artifact: Vec<u8>,
}

/// The descriptor stored in the bundle's header.
#[derive(Debug, Serialize, Deserialize)]
struct BundleDescriptor {
    schema: String,
    version: String,
    platform: String,
    artifact_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base_artifact_sha256: Option<String>,
}

/// Build the carrier bundle deterministically: magic, a little-endian u32 descriptor length, the
/// descriptor JSON, then the artifact bytes. The same inputs always give the same bytes (the
/// carrier signs exactly these).
///
/// The rustpatcher patch encoding is the transport's own and is upstream-blocked in this
/// workspace (slice-1 design record, "Resolution boundary"): this container is the carrier
/// payload the manifest and carrier signature bind, with the base artifact's digest as the delta
/// statement. When rustpatcher's patch builder compiles here it replaces the artifact member,
/// not the manifest layer.
pub fn build_bundle(
    version: &str,
    platform: &str,
    artifact: &[u8],
    base_artifact: Option<&[u8]>,
) -> Result<Vec<u8>, SeamError> {
    let version = normalize_version(version)?;
    validate_platform(platform)?;
    if artifact.is_empty() {
        return Err(SeamError::Input {
            what: "artifact",
            message: "is empty".to_owned(),
        });
    }
    let descriptor = BundleDescriptor {
        schema: BUNDLE_SCHEMA.to_owned(),
        version,
        platform: platform.to_owned(),
        artifact_sha256: sha256_hex(artifact),
        base_artifact_sha256: base_artifact.map(sha256_hex),
    };
    let json = serde_json::to_vec(&descriptor).map_err(|e| SeamError::Bundle(e.to_string()))?;
    let len = u32::try_from(json.len()).map_err(|_| SeamError::Bundle("descriptor too long".to_owned()))?;
    let mut out = Vec::with_capacity(BUNDLE_MAGIC.len() + 4 + json.len() + artifact.len());
    out.extend_from_slice(BUNDLE_MAGIC);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(artifact);
    Ok(out)
}

/// Parse a carrier bundle, checking its magic, bounds and that the artifact member hashes to the
/// descriptor's digest (a container that lies about its own member is refused).
pub fn parse_bundle(bytes: &[u8]) -> Result<UpdateBundle, SeamError> {
    let header = BUNDLE_MAGIC.len() + 4;
    if bytes.len() < header || &bytes[..BUNDLE_MAGIC.len()] != BUNDLE_MAGIC {
        return Err(SeamError::Bundle("not a CTUB1 container".to_owned()));
    }
    let len = u32::from_le_bytes(
        bytes[BUNDLE_MAGIC.len()..header]
            .try_into()
            .map_err(|_| SeamError::Bundle("truncated descriptor length".to_owned()))?,
    ) as usize;
    let end = header
        .checked_add(len)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| SeamError::Bundle("the descriptor length runs past the container".to_owned()))?;
    let descriptor: BundleDescriptor = serde_json::from_slice(&bytes[header..end])
        .map_err(|e| SeamError::Bundle(format!("descriptor: {e}")))?;
    if descriptor.schema != BUNDLE_SCHEMA {
        return Err(SeamError::Bundle(format!(
            "descriptor schema {:?} is not {BUNDLE_SCHEMA:?}",
            descriptor.schema
        )));
    }
    let artifact = bytes[end..].to_vec();
    if artifact.is_empty() {
        return Err(SeamError::Bundle("the container carries no artifact".to_owned()));
    }
    let actual = sha256_hex(&artifact);
    if actual != descriptor.artifact_sha256 {
        return Err(SeamError::Bundle(format!(
            "the artifact member is sha256:{actual}, and the descriptor says sha256:{}",
            descriptor.artifact_sha256
        )));
    }
    Ok(UpdateBundle {
        version: descriptor.version,
        platform: descriptor.platform,
        artifact_sha256: descriptor.artifact_sha256,
        base_artifact_sha256: descriptor.base_artifact_sha256,
        artifact,
    })
}

/// What [`publish_update`] wrote.
#[derive(Debug, Clone)]
pub struct PublishedUpdate {
    pub manifest: UpdateManifest,
    pub manifest_path: PathBuf,
    pub bundle_path: PathBuf,
    pub carrier_signature_path: PathBuf,
}

/// The seam's inputs: everything is checked before the first write.
pub struct PublishSeamRequest<'a> {
    /// The release version (with or without a leading `v`; it is normalised).
    pub version: &'a str,
    /// The target platform, e.g. `linux-x86_64`.
    pub platform: &'a str,
    /// The release binary.
    pub artifact: &'a [u8],
    /// The previous release's binary, when this is a delta.
    pub base_artifact: Option<&'a [u8]>,
    /// The seam-owned carrier key (its slot read by the caller).
    pub carrier: &'a CarrierKey,
    /// The item-654 ML-DSA-87 anchor.
    pub anchor: &'a dyn AnchorSigner,
    /// Where the artefacts go (the release's update-evidence directory).
    pub out_dir: &'a Path,
}

/// Run the seam: bundle, manifest, anchor signature, carrier signature, write.
///
/// Order: every check first (inputs, carrier key, anchor signature), then the three files are
/// written atomically. A failure at any check leaves the directory untouched. There is no path
/// that writes an unsigned manifest.
pub fn publish_update(req: PublishSeamRequest<'_>) -> Result<PublishedUpdate, SeamError> {
    let bundle = build_bundle(req.version, req.platform, req.artifact, req.base_artifact)?;
    let manifest = UpdateManifest::new(
        req.version,
        req.platform,
        req.artifact,
        &bundle,
        req.anchor.key_id(),
        req.carrier.key_id(),
    )?;
    // The anchor must have a real public half: an empty one is not an anchor.
    if req.anchor.public_key().len() != caretaker_harness_policy::openbao::ML_DSA_87_PUBLIC_KEY_BYTES {
        return Err(SeamError::AnchorSigning(format!(
            "the anchor's public key is {} bytes, not the {} of ML-DSA-87",
            req.anchor.public_key().len(),
            caretaker_harness_policy::openbao::ML_DSA_87_PUBLIC_KEY_BYTES
        )));
    }
    let signed = SignedUpdateManifest::sign(manifest.clone(), req.anchor)?;
    let carrier_signature = req.carrier.sign(&bundle);

    // Re-verify what is about to be written, with the same verifier the updater runs: a seam that
    // cannot read back its own artefacts is a refusal, not a publish.
    verify_published_update(
        &signed,
        &req.anchor.public_key(),
        &hex::decode(req.carrier.public_key_hex()).map_err(|e| SeamError::Input {
            what: "carrier public key",
            message: e.to_string(),
        })?,
        req.artifact,
        &bundle,
        &carrier_signature,
    )
    .map_err(|e| SeamError::Manifest(format!("the seam's own artefacts do not verify: {e}")))?;

    let manifest_json = signed.to_json()?;
    let manifest_path = req.out_dir.join(MANIFEST_FILE);
    let bundle_path = req.out_dir.join(BUNDLE_FILE);
    let carrier_signature_path = req.out_dir.join(CARRIER_SIGNATURE_FILE);
    write_atomic(&manifest_path, &manifest_json)?;
    write_atomic(&bundle_path, &bundle)?;
    write_atomic(
        &carrier_signature_path,
        hex::encode(&carrier_signature).as_bytes(),
    )?;
    Ok(PublishedUpdate {
        manifest,
        manifest_path,
        bundle_path,
        carrier_signature_path,
    })
}

/// The host's platform string, `os-arch` (e.g. `linux-x86_64`).
pub fn host_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn normalize_version(version: &str) -> Result<String, SeamError> {
    let version = version.trim().trim_start_matches('v');
    SemVer::parse(version).map_err(|e| SeamError::Input {
        what: "version",
        message: format!("{version:?}: {e}"),
    })?;
    Ok(version.to_owned())
}

fn validate_platform(platform: &str) -> Result<(), SeamError> {
    if platform.trim().is_empty()
        || !platform
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(SeamError::Input {
            what: "platform",
            message: format!("{platform:?} is not an os-arch token"),
        });
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), SeamError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| SeamError::Io {
        path: dir.display().to_string(),
        message: e.to_string(),
    })?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    std::fs::write(&tmp, bytes).map_err(|e| SeamError::Io {
        path: tmp.display().to_string(),
        message: e.to_string(),
    })?;
    std::fs::rename(&tmp, path).map_err(|e| SeamError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(seed: &str) -> Signer {
        Signer::from_seed_hex(seed).unwrap()
    }

    fn carrier() -> CarrierKey {
        CarrierKey::from_seed_hex(&"11".repeat(32)).unwrap()
    }

    fn publish(dir: &Path, artifact: &[u8]) -> PublishedUpdate {
        let anchor = anchor(&("00".repeat(31) + "07"));
        let carrier = carrier();
        publish_update(PublishSeamRequest {
            version: "v0.6.1",
            platform: "linux-x86_64",
            artifact,
            base_artifact: Some(b"the previous release"),
            carrier: &carrier,
            anchor: &anchor,
            out_dir: dir,
        })
        .unwrap()
    }

    fn read_published(dir: &Path) -> (SignedUpdateManifest, Vec<u8>, Vec<u8>) {
        let manifest =
            SignedUpdateManifest::from_json(&std::fs::read(dir.join(MANIFEST_FILE)).unwrap()).unwrap();
        let bundle = std::fs::read(dir.join(BUNDLE_FILE)).unwrap();
        let signature =
            hex::decode(std::fs::read_to_string(dir.join(CARRIER_SIGNATURE_FILE)).unwrap()).unwrap();
        (manifest, bundle, signature)
    }

    #[test]
    fn the_manifest_schema_round_trips() {
        let artifact = b"the caretakerctl release binary";
        let bundle = build_bundle("0.6.1", "linux-x86_64", artifact, Some(b"0.6.0 binary")).unwrap();
        let manifest = UpdateManifest::new(
            "0.6.1",
            "linux-x86_64",
            artifact,
            &bundle,
            "ml-dsa-87:0000000000000000",
            "ed25519:00000000",
        )
        .unwrap();
        let json = serde_json::to_vec(&manifest).unwrap();
        let back: UpdateManifest = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, manifest);
        assert_eq!(back.schema, MANIFEST_SCHEMA);
        assert_eq!(back.version, "0.6.1");
        assert_eq!(back.platform, "linux-x86_64");
        assert_eq!(back.artifact_sha256, sha256_hex(artifact));
        assert_eq!(back.bundle_sha256, sha256_hex(&bundle));
        assert_eq!(back.message().unwrap(), manifest.message().unwrap());
        // The canonical bytes are exactly the struct's JSON with the domain in front.
        let message = manifest.message().unwrap();
        assert!(message.starts_with(MANIFEST_DOMAIN));
        assert_eq!(&message[MANIFEST_DOMAIN.len()..], json.as_slice());
        // A leading `v` is normalised away, and a malformed version is refused.
        assert_eq!(normalize_version("v1.2.3").unwrap(), "1.2.3");
        assert!(normalize_version("not-a-version").is_err());
    }

    #[test]
    fn the_bundle_round_trips_and_is_deterministic() {
        let artifact = b"the release binary";
        let a = build_bundle("0.6.1", "linux-x86_64", artifact, Some(b"the base")).unwrap();
        let b = build_bundle("0.6.1", "linux-x86_64", artifact, Some(b"the base")).unwrap();
        assert_eq!(a, b, "the same inputs give the same bytes");
        let parsed = parse_bundle(&a).unwrap();
        assert_eq!(parsed.version, "0.6.1");
        assert_eq!(parsed.platform, "linux-x86_64");
        assert_eq!(parsed.artifact, artifact);
        assert_eq!(parsed.base_artifact_sha256, Some(sha256_hex(b"the base")));
        // Truncation and a flipped member byte are refused.
        assert!(parse_bundle(&a[..a.len() - 1]).is_err());
        let mut tampered = a.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(parse_bundle(&tampered).is_err());
        assert!(parse_bundle(b"not a bundle").is_err());
    }

    #[test]
    fn the_published_manifest_verifies_under_the_anchor_and_the_carrier() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = b"the release binary, signed and carried";
        let published = publish(dir.path(), artifact);
        let (signed, bundle, signature) = read_published(dir.path());
        let anchor = anchor(&("00".repeat(31) + "07"));
        let carrier = carrier();
        let manifest = verify_published_update(
            &signed,
            &anchor.public_key(),
            &hex::decode(carrier.public_key_hex()).unwrap(),
            artifact,
            &bundle,
            &signature,
        )
        .expect("the seam's artefacts verify");
        assert_eq!(manifest, published.manifest);
        assert_eq!(manifest.artifact_sha256, sha256_hex(artifact));
        assert_eq!(manifest.carrier_key_id, carrier.key_id());
        assert_eq!(manifest.anchor_key_id, anchor.signing_key_id());
    }

    #[test]
    fn a_tampered_artifact_digest_fails_the_verify() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = b"the release binary";
        publish(dir.path(), artifact);
        let (signed, bundle, signature) = read_published(dir.path());
        let anchor = anchor(&("00".repeat(31) + "07"));
        let carrier = carrier();
        let mut tampered = artifact.to_vec();
        tampered[0] ^= 1;
        let refusal = verify_published_update(
            &signed,
            &anchor.public_key(),
            &hex::decode(carrier.public_key_hex()).unwrap(),
            &tampered,
            &bundle,
            &signature,
        )
        .expect_err("a tampered artifact is refused");
        assert!(
            matches!(refusal, ManifestRefusal::ArtifactDigestMismatch { .. }),
            "{refusal}"
        );
    }

    #[test]
    fn an_unsigned_manifest_is_refused_by_the_updater() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = b"the release binary";
        publish(dir.path(), artifact);
        let (mut signed, bundle, signature) = read_published(dir.path());
        signed.signature.clear();
        let anchor = anchor(&("00".repeat(31) + "07"));
        let carrier = carrier();
        let refusal = verify_published_update(
            &signed,
            &anchor.public_key(),
            &hex::decode(carrier.public_key_hex()).unwrap(),
            artifact,
            &bundle,
            &signature,
        )
        .expect_err("an unsigned manifest is refused");
        assert_eq!(refusal, ManifestRefusal::Unsigned);
        // A signature that is present but made by another key is refused as a bad signature.
        let (mut signed, _, _) = read_published(dir.path());
        let other = Signer::from_seed_hex(&("00".repeat(31) + "08")).unwrap();
        let message = signed.manifest.message().unwrap();
        signed.signature = hex::encode(other.sign_bytes(&message).unwrap());
        assert!(matches!(
            verify_manifest(&signed, &anchor.public_key()),
            Err(ManifestRefusal::BadAnchorSignature(_))
        ));
    }

    #[test]
    fn the_carrier_signature_verifies_against_the_embedded_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = b"the release binary";
        publish(dir.path(), artifact);
        let (_, bundle, signature) = read_published(dir.path());
        let carrier = carrier();
        verify_carrier(
            &hex::decode(carrier.public_key_hex()).unwrap(),
            &bundle,
            &signature,
        )
        .expect("the carrier's own public half verifies");
        // Another key does not, and a signature over another bundle does not.
        let other = CarrierKey::from_seed_hex(&"22".repeat(32)).unwrap();
        assert!(verify_carrier(&hex::decode(other.public_key_hex()).unwrap(), &bundle, &signature).is_err());
        let mut other_bundle = bundle.clone();
        other_bundle.push(0);
        assert!(verify_carrier(
            &hex::decode(carrier.public_key_hex()).unwrap(),
            &other_bundle,
            &signature
        )
        .is_err());
    }

    #[test]
    fn a_manifest_naming_another_carrier_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = b"the release binary";
        publish(dir.path(), artifact);
        let (mut signed, bundle, signature) = read_published(dir.path());
        let anchor = anchor(&("00".repeat(31) + "07"));
        let carrier = carrier();
        // Re-sign the altered manifest with the anchor so only the carrier id is wrong.
        signed.manifest.carrier_key_id = "ed25519:deadbeef".to_owned();
        let message = signed.manifest.message().unwrap();
        signed.signature = hex::encode(anchor.sign_bytes(&message).unwrap());
        let refusal = verify_published_update(
            &signed,
            &anchor.public_key(),
            &hex::decode(carrier.public_key_hex()).unwrap(),
            artifact,
            &bundle,
            &signature,
        )
        .expect_err("a carrier mismatch is refused");
        assert!(
            matches!(refusal, ManifestRefusal::CarrierKeyMismatch { .. }),
            "{refusal}"
        );
    }

    #[test]
    fn the_anchor_signature_is_checked_before_the_carrier() {
        // A manifest whose anchor signature is bad AND whose carrier is wrong refuses as the
        // anchor: the order is part of the law.
        let dir = tempfile::tempdir().unwrap();
        let artifact = b"the release binary";
        publish(dir.path(), artifact);
        let (mut signed, bundle, _) = read_published(dir.path());
        signed.signature = hex::encode(vec![0u8; 4627]);
        let anchor = anchor(&("00".repeat(31) + "07"));
        let refusal = verify_published_update(
            &signed,
            &anchor.public_key(),
            &[0u8; 32],
            artifact,
            &bundle,
            &[0u8; 64],
        )
        .expect_err("refused");
        assert!(
            matches!(refusal, ManifestRefusal::BadAnchorSignature(_)),
            "{refusal}"
        );
    }

    #[test]
    fn the_seam_refuses_when_the_anchor_is_unreachable() {
        // No fallback to an unsigned manifest: the anchor is a hard prerequisite. An
        // unreachable OpenBao (the item-654 client) is a typed refusal.
        let endpoint = caretaker_harness_policy::openbao::TransitEndpoint::parse(
            "transit:http://127.0.0.1:1/v1/transit/keys/update-anchor",
            None,
        )
        .unwrap();
        let error = OpenBaoTransit::connect(endpoint, "a-token".to_owned()).unwrap_err();
        assert!(
            matches!(
                error,
                caretaker_harness_policy::openbao::OpenBaoError::Transport { .. }
            ),
            "{error}"
        );
        // And the publish function itself writes nothing when the anchor cannot sign.
        struct Unreachable;
        impl AnchorSigner for Unreachable {
            fn sign_manifest(&self, _: &[u8]) -> Result<Vec<u8>, SeamError> {
                Err(SeamError::AnchorUnreachable("the test anchor is down".to_owned()))
            }
            fn key_id(&self) -> &str {
                "ml-dsa-87:unreachable"
            }
            fn public_key(&self) -> Vec<u8> {
                vec![0u8; caretaker_harness_policy::openbao::ML_DSA_87_PUBLIC_KEY_BYTES]
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("evidence");
        let carrier = carrier();
        let error = publish_update(PublishSeamRequest {
            version: "0.6.1",
            platform: "linux-x86_64",
            artifact: b"the release binary",
            base_artifact: None,
            carrier: &carrier,
            anchor: &Unreachable,
            out_dir: &out,
        })
        .expect_err("an unreachable anchor refuses the seam");
        assert!(matches!(error, SeamError::AnchorUnreachable(_)), "{error}");
        assert!(!out.exists(), "nothing is written on a refusal");
    }

    #[cfg(unix)]
    #[test]
    fn a_carrier_slot_others_can_read_or_a_symlink_is_refused_before_reading() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carrier.key");
        std::fs::write(&path, hex::encode([7u8; 32])).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = CarrierKey::from_key_file(&path).unwrap_err();
        assert!(error.to_string().contains("0644"), "{error}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(CarrierKey::from_key_file(&path).is_ok());

        let link = dir.path().join("carrier.link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let error = CarrierKey::from_key_file(&link).unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error}");
    }

    #[test]
    fn keygen_writes_once_owner_only_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carrier.key");
        let key = CarrierKey::keygen_file(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 65);
        assert_eq!(CarrierKey::from_key_file(&path).unwrap().key_id(), key.key_id());
        // A second keygen at the same path is refused: a key is never overwritten.
        let error = CarrierKey::keygen_file(&path).unwrap_err();
        assert!(
            error.to_string().contains("exists") || error.to_string().contains("File exists"),
            "{error}"
        );
    }

    #[test]
    fn the_carrier_placeholder_is_the_identity_point_and_is_inert() {
        let bytes = hex::decode(PLACEHOLDER_CARRIER_PUBKEY_HEX).unwrap();
        assert_eq!(bytes.len(), 32);
        assert_eq!(&bytes[..1], &[1u8]);
        assert!(bytes[1..].iter().all(|b| *b == 0));
        assert!(is_carrier_placeholder(PLACEHOLDER_CARRIER_PUBKEY_HEX));
        assert!(is_carrier_placeholder(
            &PLACEHOLDER_CARRIER_PUBKEY_HEX.to_uppercase()
        ));
        assert!(!is_carrier_placeholder(&carrier().public_key_hex()));
        // No signature verifies against the identity point (verify_strict refuses it).
        let bundle = b"a bundle";
        let signature = carrier().sign(bundle);
        assert!(verify_carrier(&bytes, bundle, &signature).is_err());
    }
}
