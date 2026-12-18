//! Image release targets: the 0400 credential slot and the OCI push.
//!
//! A `.caretaker/release-targets.toml` target with `kind = "image"` publishes an OCI image to the
//! private registry. The rules that shape this module:
//!
//! 1. **The push credential is placed by the owner once, in a 0400 slot, and is never carried in
//!    argv, an environment value, a repository file or any log.** [`PushCredentialSlot`] resolves a
//!    *path* (from `CARETAKERS_BUMP_REGISTRY_<NAME>_PUSH_TOKEN_FILE`, else the standard config
//!    directory) and [`PushCredentialSlot::open`] refuses anything that is not a non-empty regular
//!    0400 file owned by the caller. [`PushCredential`] has no `Display` and a redacting `Debug`, so
//!    the token cannot be printed by accident.
//! 2. **Fail closed, never prompt, never fall back.** A missing slot, a wrong mode, a foreign owner
//!    or an unreadable file is a typed [`CredentialSlotError`]; there is no interactive prompt and
//!    no anonymous fallback for a push.
//! 3. **The registry tag is written last.** [`ImagePublisher::push`] uploads the blobs and every
//!    manifest *by digest* and writes no tag; only after the release commit and git tag exist does
//!    [`publish_image_tags`] write the tag (checking that it does not already point elsewhere, then
//!    reading the digest back). A failed push therefore leaves no release commit and no tag, and a
//!    failed tag write leaves a complete git release whose only missing piece is the tag - never a
//!    registry tag that git history never earned.
//! 4. **An image index is a release too.** A multi-platform build is an OCI image index: its child
//!    manifests and their config/layers are pushed by digest, then the index is tagged. Every
//!    digest is recorded.
//!
//! The image itself is built in the ephemeral build infrastructure at the reviewed head and handed
//! here as an OCI image layout directory ([`OciLayout`]); this module never runs a build unless the
//! caller supplies the command.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::registry::{private_registry_env_prefix, ReleaseTarget};
use crate::version::SemVer;

/// Suffix appended to the private-registry environment prefix for the push credential slot path:
/// `freighter` -> `CARETAKERS_BUMP_REGISTRY_FREIGHTER_PUSH_TOKEN_FILE`.
pub const PUSH_TOKEN_FILE_ENV_SUFFIX: &str = "PUSH_TOKEN_FILE";

/// Suffix of the guard's read credential path (`..._TOKEN_FILE`).
pub const READ_TOKEN_FILE_ENV_SUFFIX: &str = "TOKEN_FILE";

/// Overrides the directory the push slots live in (default `$XDG_CONFIG_HOME/caretaker/registry`).
pub const SLOT_DIR_ENV: &str = "CARETAKER_REGISTRY_SLOT_DIR";

/// The maximum index nesting a layout may have (an index of indexes is legal OCI, a cycle is not).
const MAX_INDEX_DEPTH: usize = 3;

/// The environment variable naming one registry's push credential slot.
pub fn push_slot_env(registry_name: &str) -> String {
    format!(
        "{}{PUSH_TOKEN_FILE_ENV_SUFFIX}",
        private_registry_env_prefix(registry_name)
    )
}

/// The directory the push credential slots live in: `$CARETAKER_REGISTRY_SLOT_DIR`, else
/// `$XDG_CONFIG_HOME/caretaker/registry`, else `$HOME/.config/caretaker/registry`.
pub fn default_slot_dir() -> PathBuf {
    if let Some(dir) = non_empty_env(SLOT_DIR_ENV) {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("caretaker").join("registry");
    }
    let home = non_empty_env("HOME").unwrap_or_else(|| ".".to_owned());
    PathBuf::from(home)
        .join(".config")
        .join("caretaker")
        .join("registry")
}

/// The conventional push slot for `registry_name`: `<slot dir>/<registry_name>.push-token`.
pub fn default_slot_path(registry_name: &str) -> PathBuf {
    default_slot_dir().join(format!("{registry_name}.push-token"))
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// The one owner line that places a registry's push credential. The token is pasted on stdin, so
/// it never appears in argv, in the environment or in shell history. The path is the resolved slot
/// (`$CARETAKER_REGISTRY_SLOT_DIR` and `$XDG_CONFIG_HOME` are honoured when set).
pub fn owner_setup_line(registry_name: &str) -> String {
    let path = default_slot_path(registry_name);
    let dir = path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    format!(
        "install -d -m 0700 {} && install -m 0400 /dev/stdin {}",
        shell_quote(&dir),
        shell_quote(&path)
    )
}

fn shell_quote(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'+' | b':' | b'@' | b',')
    }) {
        s.into_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// A credential slot: a path, checked when opened.
///
/// The slot holds a registry token, but this type never does: only [`PushCredential::expose`]
/// (crate-private, called at request time) reads the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCredentialSlot {
    registry_name: String,
    path: PathBuf,
}

impl PushCredentialSlot {
    /// The slot named by `CARETAKERS_BUMP_REGISTRY_<NAME>_PUSH_TOKEN_FILE`, else the conventional
    /// path under [`default_slot_dir`].
    pub fn from_env(registry_name: &str) -> Self {
        let path = non_empty_env(&push_slot_env(registry_name))
            .map_or_else(|| default_slot_path(registry_name), PathBuf::from);
        Self {
            registry_name: registry_name.to_owned(),
            path,
        }
    }

    /// A slot at an explicit path (tests and embedded callers).
    pub fn at(registry_name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            registry_name: registry_name.into(),
            path: path.into(),
        }
    }

    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Open the slot, refusing anything but a non-empty regular 0400 file owned by the caller.
    pub fn open(&self) -> Result<PushCredential, CredentialSlotError> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => self.open_metadata(&meta),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(CredentialSlotError::Missing {
                registry: self.registry_name.clone(),
                path: self.path.clone(),
                env: push_slot_env(&self.registry_name),
                setup: owner_setup_line(&self.registry_name),
            }),
            Err(e) => Err(CredentialSlotError::Unreadable {
                path: self.path.clone(),
                detail: e.to_string(),
            }),
        }
    }

    /// The same checks for a credential file the caller has already decided to use (the guard's
    /// read token): a missing file is still an error, but the message does not offer the push
    /// setup line.
    pub fn open_existing(&self) -> Result<PushCredential, CredentialSlotError> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => self.open_metadata(&meta),
            Err(e) => Err(CredentialSlotError::Unreadable {
                path: self.path.clone(),
                detail: e.to_string(),
            }),
        }
    }

    fn open_metadata(&self, meta: &std::fs::Metadata) -> Result<PushCredential, CredentialSlotError> {
        check_credential_metadata(&self.path, meta)?;
        let raw = std::fs::read_to_string(&self.path).map_err(|e| CredentialSlotError::Unreadable {
            path: self.path.clone(),
            detail: e.to_string(),
        })?;
        let token = raw.trim().to_owned();
        if token.is_empty() {
            return Err(CredentialSlotError::Empty {
                path: self.path.clone(),
            });
        }
        Ok(PushCredential {
            token,
            path: self.path.clone(),
        })
    }
}

/// The metadata checks shared by every credential file (the push slot and the guard's read token):
/// a regular file, mode exactly 0400, owned by the caller. A symlink is refused before this.
pub fn check_credential_metadata(path: &Path, meta: &std::fs::Metadata) -> Result<(), CredentialSlotError> {
    if meta.file_type().is_symlink() {
        return Err(CredentialSlotError::Symlink {
            path: path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(CredentialSlotError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let mode = meta.mode() & 0o777;
        if mode != 0o400 {
            return Err(CredentialSlotError::WrongMode {
                path: path.to_path_buf(),
                mode,
            });
        }
        owner_verdict(meta.uid(), current_effective_uid(), path)?;
    }
    Ok(())
}

/// The owner decision, pure so every branch is testable without a file owned by someone else.
pub fn owner_verdict(file_uid: u32, caller_uid: Option<u32>, path: &Path) -> Result<(), CredentialSlotError> {
    match caller_uid {
        Some(uid) if file_uid == uid => Ok(()),
        Some(uid) => Err(CredentialSlotError::WrongOwner {
            path: path.to_path_buf(),
            owner: file_uid,
            caller: uid,
        }),
        None => Err(CredentialSlotError::OwnerUnverifiable {
            path: path.to_path_buf(),
        }),
    }
}

/// The caller's effective uid, read from `/proc/self/status` (no `unsafe`, no libc call). `None`
/// on a platform without `/proc` (macOS), which fails closed as `OwnerUnverifiable`.
fn current_effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// An opened credential. Deliberately opaque: no `Display`, a redacting `Debug`, and the value is
/// readable only inside this crate at request time.
#[derive(Clone, PartialEq, Eq)]
pub struct PushCredential {
    token: String,
    path: PathBuf,
}

impl PushCredential {
    /// The slot path this credential came from (safe to print).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The token itself. Crate-private on purpose: the only caller is the OCI request builder.
    pub(crate) fn expose(&self) -> &str {
        &self.token
    }
}

impl fmt::Debug for PushCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushCredential")
            .field("token", &"<redacted>")
            .field("path", &self.path)
            .finish()
    }
}

/// Why a credential slot could not be used. Every variant is fail-closed: none of them falls back
/// to an anonymous push or asks the operator a question.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialSlotError {
    #[error(
        "no push credential slot for registry `{registry}` at {path} (set {env}); the owner places \
         it once: {setup}  # paste the token on stdin, then Ctrl-D"
    )]
    Missing {
        registry: String,
        path: PathBuf,
        env: String,
        setup: String,
    },
    #[error("the credential slot at {path} is a symlink; it must be a regular 0400 file")]
    Symlink { path: PathBuf },
    #[error("the credential slot at {path} is not a regular file")]
    NotRegularFile { path: PathBuf },
    #[error("the credential slot at {path} has mode {mode:o}, not 0400")]
    WrongMode { path: PathBuf, mode: u32 },
    #[error("the credential slot at {path} is owned by uid {owner}, not by the caller (uid {caller})")]
    WrongOwner { path: PathBuf, owner: u32, caller: u32 },
    #[error("the owner of the credential slot at {path} cannot be verified on this platform")]
    OwnerUnverifiable { path: PathBuf },
    #[error("the credential slot at {path} is empty")]
    Empty { path: PathBuf },
    #[error("the credential slot at {path} could not be read: {detail}")]
    Unreadable { path: PathBuf, detail: String },
}

/// One descriptor in an OCI image layout (`index.json` and manifest entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
struct OciIndex {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

/// One JSON document from a layout: an image manifest (`config` + `layers`) or an image index
/// (`manifests`).
#[derive(Debug, Deserialize)]
struct OciDoc {
    #[serde(default, rename = "mediaType")]
    media_type: Option<String>,
    #[serde(default)]
    config: Option<OciDescriptor>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

fn is_index_media_type(media_type: &str) -> bool {
    media_type.ends_with("image.index.v1+json")
        || media_type == "application/vnd.docker.distribution.manifest.list.v2+json"
}

/// One manifest to push by digest, in push order (children before the index that names them).
#[derive(Debug, Clone)]
pub struct OciLayoutManifest {
    pub descriptor: OciDescriptor,
    pub bytes: Vec<u8>,
}

/// A read OCI image layout directory (`oci-layout`, `index.json`, `blobs/<algo>/<hex>`), verified:
/// every referenced manifest and blob exists and every digest matches the bytes. An image index
/// (a multi-platform build) is walked into its child manifests.
#[derive(Debug, Clone)]
pub struct OciLayout {
    root: PathBuf,
    top: OciDescriptor,
    media_type: String,
    manifests: Vec<OciLayoutManifest>,
    blobs: Vec<OciDescriptor>,
}

/// Why an OCI layout directory could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageLayoutError {
    #[error("could not read the OCI layout at {path}: {detail}")]
    Unreadable { path: PathBuf, detail: String },
    #[error("the OCI layout at {path} is not version 1.0.0: {found}")]
    BadVersion { path: PathBuf, found: String },
    #[error("the OCI layout at {path} names {count} top-level manifests; exactly one image is supported")]
    NotOneManifest { path: PathBuf, count: usize },
    #[error("the OCI layout at {path} is missing blob {digest}")]
    MissingBlob { path: PathBuf, digest: String },
    #[error("the OCI layout at {path} has blob {digest} whose bytes hash to {actual}")]
    DigestMismatch {
        path: PathBuf,
        digest: String,
        actual: String,
    },
    #[error("the OCI layout at {path} has manifest {digest} that is not a valid image manifest or index: {detail}")]
    BadManifest {
        path: PathBuf,
        digest: String,
        detail: String,
    },
    #[error("the OCI layout at {path} nests indexes more than {MAX_INDEX_DEPTH} deep at {digest}")]
    TooDeep { path: PathBuf, digest: String },
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

impl OciLayout {
    /// Open and verify a layout directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, ImageLayoutError> {
        let root = root.as_ref().to_path_buf();
        let layout_file = root.join("oci-layout");
        let version_raw =
            std::fs::read_to_string(&layout_file).map_err(|e| ImageLayoutError::Unreadable {
                path: layout_file.clone(),
                detail: e.to_string(),
            })?;
        let version: serde_json::Value =
            serde_json::from_str(&version_raw).map_err(|e| ImageLayoutError::Unreadable {
                path: layout_file.clone(),
                detail: format!("not JSON: {e}"),
            })?;
        let found = version
            .get("imageLayoutVersion")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<missing>");
        if found != "1.0.0" {
            return Err(ImageLayoutError::BadVersion {
                path: layout_file,
                found: found.to_owned(),
            });
        }
        let index_path = root.join("index.json");
        let index_raw = std::fs::read(&index_path).map_err(|e| ImageLayoutError::Unreadable {
            path: index_path.clone(),
            detail: e.to_string(),
        })?;
        let index: OciIndex =
            serde_json::from_slice(&index_raw).map_err(|e| ImageLayoutError::Unreadable {
                path: index_path.clone(),
                detail: format!("index.json: {e}"),
            })?;
        if index.manifests.len() != 1 {
            return Err(ImageLayoutError::NotOneManifest {
                path: index_path,
                count: index.manifests.len(),
            });
        }
        let top = index.manifests[0].clone();
        let mut manifests = Vec::new();
        let mut blobs = Vec::new();
        let mut seen = BTreeSet::new();
        collect_manifest(&root, &top, 0, &mut manifests, &mut blobs, &mut seen)?;
        blobs.sort_by(|a, b| a.digest.cmp(&b.digest));
        blobs.dedup_by(|a, b| a.digest == b.digest);
        for blob in &blobs {
            read_verified_blob(&root, blob)?;
        }
        let media_type = manifests
            .last()
            .map(|m| m.descriptor.media_type.clone())
            .unwrap_or_default();
        Ok(Self {
            root,
            top,
            media_type,
            manifests,
            blobs,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The top-level descriptor (a manifest, or the index of a multi-platform build).
    pub fn top(&self) -> &OciDescriptor {
        &self.top
    }

    /// The top-level manifest bytes.
    pub fn top_bytes(&self) -> &[u8] {
        self.manifests.last().map_or(&[], |m| m.bytes.as_slice())
    }

    /// The media type the top manifest declares.
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// Every manifest to push, children first and the top last.
    pub fn manifests(&self) -> &[OciLayoutManifest] {
        &self.manifests
    }

    /// The config and layer descriptors the manifests reference, deduplicated.
    pub fn blobs(&self) -> &[OciDescriptor] {
        &self.blobs
    }

    /// The digests of the platform manifests under an index (empty for a single manifest).
    pub fn child_manifest_digests(&self) -> Vec<String> {
        self.manifests
            .iter()
            .rev()
            .skip(1)
            .map(|m| m.descriptor.digest.clone())
            .collect()
    }
}

fn collect_manifest(
    root: &Path,
    descriptor: &OciDescriptor,
    depth: usize,
    out: &mut Vec<OciLayoutManifest>,
    blobs: &mut Vec<OciDescriptor>,
    seen: &mut BTreeSet<String>,
) -> Result<(), ImageLayoutError> {
    if depth > MAX_INDEX_DEPTH {
        return Err(ImageLayoutError::TooDeep {
            path: root.to_path_buf(),
            digest: descriptor.digest.clone(),
        });
    }
    if !seen.insert(descriptor.digest.clone()) {
        return Ok(());
    }
    let bytes = read_verified_blob(root, descriptor)?;
    let doc: OciDoc = serde_json::from_slice(&bytes).map_err(|e| ImageLayoutError::BadManifest {
        path: root.to_path_buf(),
        digest: descriptor.digest.clone(),
        detail: e.to_string(),
    })?;
    let media_type = doc
        .media_type
        .clone()
        .unwrap_or_else(|| descriptor.media_type.clone());
    if is_index_media_type(&media_type) {
        if doc.config.is_some() || !doc.layers.is_empty() || doc.manifests.is_empty() {
            return Err(ImageLayoutError::BadManifest {
                path: root.to_path_buf(),
                digest: descriptor.digest.clone(),
                detail: "an image index carries `manifests`, no config and no layers".to_owned(),
            });
        }
        for child in &doc.manifests {
            collect_manifest(root, child, depth + 1, out, blobs, seen)?;
        }
    } else {
        let Some(config) = doc.config else {
            return Err(ImageLayoutError::BadManifest {
                path: root.to_path_buf(),
                digest: descriptor.digest.clone(),
                detail: "an image manifest needs `config`".to_owned(),
            });
        };
        blobs.push(config);
        blobs.extend(doc.layers);
    }
    out.push(OciLayoutManifest {
        descriptor: descriptor.clone(),
        bytes,
    });
    Ok(())
}

fn read_verified_blob(root: &Path, descriptor: &OciDescriptor) -> Result<Vec<u8>, ImageLayoutError> {
    let Some((algo, hex)) = descriptor.digest.split_once(':') else {
        return Err(ImageLayoutError::MissingBlob {
            path: root.to_path_buf(),
            digest: descriptor.digest.clone(),
        });
    };
    let path = root.join("blobs").join(algo).join(hex);
    let bytes = std::fs::read(&path).map_err(|_| ImageLayoutError::MissingBlob {
        path: root.to_path_buf(),
        digest: descriptor.digest.clone(),
    })?;
    let actual = format!("sha256:{}", sha256_hex(&bytes));
    if actual != descriptor.digest || algo != "sha256" {
        return Err(ImageLayoutError::DigestMismatch {
            path,
            digest: descriptor.digest.clone(),
            actual,
        });
    }
    Ok(bytes)
}

/// The digest of one published image, recorded in the release commit body and the signed evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDigest {
    /// The named registry, e.g. `freighter` (never its address).
    pub registry: String,
    pub repository: String,
    /// The release tag (`vX.Y.Z`); empty until the tag is published.
    #[serde(default)]
    pub tag: String,
    /// The top-level digest: the manifest for one platform, the index for several.
    pub digest: String,
    pub media_type: String,
    /// The platform manifest digests under an index (empty for a single manifest).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifests: Vec<String>,
}

impl ImageDigest {
    /// The full record that goes into the release commit body and the evidence detail: the top
    /// digest and, for a multi-platform image, every platform digest, so no digest is lost.
    pub fn render_full(&self) -> String {
        let base = format!(
            "{}/{}:{}@{}",
            self.registry, self.repository, self.tag, self.digest
        );
        if self.manifests.is_empty() {
            base
        } else {
            format!("{base} manifests={}", self.manifests.join(","))
        }
    }
}

impl fmt::Display for ImageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render_full())
    }
}

/// One image pushed by digest, with the bytes the tag step will write.
#[derive(Debug, Clone)]
pub struct PushedImage {
    pub digest: ImageDigest,
    pub manifest_bytes: Vec<u8>,
}

/// Everything one push needs.
pub struct ImagePublishRequest<'a> {
    pub registry_name: &'a str,
    pub repository: &'a str,
    pub layout: &'a OciLayout,
    pub credential: &'a PushCredential,
}

/// Everything one tag write needs (the manifest is already in the registry by digest).
pub struct ImageTagRequest<'a> {
    pub registry_name: &'a str,
    pub repository: &'a str,
    pub tag: &'a str,
    pub digest: &'a str,
    pub media_type: &'a str,
    pub manifest_bytes: &'a [u8],
    pub credential: &'a PushCredential,
}

/// One publisher of OCI images. The trait exists so the bump path can be tested without a
/// registry; [`OciRegistryPublisher`] is the real one.
pub trait ImagePublisher: Send + Sync {
    /// Upload the blobs and every manifest by digest. Writes no tag, so a failure leaves the
    /// registry with nothing a later guard would read as a release.
    fn push(&self, request: &ImagePublishRequest<'_>) -> Result<ImageDigest, ImagePublishError>;

    /// Write the tag, refusing to move an existing one, then read the digest back from the
    /// registry and compare it with the pushed digest.
    fn tag(&self, request: &ImageTagRequest<'_>) -> Result<(), ImagePublishError>;
}

/// Why an image could not be published.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImagePublishError {
    #[error("registry `{registry}` has no OCI endpoint configured; set {env}")]
    MissingEndpoint { registry: String, env: String },
    #[error(
        "image {repository}:{tag} already exists at {existing}, refusing to move it to {new}: an \
         image tag is immutable"
    )]
    TagImmutable {
        repository: String,
        tag: String,
        existing: String,
        new: String,
    },
    #[error("the registry reported digest {actual} for {repository}:{tag}, but it was pushed as {expected}")]
    DigestMismatch {
        repository: String,
        tag: String,
        expected: String,
        actual: String,
    },
    #[error("registry `{registry}` could not be read or written: {detail}")]
    Registry { registry: String, detail: String },
    #[error("a token runtime cannot be started inside an existing tokio runtime")]
    NestedRuntime,
    #[error(transparent)]
    Layout(#[from] ImageLayoutError),
}

/// The real OCI Distribution v2 publisher (blob upload, manifests by digest, then the tag).
pub struct OciRegistryPublisher {
    base_url: Url,
    timeout: Duration,
}

impl OciRegistryPublisher {
    /// Build from the named registry's OCI endpoint: `CARETAKERS_BUMP_REGISTRY_<NAME>_URL`.
    pub fn from_env(registry_name: &str) -> Result<Self, ImagePublishError> {
        let env = format!("{}URL", private_registry_env_prefix(registry_name));
        let raw = non_empty_env(&env).ok_or_else(|| ImagePublishError::MissingEndpoint {
            registry: registry_name.to_owned(),
            env,
        })?;
        let base_url = Url::parse(&raw).map_err(|e| ImagePublishError::Registry {
            registry: registry_name.to_owned(),
            detail: format!("the OCI endpoint is not a URL: {e}"),
        })?;
        Ok(Self {
            base_url,
            timeout: Duration::from_secs(60),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl fmt::Debug for OciRegistryPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciRegistryPublisher")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

fn block_on<F: Future>(fut: F) -> Result<F::Output, ImagePublishError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(ImagePublishError::NestedRuntime);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ImagePublishError::Registry {
            registry: "runtime".to_owned(),
            detail: format!("could not start a tokio runtime: {e}"),
        })?;
    Ok(runtime.block_on(fut))
}

impl ImagePublisher for OciRegistryPublisher {
    fn push(&self, request: &ImagePublishRequest<'_>) -> Result<ImageDigest, ImagePublishError> {
        let registry = request.registry_name.to_owned();
        let repository = request.repository.to_owned();
        let token = request.credential.expose().to_owned();
        let manifests: Vec<(String, String, Vec<u8>)> = request
            .layout
            .manifests()
            .iter()
            .map(|m| {
                (
                    m.descriptor.digest.clone(),
                    m.descriptor.media_type.clone(),
                    m.bytes.clone(),
                )
            })
            .collect();
        let mut blobs: Vec<(String, Vec<u8>)> = Vec::with_capacity(request.layout.blobs().len());
        for descriptor in request.layout.blobs() {
            let path = request
                .layout
                .root()
                .join("blobs")
                .join("sha256")
                .join(descriptor.digest.trim_start_matches("sha256:"));
            let bytes = std::fs::read(&path).map_err(|e| ImagePublishError::Registry {
                registry: request.registry_name.to_owned(),
                detail: format!("could not read the verified blob at {}: {e}", path.display()),
            })?;
            blobs.push((descriptor.digest.clone(), bytes));
        }
        let top = request.layout.top().clone();
        let child_digests = request.layout.child_manifest_digests();
        let media_type = request.layout.media_type().to_owned();
        let base = self.base_url.clone();
        let timeout = self.timeout;

        let pushed = block_on(async move {
            let client = reqwest::Client::builder().timeout(timeout).build().map_err(|e| {
                ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: format!("could not build the HTTP client: {e}"),
                }
            })?;
            let auth = |req: reqwest::RequestBuilder| req.bearer_auth(&token);
            // Blobs: POST an upload, then PUT its bytes with the digest.
            for (digest, bytes) in blobs {
                let start = auth(
                    client.post(
                        base.join(&format!("/v2/{repository}/blobs/uploads/"))
                            .map_err(|e| ImagePublishError::Registry {
                                registry: registry.clone(),
                                detail: e.to_string(),
                            })?,
                    ),
                )
                .send()
                .await
                .map_err(|e| ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: e.to_string(),
                })?;
                if start.status().as_u16() != 202 {
                    return Err(ImagePublishError::Registry {
                        registry,
                        detail: format!("blob upload start returned HTTP {}", start.status()),
                    });
                }
                let location = start
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| ImagePublishError::Registry {
                        registry: registry.clone(),
                        detail: "blob upload start returned no Location".to_owned(),
                    })?;
                let mut upload_url = base.join(location).map_err(|e| ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: e.to_string(),
                })?;
                upload_url.query_pairs_mut().append_pair("digest", &digest);
                let put = auth(client.put(upload_url))
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(bytes)
                    .send()
                    .await
                    .map_err(|e| ImagePublishError::Registry {
                        registry: registry.clone(),
                        detail: e.to_string(),
                    })?;
                if put.status().as_u16() != 201 {
                    return Err(ImagePublishError::Registry {
                        registry,
                        detail: format!("blob upload finish returned HTTP {}", put.status()),
                    });
                }
            }
            // Every manifest by digest: the platform manifests first, the index last.
            for (digest, media_type, bytes) in manifests {
                let put = auth(
                    client.put(
                        base.join(&format!("/v2/{repository}/manifests/{digest}"))
                            .map_err(|e| ImagePublishError::Registry {
                                registry: registry.clone(),
                                detail: e.to_string(),
                            })?,
                    ),
                )
                .header(reqwest::header::CONTENT_TYPE, media_type)
                .body(bytes)
                .send()
                .await
                .map_err(|e| ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: e.to_string(),
                })?;
                if put.status().as_u16() != 201 {
                    return Err(ImagePublishError::Registry {
                        registry,
                        detail: format!("manifest push by digest returned HTTP {}", put.status()),
                    });
                }
            }
            Ok(ImageDigest {
                registry,
                repository,
                tag: String::new(),
                digest: top.digest,
                media_type,
                manifests: child_digests,
            })
        })?;
        pushed
    }

    fn tag(&self, request: &ImageTagRequest<'_>) -> Result<(), ImagePublishError> {
        let registry = request.registry_name.to_owned();
        let repository = request.repository.to_owned();
        let tag = request.tag.to_owned();
        let digest = request.digest.to_owned();
        let media_type = request.media_type.to_owned();
        let bytes = request.manifest_bytes.to_vec();
        let token = request.credential.expose().to_owned();
        let base = self.base_url.clone();
        let timeout = self.timeout;

        block_on(async move {
            let client = reqwest::Client::builder().timeout(timeout).build().map_err(|e| {
                ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: format!("could not build the HTTP client: {e}"),
                }
            })?;
            let auth = |req: reqwest::RequestBuilder| req.bearer_auth(&token);
            let manifest_url = base
                .join(&format!("/v2/{repository}/manifests/{tag}"))
                .map_err(|e| ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: e.to_string(),
                })?;
            // Immutability: a tag that exists at another digest is never moved.
            let head = auth(client.head(manifest_url.clone()))
                .send()
                .await
                .map_err(|e| ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: e.to_string(),
                })?;
            if head.status().is_success() {
                let existing = head
                    .headers()
                    .get("docker-content-digest")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<unknown>")
                    .to_owned();
                if existing != digest {
                    return Err(ImagePublishError::TagImmutable {
                        repository,
                        tag,
                        existing,
                        new: digest,
                    });
                }
                return Ok(());
            } else if head.status().as_u16() != 404 {
                return Err(ImagePublishError::Registry {
                    registry,
                    detail: format!("manifest HEAD returned HTTP {}", head.status()),
                });
            }
            let put = auth(client.put(manifest_url))
                .header(reqwest::header::CONTENT_TYPE, media_type)
                .body(bytes)
                .send()
                .await
                .map_err(|e| ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: e.to_string(),
                })?;
            if put.status().as_u16() != 201 {
                return Err(ImagePublishError::Registry {
                    registry,
                    detail: format!("manifest tag push returned HTTP {}", put.status()),
                });
            }
            if let Some(actual) = put
                .headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok())
            {
                if actual != digest {
                    return Err(ImagePublishError::DigestMismatch {
                        repository,
                        tag,
                        expected: digest,
                        actual: actual.to_owned(),
                    });
                }
            }
            // Read it back rather than trust the write: the tag must name the pushed digest.
            let readback = auth(
                client.head(
                    base.join(&format!("/v2/{repository}/manifests/{tag}"))
                        .map_err(|e| ImagePublishError::Registry {
                            registry: registry.clone(),
                            detail: e.to_string(),
                        })?,
                ),
            )
            .send()
            .await
            .map_err(|e| ImagePublishError::Registry {
                registry: registry.clone(),
                detail: e.to_string(),
            })?;
            let actual = readback
                .headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<absent>")
                .to_owned();
            if !readback.status().is_success() || actual != digest {
                return Err(ImagePublishError::DigestMismatch {
                    repository,
                    tag,
                    expected: digest,
                    actual,
                });
            }
            Ok(())
        })?
    }
}

/// How the bump path releases image targets.
#[derive(Default)]
pub struct ImageReleaseOptions<'a> {
    /// The publisher; `None` uses [`OciRegistryPublisher`] from the environment.
    pub publisher: Option<&'a dyn ImagePublisher>,
    /// A prebuilt OCI image layout directory (built at the reviewed head).
    pub layout_dir: Option<&'a Path>,
    /// A command that produces the layout when `layout_dir` is absent. It runs in the repository
    /// root, in the ephemeral build infrastructure the caller points it at.
    pub build_command: Option<&'a str>,
    /// Override the slot directory (tests).
    pub slot_dir: Option<&'a Path>,
}

impl fmt::Debug for ImageReleaseOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageReleaseOptions")
            .field("publisher", &self.publisher.map(|_| "<publisher>"))
            .field("layout_dir", &self.layout_dir)
            .field("build_command", &self.build_command)
            .field("slot_dir", &self.slot_dir)
            .finish()
    }
}

/// Why the image half of a release could not run.
#[derive(Debug, thiserror::Error)]
pub enum ImageReleaseError {
    #[error(transparent)]
    Credential(#[from] CredentialSlotError),
    #[error(transparent)]
    Publish(#[from] ImagePublishError),
    #[error(
        "no OCI image layout at {path} and no build command; the image is built at the reviewed head first"
    )]
    NoLayout { path: PathBuf },
    #[error("the image build command `{command}` failed ({status}): {stderr}")]
    BuildFailed {
        command: String,
        status: String,
        stderr: String,
    },
    #[error("image target {target} has no registry_name")]
    UnnamedRegistry { target: String },
    #[error(transparent)]
    Layout(#[from] ImageLayoutError),
    #[error("git {command} failed in {repo}: {detail}")]
    Git {
        command: String,
        repo: PathBuf,
        detail: String,
    },
    #[error("image-tag refused: no local git tag {tag}; the release it recovers must exist")]
    ImageTagTagMissing { tag: String },
    #[error(
        "image-tag refused: {tag} does not dereference to the release commit recorded in the signed \
         evidence: {detail}"
    )]
    ImageTagCommitMismatch { tag: String, detail: String },
    #[error(
        "image-tag refused: the layout digest {actual} is not the digest {expected} recorded for \
         {target} in {recorded_in}"
    )]
    ImageTagDigestMismatch {
        target: String,
        expected: String,
        actual: String,
        recorded_in: String,
    },
    #[error("image-tag refused: no signed evidence for {package} {version} at {path}")]
    ImageTagNoEvidence {
        package: String,
        version: String,
        path: PathBuf,
    },
    #[error("image-tag refused: the signed evidence at {path} cannot be read: {detail}")]
    ImageTagEvidenceUnreadable { path: PathBuf, detail: String },
    #[error("image-tag refused: the signed evidence is not parseable: {detail}")]
    ImageTagEvidenceUnparseable { detail: String },
}

/// The tag an image target releases for `version`: `<tag_prefix>v<version>`.
pub fn image_tag(target: &ReleaseTarget, version: SemVer) -> String {
    format!("{}v{version}", target.tag_prefix.as_deref().unwrap_or(""))
}

fn image_targets(targets: &[ReleaseTarget]) -> Vec<&ReleaseTarget> {
    targets.iter().filter(|t| t.is_image()).collect()
}

fn slot_for(options: &ImageReleaseOptions<'_>, registry_name: &str) -> PushCredentialSlot {
    match options.slot_dir {
        Some(dir) => PushCredentialSlot::at(registry_name, dir.join(format!("{registry_name}.push-token"))),
        None => PushCredentialSlot::from_env(registry_name),
    }
}

fn layout_path(options: &ImageReleaseOptions<'_>, repo_root: &Path) -> PathBuf {
    options.layout_dir.map_or_else(
        || repo_root.join(".caretaker").join("image-layout"),
        Path::to_path_buf,
    )
}

fn ensure_layout(options: &ImageReleaseOptions<'_>, repo_root: &Path) -> Result<PathBuf, ImageReleaseError> {
    let path = layout_path(options, repo_root);
    if !path.exists() {
        if let Some(command) = options.build_command {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(command)
                .current_dir(repo_root)
                .env("CARETAKER_IMAGE_LAYOUT_DIR", &path)
                .output()
                .map_err(|e| ImageReleaseError::BuildFailed {
                    command: command.to_owned(),
                    status: format!("could not start: {e}"),
                    stderr: String::new(),
                })?;
            if !out.status.success() {
                return Err(ImageReleaseError::BuildFailed {
                    command: command.to_owned(),
                    status: out.status.to_string(),
                    stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
                });
            }
        } else {
            return Err(ImageReleaseError::NoLayout { path });
        }
    }
    Ok(path)
}

fn publisher_for<'a>(
    options: &'a ImageReleaseOptions<'_>,
    registry_name: &str,
    default: &'a mut Option<OciRegistryPublisher>,
) -> Result<&'a dyn ImagePublisher, ImageReleaseError> {
    match options.publisher {
        Some(p) => Ok(p),
        None => {
            let publisher = OciRegistryPublisher::from_env(registry_name)?;
            let held = default.insert(publisher);
            Ok(&*held)
        }
    }
}

/// Push every image target by digest (no tag): resolve the 0400 slot first, build or open the
/// layout, upload. Returns the pushed digests; [`publish_image_tags`] writes the tags afterwards.
pub fn release_images(
    targets: &[ReleaseTarget],
    version: SemVer,
    repo_root: &Path,
    options: &ImageReleaseOptions<'_>,
) -> Result<Vec<PushedImage>, ImageReleaseError> {
    let images = image_targets(targets);
    if images.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for target in images {
        let registry_name =
            target
                .registry_name
                .as_deref()
                .ok_or_else(|| ImageReleaseError::UnnamedRegistry {
                    target: target.display_id(),
                })?;
        // Fail-closed before anything is built: no slot, no push.
        let credential = slot_for(options, registry_name).open()?;
        let path = ensure_layout(options, repo_root)?;
        let layout = OciLayout::open(&path)?;
        let mut default = None;
        let publisher = publisher_for(options, registry_name, &mut default)?;
        let mut digest = publisher.push(&ImagePublishRequest {
            registry_name,
            repository: &target.repository,
            layout: &layout,
            credential: &credential,
        })?;
        digest.tag = image_tag(target, version);
        out.push(PushedImage {
            digest,
            manifest_bytes: layout.top_bytes().to_vec(),
        });
    }
    Ok(out)
}

/// Write the tags for images already pushed by digest. This is the LAST step of a release: it runs
/// only after the release commit and git tag exist, so a failed tag write never leaves a registry
/// tag that git history has not earned.
pub fn publish_image_tags(
    pushed: &[PushedImage],
    options: &ImageReleaseOptions<'_>,
) -> Result<(), ImageReleaseError> {
    for image in pushed {
        let digest = &image.digest;
        let credential = slot_for(options, &digest.registry).open()?;
        let mut default = None;
        let publisher = publisher_for(options, &digest.registry, &mut default)?;
        publisher.tag(&ImageTagRequest {
            registry_name: &digest.registry,
            repository: &digest.repository,
            tag: &digest.tag,
            digest: &digest.digest,
            media_type: &digest.media_type,
            manifest_bytes: &image.manifest_bytes,
            credential: &credential,
        })?;
    }
    Ok(())
}

/// Tag a layout that was already pushed (the recovery step after a failed tag write): the same
/// immutability check and read-back as [`publish_image_tags`], resolving the digests from the
/// layout directory.
/// Inputs for the `image-tag` recovery step: re-write the registry tag of a release that is
/// already committed, but only after proving the tag and the layout are the release's own.
pub struct ImageTagRecovery<'a> {
    /// The package name the release was cut for (`[package] name`, or the bump's `--package`).
    pub package: &'a str,
    pub version: SemVer,
    pub repo_root: &'a Path,
    /// The signed evidence to read (default `<repo_root>/evidence.jsonl`).
    pub evidence_path: Option<&'a Path>,
    pub layout_dir: Option<&'a Path>,
    pub publisher: Option<&'a dyn ImagePublisher>,
    pub slot_dir: Option<&'a Path>,
}

impl fmt::Debug for ImageTagRecovery<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageTagRecovery")
            .field("package", &self.package)
            .field("version", &self.version)
            .field("repo_root", &self.repo_root)
            .field("evidence_path", &self.evidence_path)
            .field("layout_dir", &self.layout_dir)
            .field("publisher", &self.publisher.map(|_| "<publisher>"))
            .field("slot_dir", &self.slot_dir)
            .finish()
    }
}

/// A release as recorded in the signed evidence: the version it was cut from and to, and the image
/// digests (top-level plus platform manifests) it published.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedRelease {
    from: String,
    to: String,
    images: Vec<ImageDigest>,
}

fn git_stdout(repo: &Path, args: &[&str]) -> Result<std::process::Output, ImageReleaseError> {
    std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .map_err(|e| ImageReleaseError::Git {
            command: format!("git {}", args.join(" ")),
            repo: repo.to_path_buf(),
            detail: e.to_string(),
        })
}

fn git_required(repo: &Path, args: &[&str]) -> Result<String, ImageReleaseError> {
    let out = git_stdout(repo, args)?;
    if !out.status.success() {
        return Err(ImageReleaseError::Git {
            command: format!("git {}", args.join(" ")),
            repo: repo.to_path_buf(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn parse_image_record(segment: &str) -> Option<ImageDigest> {
    let (core, manifests) = match segment.split_once(" manifests=") {
        Some((core, list)) => (
            core,
            list.split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        ),
        None => (segment, Vec::new()),
    };
    let (name_tag, digest) = core.rsplit_once('@')?;
    if !digest.starts_with("sha256:") || digest.len() != "sha256:".len() + 64 {
        return None;
    }
    let (name, tag) = name_tag.rsplit_once(':')?;
    let (registry, repository) = name.split_once('/')?;
    if registry.is_empty() || repository.is_empty() || tag.is_empty() {
        return None;
    }
    Some(ImageDigest {
        registry: registry.to_owned(),
        repository: repository.to_owned(),
        tag: tag.to_owned(),
        digest: digest.to_owned(),
        media_type: String::new(),
        manifests,
    })
}

fn parse_recorded_reason(reason: &str, version: SemVer) -> Result<RecordedRelease, ImageReleaseError> {
    let (head, images) = match reason.split_once("; image ") {
        Some((head, rest)) => (head, rest.split("; image ").collect::<Vec<_>>()),
        None => (reason, Vec::new()),
    };
    let from = head
        .split_once("from ")
        .and_then(|(_, rest)| rest.split_once(" to ").map(|(from, _)| from.to_owned()))
        .unwrap_or_default();
    let to = head
        .split_once(" to ")
        .and_then(|(_, rest)| rest.split([' ', '(']).next())
        .unwrap_or_default()
        .to_owned();
    if to != version.to_string() || from.is_empty() {
        return Err(ImageReleaseError::ImageTagEvidenceUnparseable {
            detail: format!("the version bump record does not name {version}: from {from:?} to {to:?}"),
        });
    }
    let mut parsed = Vec::new();
    for segment in images {
        let Some(image) = parse_image_record(segment) else {
            return Err(ImageReleaseError::ImageTagEvidenceUnparseable {
                detail: format!("unparseable image record {segment:?}"),
            });
        };
        parsed.push(image);
    }
    if parsed.is_empty() {
        return Err(ImageReleaseError::ImageTagEvidenceUnparseable {
            detail: format!("the version bump record for {version} names no image digest"),
        });
    }
    Ok(RecordedRelease {
        from,
        to,
        images: parsed,
    })
}

/// Read the release recorded for `package` `version` from the signed evidence (the last matching
/// event wins; the commit body is checked against it separately).
fn recorded_release(
    package: &str,
    version: SemVer,
    evidence_path: &Path,
) -> Result<RecordedRelease, ImageReleaseError> {
    let text = std::fs::read_to_string(evidence_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ImageReleaseError::ImageTagNoEvidence {
                package: package.to_owned(),
                version: version.to_string(),
                path: evidence_path.to_path_buf(),
            }
        } else {
            ImageReleaseError::ImageTagEvidenceUnreadable {
                path: evidence_path.to_path_buf(),
                detail: e.to_string(),
            }
        }
    })?;
    let mut found = None;
    for (number, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        // The real on-disk shape: `SignedEvidence`, whose event is flattened (so `kind`,
        // `repository_id`, `reason` sit at the top level). A line that is not that shape is
        // corruption, refused typed rather than skipped.
        let signed: caretaker_evidence::SignedEvidence =
            serde_json::from_str(line).map_err(|e| ImageReleaseError::ImageTagEvidenceUnparseable {
                detail: format!("{} line {}: {e}", evidence_path.display(), number + 1),
            })?;
        let caretaker_evidence::EvidenceEvent::AuthorizerVerdict(event) = signed.event else {
            continue;
        };
        if event.action != "version_bump"
            || event.repository_id != package
            || event.change_id != version.to_string()
        {
            continue;
        }
        found = Some(parse_recorded_reason(&event.reason, version)?);
    }
    found.ok_or_else(|| ImageReleaseError::ImageTagNoEvidence {
        package: package.to_owned(),
        version: version.to_string(),
        path: evidence_path.to_path_buf(),
    })
}

/// Re-write the registry tag of an already-committed release, after proving it is that release:
///
/// 1. `refs/tags/v<version>` exists and dereferences to a commit whose message is the release of
///    that version from the recorded predecessor, carrying the recorded image digests.
/// 2. The signed evidence records the same digests for the package and version.
/// 3. The layout's top digest and platform manifests are exactly the recorded ones.
///
/// Any mismatch is a typed refusal; nothing is tagged. (The evidence carries no commit id, so the
/// tag's commit is bound to it by the release subject + the recorded digest lines in its body: a
/// hand-named commit would have to be a byte-for-byte copy of the release commit.)
pub fn tag_image_layout(
    targets: &[ReleaseTarget],
    recovery: &ImageTagRecovery<'_>,
) -> Result<Vec<ImageDigest>, ImageReleaseError> {
    let images = image_targets(targets);
    if images.is_empty() {
        return Ok(Vec::new());
    }
    let tag_name = format!("v{}", recovery.version);
    let tag_ref = format!("refs/tags/{tag_name}");
    let exists = git_stdout(recovery.repo_root, &["rev-parse", "-q", "--verify", &tag_ref])?;
    if !exists.status.success() {
        return Err(ImageReleaseError::ImageTagTagMissing { tag: tag_name });
    }
    let commit = git_required(
        recovery.repo_root,
        &["rev-parse", "--verify", &format!("{tag_name}^{{commit}}")],
    )?;
    let body = git_required(recovery.repo_root, &["log", "-1", "--format=%B", &commit])?;
    let evidence_path = recovery
        .evidence_path
        .map_or_else(|| recovery.repo_root.join("evidence.jsonl"), Path::to_path_buf);
    let recorded = recorded_release(recovery.package, recovery.version, &evidence_path)?;

    let subject = format!(
        "release({}): bump {} → {}",
        recovery.package, recorded.from, recorded.to
    );
    if !body.contains(&subject) {
        return Err(ImageReleaseError::ImageTagCommitMismatch {
            tag: tag_name,
            detail: format!("{commit} is not the release commit: its message has no {subject:?}"),
        });
    }
    for image in &recorded.images {
        let line = format!("image {}", image.render_full());
        if !body.contains(&line) {
            return Err(ImageReleaseError::ImageTagCommitMismatch {
                tag: tag_name,
                detail: format!("{commit} does not record {line:?}"),
            });
        }
    }

    let layout = OciLayout::open(recovery.layout_dir.map_or_else(
        || recovery.repo_root.join(".caretaker").join("image-layout"),
        Path::to_path_buf,
    ))?;
    let top = layout.top().digest.clone();
    let children = layout.child_manifest_digests();
    let mut out = Vec::new();
    for target in images {
        let registry_name =
            target
                .registry_name
                .as_deref()
                .ok_or_else(|| ImageReleaseError::UnnamedRegistry {
                    target: target.display_id(),
                })?;
        let tag = image_tag(target, recovery.version);
        let recorded_image = recorded
            .images
            .iter()
            .find(|i| i.repository == target.repository)
            .ok_or_else(|| ImageReleaseError::ImageTagDigestMismatch {
                target: target.display_id(),
                expected: "<no digest recorded in the signed evidence>".to_owned(),
                actual: top.clone(),
                recorded_in: evidence_path.display().to_string(),
            })?;
        let mut recorded_children = recorded_image.manifests.clone();
        recorded_children.sort();
        let mut layout_children = children.clone();
        layout_children.sort();
        let manifests = if layout_children.is_empty() {
            String::new()
        } else {
            format!(" manifests={}", layout_children.join(","))
        };
        if recorded_image.tag != tag || recorded_image.digest != top || recorded_children != layout_children {
            return Err(ImageReleaseError::ImageTagDigestMismatch {
                target: target.display_id(),
                expected: format!(
                    "{}:{}@{}",
                    recorded_image.repository,
                    recorded_image.tag,
                    recorded_image.render_full()
                ),
                actual: format!("{tag}@{top}{manifests}"),
                recorded_in: evidence_path.display().to_string(),
            });
        }
        let credential = match recovery.slot_dir {
            Some(dir) => {
                PushCredentialSlot::at(registry_name, dir.join(format!("{registry_name}.push-token")))
            }
            None => PushCredentialSlot::from_env(registry_name),
        }
        .open()?;
        let mut default = None;
        let publisher: &dyn ImagePublisher = match recovery.publisher {
            Some(p) => p,
            None => {
                let p = OciRegistryPublisher::from_env(registry_name)?;
                &*default.insert(p)
            }
        };
        publisher.tag(&ImageTagRequest {
            registry_name,
            repository: &target.repository,
            tag: &tag,
            digest: &top,
            media_type: layout.media_type(),
            manifest_bytes: layout.top_bytes(),
            credential: &credential,
        })?;
        out.push(ImageDigest {
            registry: registry_name.to_owned(),
            repository: target.repository.clone(),
            tag,
            digest: top.clone(),
            media_type: layout.media_type().to_owned(),
            manifests: children.clone(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{Arc, Mutex};

    fn slot_fixture(mode: u32) -> (tempfile::TempDir, PushCredentialSlot) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("freighter.push-token");
        std::fs::write(&path, "fixture-token-not-a-secret\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let slot = PushCredentialSlot::at("freighter", &path);
        (dir, slot)
    }

    #[test]
    fn a_missing_slot_fails_closed_and_names_the_path_and_the_owner_line() {
        let dir = tempfile::tempdir().unwrap();
        let slot = PushCredentialSlot::at("freighter", dir.path().join("absent.push-token"));
        let err = slot.open().unwrap_err();
        let CredentialSlotError::Missing { env, setup, .. } = &err else {
            panic!("expected Missing, got {err:?}");
        };
        assert_eq!(env, "CARETAKERS_BUMP_REGISTRY_FREIGHTER_PUSH_TOKEN_FILE");
        assert!(setup.contains("install -m 0400 /dev/stdin"), "{setup}");
        let msg = err.to_string();
        assert!(msg.contains("absent.push-token"), "{msg}");
        assert!(!msg.contains("fixture-token"), "{msg}");
    }

    #[test]
    fn the_slot_must_be_a_regular_0400_file_owned_by_the_caller() {
        let (_d, slot) = slot_fixture(0o400);
        let credential = slot.open().unwrap();
        assert_eq!(credential.path(), slot.path());
        assert_eq!(credential.expose(), "fixture-token-not-a-secret");
        let debug = format!("{credential:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("fixture-token"), "{debug}");

        let (_d2, slot2) = slot_fixture(0o644);
        assert!(matches!(
            slot2.open().unwrap_err(),
            CredentialSlotError::WrongMode { mode: 0o644, .. }
        ));

        let (_d3, slot3) = slot_fixture(0o400);
        std::fs::set_permissions(slot3.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(slot3.path(), "   \n").unwrap();
        std::fs::set_permissions(slot3.path(), std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(
            slot3.open().unwrap_err(),
            CredentialSlotError::Empty { .. }
        ));

        let (_d4, slot4) = slot_fixture(0o400);
        let link = slot4.path().with_extension("link");
        std::os::unix::fs::symlink(slot4.path(), &link).unwrap();
        let linked = PushCredentialSlot::at("freighter", link);
        assert!(matches!(
            linked.open().unwrap_err(),
            CredentialSlotError::Symlink { .. }
        ));

        let (_d5, _slot5) = slot_fixture(0o400);
        let dir_slot = PushCredentialSlot::at("freighter", _d5.path().join("a-directory"));
        std::fs::create_dir(_d5.path().join("a-directory")).unwrap();
        assert!(matches!(
            dir_slot.open().unwrap_err(),
            CredentialSlotError::NotRegularFile { .. }
        ));
    }

    #[test]
    fn the_owner_verdict_covers_every_branch() {
        let path = Path::new("/slot");
        assert_eq!(owner_verdict(1000, Some(1000), path), Ok(()));
        assert_eq!(
            owner_verdict(0, Some(1000), path),
            Err(CredentialSlotError::WrongOwner {
                path: path.to_path_buf(),
                owner: 0,
                caller: 1000
            })
        );
        assert_eq!(
            owner_verdict(1000, None, path),
            Err(CredentialSlotError::OwnerUnverifiable {
                path: path.to_path_buf()
            })
        );
    }

    /// Write one blob into the layout and return its digest.
    fn write_blob(root: &Path, bytes: &[u8]) -> String {
        let digest = format!("sha256:{}", sha256_hex(bytes));
        std::fs::write(
            root.join("blobs/sha256")
                .join(digest.trim_start_matches("sha256:")),
            bytes,
        )
        .unwrap();
        digest
    }

    fn write_manifest(root: &Path, config: &str, layer: &str) -> String {
        let doc = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config}","size":2}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer}","size":3}}]}}"#
        );
        write_blob(root, doc.as_bytes())
    }

    fn layout_root() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("blobs/sha256")).unwrap();
        std::fs::write(dir.path().join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        dir
    }

    fn write_index(root: &Path, descriptors: &[(&str, &str, usize)]) {
        let entries: Vec<String> = descriptors
            .iter()
            .map(|(media, digest, size)| {
                format!(r#"{{"mediaType":"{media}","digest":"{digest}","size":{size}}}"#)
            })
            .collect();
        std::fs::write(
            root.join("index.json"),
            format!(r#"{{"schemaVersion":2,"manifests":[{}]}}"#, entries.join(",")),
        )
        .unwrap();
    }

    fn single_layout() -> (tempfile::TempDir, OciLayout) {
        let dir = layout_root();
        let root = dir.path();
        let config = write_blob(root, b"{}");
        let layer = write_blob(root, b"layer");
        let manifest = write_manifest(root, &config, &layer);
        write_index(
            root,
            &[(
                "application/vnd.oci.image.manifest.v1+json",
                &manifest,
                manifest.len(),
            )],
        );
        let layout = OciLayout::open(root).unwrap();
        (dir, layout)
    }

    fn index_layout() -> (tempfile::TempDir, OciLayout) {
        let dir = layout_root();
        let root = dir.path();
        let mut children = Vec::new();
        for arch in ["amd64", "arm64"] {
            let config = write_blob(root, format!(r#"{{"architecture":"{arch}"}}"#).as_bytes());
            let layer = write_blob(root, format!("layer-{arch}").as_bytes());
            let manifest = write_manifest(root, &config, &layer);
            children.push(manifest);
        }
        let entries: Vec<String> = children
            .iter()
            .map(|d| {
                format!(
                    r#"{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{d}","size":64}}"#
                )
            })
            .collect();
        let index_doc = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}}"#,
            entries.join(",")
        );
        let index_digest = write_blob(root, index_doc.as_bytes());
        write_index(
            root,
            &[(
                "application/vnd.oci.image.index.v1+json",
                &index_digest,
                index_doc.len(),
            )],
        );
        let layout = OciLayout::open(root).unwrap();
        (dir, layout)
    }

    #[test]
    fn a_single_manifest_layout_is_read_only_when_every_digest_matches() {
        let (_d, layout) = single_layout();
        assert_eq!(layout.blobs().len(), 2);
        assert_eq!(layout.manifests().len(), 1);
        assert!(layout.child_manifest_digests().is_empty());

        // Corrupt one byte of a layer -> refused.
        let layer = layout.blobs()[0].digest.trim_start_matches("sha256:");
        let path = layout.root().join("blobs/sha256").join(layer);
        std::fs::write(&path, b"corrupted").unwrap();
        assert!(matches!(
            OciLayout::open(layout.root()).unwrap_err(),
            ImageLayoutError::DigestMismatch { .. }
        ));
    }

    #[test]
    fn a_multi_platform_layout_is_an_index_with_every_child_manifest() {
        let (_d, layout) = index_layout();
        // Two platform manifests, then the index.
        assert_eq!(layout.manifests().len(), 3);
        assert!(is_index_media_type(layout.media_type()));
        assert_eq!(layout.child_manifest_digests().len(), 2);
        assert_eq!(layout.blobs().len(), 4);

        // A layout with more than one top-level entry is refused.
        let dir = layout_root();
        let root = dir.path();
        let config = write_blob(root, b"{}");
        let layer = write_blob(root, b"layer");
        let manifest = write_manifest(root, &config, &layer);
        write_index(
            root,
            &[
                ("application/vnd.oci.image.manifest.v1+json", &manifest, 1),
                ("application/vnd.oci.image.manifest.v1+json", &manifest, 1),
            ],
        );
        assert!(matches!(
            OciLayout::open(root).unwrap_err(),
            ImageLayoutError::NotOneManifest { count: 2, .. }
        ));

        // An index that also carries a config is not an index.
        let dir = layout_root();
        let root = dir.path();
        let bad = write_blob(
            root,
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","config":{"mediaType":"x","digest":"sha256:00","size":1},"manifests":[]}"#,
        );
        write_index(root, &[("application/vnd.oci.image.index.v1+json", &bad, 1)]);
        assert!(matches!(
            OciLayout::open(root).unwrap_err(),
            ImageLayoutError::BadManifest { .. }
        ));
    }

    #[derive(Default)]
    struct FakePublisher {
        pushes: Mutex<Vec<(String, String)>>,
        tags: Mutex<Vec<String>>,
        digest: String,
        refuse_push: bool,
        refuse_tag: bool,
    }

    impl ImagePublisher for FakePublisher {
        fn push(&self, request: &ImagePublishRequest<'_>) -> Result<ImageDigest, ImagePublishError> {
            if self.refuse_push {
                return Err(ImagePublishError::Registry {
                    registry: request.registry_name.to_owned(),
                    detail: "push refused".to_owned(),
                });
            }
            self.pushes
                .lock()
                .unwrap()
                .push((request.repository.to_owned(), request.layout.top().digest.clone()));
            Ok(ImageDigest {
                registry: request.registry_name.to_owned(),
                repository: request.repository.to_owned(),
                tag: String::new(),
                digest: self.digest.clone(),
                media_type: request.layout.media_type().to_owned(),
                manifests: request.layout.child_manifest_digests(),
            })
        }

        fn tag(&self, request: &ImageTagRequest<'_>) -> Result<(), ImagePublishError> {
            if self.refuse_tag {
                return Err(ImagePublishError::Registry {
                    registry: request.registry_name.to_owned(),
                    detail: "tag refused".to_owned(),
                });
            }
            self.tags
                .lock()
                .unwrap()
                .push(format!("{}:{}", request.repository, request.tag));
            Ok(())
        }
    }

    fn image_target() -> ReleaseTarget {
        ReleaseTarget::image_private("freighter", "0sec-labs/0security")
    }

    fn version() -> SemVer {
        SemVer {
            major: 0,
            minor: 2,
            patch: 0,
        }
    }

    #[test]
    fn a_repo_without_an_image_target_is_unchanged() {
        let cargo_only = ReleaseTarget::private(
            "freighter",
            crate::registry::PrivateRegistryApi::Cargo,
            "pii-core",
        );
        let publisher = FakePublisher::default();
        let dir = tempfile::tempdir().unwrap();
        let pushed = release_images(
            &[cargo_only],
            version(),
            dir.path(),
            &ImageReleaseOptions {
                publisher: Some(&publisher),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(pushed.is_empty());
        assert!(publisher.pushes.lock().unwrap().is_empty());
    }

    #[test]
    fn a_repo_with_an_image_target_pushes_by_digest_and_tags_afterwards() {
        let publisher = FakePublisher {
            digest: "sha256:top".to_owned(),
            ..Default::default()
        };
        let (layout_dir, _layout) = index_layout();
        let (slot_dir, _slot) = {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("freighter.push-token");
            std::fs::write(&path, "fixture-token\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
            (dir, path)
        };
        let repo = tempfile::tempdir().unwrap();
        let options = ImageReleaseOptions {
            publisher: Some(&publisher),
            layout_dir: Some(layout_dir.path()),
            build_command: None,
            slot_dir: Some(slot_dir.path()),
        };
        let pushed = release_images(&[image_target()], version(), repo.path(), &options).unwrap();
        assert_eq!(pushed.len(), 1);
        assert_eq!(pushed[0].digest.tag, "v0.2.0");
        assert_eq!(pushed[0].digest.digest, "sha256:top");
        assert_eq!(pushed[0].digest.manifests.len(), 2);
        // Push writes no tag.
        assert!(publisher.tags.lock().unwrap().is_empty());
        let pushes = publisher.pushes.lock().unwrap();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].0, "0sec-labs/0security");
        drop(pushes);

        publish_image_tags(&pushed, &options).unwrap();
        assert_eq!(
            publisher.tags.lock().unwrap().as_slice(),
            ["0sec-labs/0security:v0.2.0"]
        );
    }

    #[test]
    fn a_missing_slot_fails_closed_before_anything_is_pushed() {
        let publisher = FakePublisher::default();
        let (layout_dir, _layout) = single_layout();
        let empty_slot_dir = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let err = release_images(
            &[image_target()],
            version(),
            repo.path(),
            &ImageReleaseOptions {
                publisher: Some(&publisher),
                layout_dir: Some(layout_dir.path()),
                build_command: None,
                slot_dir: Some(empty_slot_dir.path()),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ImageReleaseError::Credential(CredentialSlotError::Missing { .. })
        ));
        assert!(publisher.pushes.lock().unwrap().is_empty());
    }

    #[test]
    fn a_refused_push_is_typed_and_writes_no_tag() {
        let publisher = FakePublisher {
            refuse_push: true,
            ..Default::default()
        };
        let (layout_dir, _layout) = single_layout();
        let (slot_dir, _slot) = {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("freighter.push-token");
            std::fs::write(&path, "fixture-token\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
            (dir, path)
        };
        let repo = tempfile::tempdir().unwrap();
        let err = release_images(
            &[image_target()],
            version(),
            repo.path(),
            &ImageReleaseOptions {
                publisher: Some(&publisher),
                layout_dir: Some(layout_dir.path()),
                build_command: None,
                slot_dir: Some(slot_dir.path()),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ImageReleaseError::Publish(_)));
        assert!(publisher.tags.lock().unwrap().is_empty());
    }

    /// A minimal OCI registry: records every request line, answers uploads, accepts manifests by
    /// digest or tag, and reports the tag's digest on HEAD once it was written.
    struct MockRegistry {
        base: String,
        requests: Arc<Mutex<Vec<String>>>,
        tag_digest: Arc<Mutex<Option<String>>>,
        handle: std::thread::JoinHandle<()>,
    }

    impl MockRegistry {
        fn url(&self) -> String {
            self.base.clone()
        }
    }

    fn spawn_mock_registry(existing: Option<&str>, top: String) -> MockRegistry {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let tag_digest = Arc::new(Mutex::new(existing.map(str::to_owned)));
        let seen = Arc::clone(&requests);
        let digest_state = Arc::clone(&tag_digest);
        let handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut idle = deadline;
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        idle = std::time::Instant::now() + std::time::Duration::from_secs(2);
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let head = String::from_utf8_lossy(&buf).into_owned();
                        let first = head.lines().next().unwrap_or_default().to_owned();
                        seen.lock().unwrap().push(first.clone());
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or_default();
                        let path = parts.next().unwrap_or_default();
                        let response = if method == "HEAD" && path.contains("/manifests/") {
                            let current = digest_state.lock().unwrap().clone();
                            match current {
                                Some(d) => format!(
                                    "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {d}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                                None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                            }
                        } else if method == "POST" && path.contains("/blobs/uploads/") {
                            "HTTP/1.1 202 Accepted\r\nLocation: /v2/0sec-labs/0security/blobs/uploads/u1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                        } else if method == "PUT" && path.contains("/blobs/uploads/") {
                            "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_owned()
                        } else if method == "PUT" && path.contains("/manifests/") {
                            let reference = path.rsplit('/').next().unwrap_or_default();
                            if !reference.starts_with("sha256:") {
                                *digest_state.lock().unwrap() = Some(top.clone());
                            }
                            "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_owned()
                        } else {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_owned()
                        };
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > idle {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        MockRegistry {
            base,
            requests,
            tag_digest,
            handle,
        }
    }

    #[test]
    fn the_real_publisher_pushes_by_digest_then_tags_and_reads_it_back() {
        let (_layout_dir, layout) = index_layout();
        let top = layout.top().digest.clone();
        let mock = spawn_mock_registry(None, top.clone());
        let (_slot_dir, slot) = slot_fixture(0o400);
        let credential = slot.open().unwrap();
        let publisher = OciRegistryPublisher {
            base_url: Url::parse(&mock.url()).unwrap(),
            timeout: Duration::from_secs(5),
        };
        let pushed = publisher
            .push(&ImagePublishRequest {
                registry_name: "freighter",
                repository: "0sec-labs/0security",
                layout: &layout,
                credential: &credential,
            })
            .unwrap();
        assert_eq!(pushed.digest, top);
        assert_eq!(pushed.manifests.len(), 2);
        publisher
            .tag(&ImageTagRequest {
                registry_name: "freighter",
                repository: "0sec-labs/0security",
                tag: "v0.2.0",
                digest: &top,
                media_type: layout.media_type(),
                manifest_bytes: layout.top_bytes(),
                credential: &credential,
            })
            .unwrap();
        assert_eq!(mock.tag_digest.lock().unwrap().as_deref(), Some(top.as_str()));
        mock.handle.join().unwrap();
        let requests = mock.requests.lock().unwrap();
        // Three manifests by digest (two platforms + the index), blobs, then HEAD/PUT/HEAD for the tag.
        let manifest_puts = requests
            .iter()
            .filter(|r| r.starts_with("PUT") && r.contains("/manifests/sha256:"))
            .count();
        assert_eq!(manifest_puts, 3, "{requests:?}");
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("HEAD")).count(),
            2,
            "{requests:?}"
        );
    }

    #[test]
    fn the_real_publisher_refuses_to_move_an_existing_tag() {
        let (_layout_dir, layout) = single_layout();
        let mock = spawn_mock_registry(Some("sha256:someone-else"), layout.top().digest.clone());
        let (_slot_dir, slot) = slot_fixture(0o400);
        let credential = slot.open().unwrap();
        let publisher = OciRegistryPublisher {
            base_url: Url::parse(&mock.url()).unwrap(),
            timeout: Duration::from_secs(5),
        };
        let err = publisher
            .tag(&ImageTagRequest {
                registry_name: "freighter",
                repository: "0sec-labs/0security",
                tag: "v0.2.0",
                digest: &layout.top().digest,
                media_type: layout.media_type(),
                manifest_bytes: layout.top_bytes(),
                credential: &credential,
            })
            .unwrap_err();
        assert!(matches!(err, ImagePublishError::TagImmutable { .. }), "{err}");
        mock.handle.join().unwrap();
    }

    // ---- image-tag recovery: the tag must be the release's, and the layout its digest ----

    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A repository holding the release commit for `recorded` (subject + digest line), the tag
    /// `v0.1.1` on it, and the signed evidence event that recorded the same digest.
    fn release_fixture(recorded: &ImageDigest) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        git(p, &["init", "-q", "-b", "main"]);
        git(p, &["config", "user.name", "t"]);
        git(p, &["config", "user.email", "t@example.invalid"]);
        git(p, &["config", "commit.gpgsign", "false"]);
        std::fs::write(p.join("README.md"), "x").unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "feat: init"]);
        std::fs::write(p.join("README.md"), "y").unwrap();
        git(p, &["add", "."]);
        let message = format!(
            "release(td): bump 0.1.0 → {}\n\nimage {}",
            recorded.tag.trim_start_matches('v'),
            recorded.render_full()
        );
        git(p, &["commit", "-q", "-m", &message]);
        git(p, &["tag", "-a", &recorded.tag, "-m", "release"]);
        // The evidence is written by the REAL signed-evidence sink, so the reader is tested against
        // the exact bytes production carries (a flattened SignedEvidence line), never a hand shape.
        let bump = crate::evidence::VersionBumpEvent::new(
            "td",
            "0.1.0",
            recorded.tag.trim_start_matches('v'),
            "patch",
            1,
        )
        .with_images(vec![recorded.clone()]);
        let event = crate::evidence::bump_evidence_event(&bump);
        let sink = caretaker_evidence::JsonlFileSink::open(
            p.join("evidence.jsonl"),
            caretaker_evidence::Signer::generate().unwrap(),
        )
        .unwrap();
        caretaker_evidence::EventSink::emit(&sink, &event);
        dir
    }

    fn recovery<'a>(
        repo: &'a Path,
        layout: &'a Path,
        slot_dir: &'a Path,
        publisher: &'a FakePublisher,
    ) -> ImageTagRecovery<'a> {
        ImageTagRecovery {
            package: "td",
            version: SemVer {
                major: 0,
                minor: 1,
                patch: 1,
            },
            repo_root: repo,
            evidence_path: None,
            layout_dir: Some(layout),
            publisher: Some(publisher),
            slot_dir: Some(slot_dir),
        }
    }

    fn recorded_from_layout(layout: &OciLayout) -> ImageDigest {
        ImageDigest {
            registry: "freighter".to_owned(),
            repository: "0sec-labs/0security".to_owned(),
            tag: "v0.1.1".to_owned(),
            digest: layout.top().digest.clone(),
            media_type: layout.media_type().to_owned(),
            manifests: layout.child_manifest_digests(),
        }
    }

    #[test]
    fn image_tag_writes_the_tag_when_the_release_and_the_layout_agree() {
        let (_layout_dir, layout) = single_layout();
        let recorded = recorded_from_layout(&layout);
        let repo = release_fixture(&recorded);
        let (_slot_dir, slot) = slot_fixture(0o400);
        let publisher = FakePublisher::default();
        let out = tag_image_layout(
            &[image_target()],
            &recovery(
                repo.path(),
                layout.root(),
                slot.path().parent().unwrap(),
                &publisher,
            ),
        )
        .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].digest, recorded.digest);
        assert_eq!(out[0].tag, "v0.1.1");
        // The fixture really is the sink's shape: flattened, with no `event` object.
        let evidence = std::fs::read_to_string(repo.path().join("evidence.jsonl")).unwrap();
        assert!(
            evidence.starts_with(r#"{"kind":"authorizer_verdict""#),
            "{evidence}"
        );
        assert!(!evidence.contains("\"event\":{"), "{evidence}");
        assert_eq!(
            publisher.tags.lock().unwrap().as_slice(),
            ["0sec-labs/0security:v0.1.1"]
        );
    }

    #[test]
    fn image_tag_refuses_when_the_git_tag_is_missing() {
        let (_layout_dir, layout) = single_layout();
        let recorded = recorded_from_layout(&layout);
        let repo = release_fixture(&recorded);
        git(repo.path(), &["tag", "-d", "v0.1.1"]);
        let (_slot_dir, slot) = slot_fixture(0o400);
        let publisher = FakePublisher::default();
        let err = tag_image_layout(
            &[image_target()],
            &recovery(
                repo.path(),
                layout.root(),
                slot.path().parent().unwrap(),
                &publisher,
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, ImageReleaseError::ImageTagTagMissing { .. }),
            "{err}"
        );
        assert!(publisher.tags.lock().unwrap().is_empty());
    }

    #[test]
    fn image_tag_refuses_a_tag_that_derefs_to_another_commit() {
        let (_layout_dir, layout) = single_layout();
        let recorded = recorded_from_layout(&layout);
        let repo = release_fixture(&recorded);
        // Move the tag back to the pre-release commit: it exists, but is not the release.
        git(
            repo.path(),
            &["tag", "-f", "-a", "v0.1.1", "-m", "moved", "HEAD~1"],
        );
        let (_slot_dir, slot) = slot_fixture(0o400);
        let publisher = FakePublisher::default();
        let err = tag_image_layout(
            &[image_target()],
            &recovery(
                repo.path(),
                layout.root(),
                slot.path().parent().unwrap(),
                &publisher,
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, ImageReleaseError::ImageTagCommitMismatch { .. }),
            "{err}"
        );
        assert!(publisher.tags.lock().unwrap().is_empty());
    }

    #[test]
    fn image_tag_refuses_a_layout_digest_the_release_never_recorded() {
        let (_layout_dir, layout) = single_layout();
        let mut recorded = recorded_from_layout(&layout);
        recorded.digest = format!("sha256:{}", "0".repeat(64));
        let repo = release_fixture(&recorded);
        let (_slot_dir, slot) = slot_fixture(0o400);
        let publisher = FakePublisher::default();
        let err = tag_image_layout(
            &[image_target()],
            &recovery(
                repo.path(),
                layout.root(),
                slot.path().parent().unwrap(),
                &publisher,
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, ImageReleaseError::ImageTagDigestMismatch { .. }),
            "{err}"
        );
        assert!(publisher.tags.lock().unwrap().is_empty());
    }

    #[test]
    fn image_tag_refuses_a_platform_set_the_release_never_recorded() {
        let (_layout_dir, layout) = single_layout();
        let mut recorded = recorded_from_layout(&layout);
        recorded.manifests = vec![format!("sha256:{}", "1".repeat(64))];
        let repo = release_fixture(&recorded);
        let (_slot_dir, slot) = slot_fixture(0o400);
        let publisher = FakePublisher::default();
        let err = tag_image_layout(
            &[image_target()],
            &recovery(
                repo.path(),
                layout.root(),
                slot.path().parent().unwrap(),
                &publisher,
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, ImageReleaseError::ImageTagDigestMismatch { .. }),
            "{err}"
        );
        assert!(publisher.tags.lock().unwrap().is_empty());
    }

    #[test]
    fn image_tag_refuses_when_the_signed_evidence_has_no_release_for_the_version() {
        let (_layout_dir, layout) = single_layout();
        let recorded = recorded_from_layout(&layout);
        let repo = release_fixture(&recorded);
        std::fs::remove_file(repo.path().join("evidence.jsonl")).unwrap();
        let (_slot_dir, slot) = slot_fixture(0o400);
        let publisher = FakePublisher::default();
        let err = tag_image_layout(
            &[image_target()],
            &recovery(
                repo.path(),
                layout.root(),
                slot.path().parent().unwrap(),
                &publisher,
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, ImageReleaseError::ImageTagNoEvidence { .. }),
            "{err}"
        );
        assert!(publisher.tags.lock().unwrap().is_empty());
    }
    #[test]
    fn image_tag_refuses_a_corrupted_evidence_line() {
        let (_layout_dir, layout) = single_layout();
        let recorded = recorded_from_layout(&layout);
        let repo = release_fixture(&recorded);
        // A truncated line: the sink never writes this, and the reader must refuse it typed
        // instead of skipping it and falling through to a tag write.
        std::fs::write(
            repo.path().join("evidence.jsonl"),
            "{\"kind\":\"authorizer_verdict\",\"reason\":\"from 0.1.0",
        )
        .unwrap();
        let (_slot_dir, slot) = slot_fixture(0o400);
        let publisher = FakePublisher::default();
        let err = tag_image_layout(
            &[image_target()],
            &recovery(
                repo.path(),
                layout.root(),
                slot.path().parent().unwrap(),
                &publisher,
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, ImageReleaseError::ImageTagEvidenceUnparseable { .. }),
            "{err}"
        );
        assert!(publisher.tags.lock().unwrap().is_empty());
    }
}
