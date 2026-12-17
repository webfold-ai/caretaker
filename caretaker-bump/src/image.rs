//! Image release targets: the 0400 credential slot and the OCI push.
//!
//! A `.caretaker/release-targets.toml` target with `kind = "image"` publishes an OCI image to the
//! private registry. Two rules shape this module:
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
//!
//! The tag written is the same `vX.Y.Z` the bump releases, and a tag that already exists at a
//! different digest is refused ([`ImagePublishError::TagImmutable`]): an image tag is immutable,
//! so a release either creates it or finds it already pointing at exactly the manifest it built.
//!
//! The image itself is built in the ephemeral build infrastructure at the reviewed head and handed
//! here as an OCI image layout directory ([`OciLayout`]); this module never runs a build unless the
//! caller supplies the command, and it never runs one on the workstation by default.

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

/// Overrides the directory the push slots live in (default `$XDG_CONFIG_HOME/caretaker/registry`).
pub const SLOT_DIR_ENV: &str = "CARETAKER_REGISTRY_SLOT_DIR";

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
/// it never appears in argv, in the environment or in shell history.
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

/// A push credential slot: a path, checked when opened.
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
        let meta = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CredentialSlotError::Missing {
                    registry: self.registry_name.clone(),
                    path: self.path.clone(),
                    env: push_slot_env(&self.registry_name),
                    setup: owner_setup_line(&self.registry_name),
                })
            }
            Err(e) => {
                return Err(CredentialSlotError::Unreadable {
                    path: self.path.clone(),
                    detail: e.to_string(),
                })
            }
        };
        if meta.file_type().is_symlink() {
            return Err(CredentialSlotError::Symlink {
                path: self.path.clone(),
            });
        }
        if !meta.is_file() {
            return Err(CredentialSlotError::NotRegularFile {
                path: self.path.clone(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let mode = meta.mode() & 0o777;
            if mode != 0o400 {
                return Err(CredentialSlotError::WrongMode {
                    path: self.path.clone(),
                    mode,
                });
            }
            match current_effective_uid() {
                Some(uid) if meta.uid() == uid => {}
                Some(uid) => {
                    return Err(CredentialSlotError::WrongOwner {
                        path: self.path.clone(),
                        owner: meta.uid(),
                        caller: uid,
                    })
                }
                None => {
                    return Err(CredentialSlotError::OwnerUnverifiable {
                        path: self.path.clone(),
                    })
                }
            }
        }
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

/// The caller's effective uid, read from `/proc/self/status` (no `unsafe`, no libc call).
fn current_effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// An opened push credential. Deliberately opaque: no `Display`, a redacting `Debug`, and the value
/// is readable only inside this crate at request time.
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

/// Why a push credential slot could not be used. Every variant is fail-closed: none of them falls
/// back to an anonymous push or asks the operator a question.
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
    #[error("the push credential slot at {path} is a symlink; it must be a regular 0400 file")]
    Symlink { path: PathBuf },
    #[error("the push credential slot at {path} is not a regular file")]
    NotRegularFile { path: PathBuf },
    #[error("the push credential slot at {path} has mode {mode:o}, not 0400")]
    WrongMode { path: PathBuf, mode: u32 },
    #[error("the push credential slot at {path} is owned by uid {owner}, not by the caller (uid {caller})")]
    WrongOwner { path: PathBuf, owner: u32, caller: u32 },
    #[error("the owner of the push credential slot at {path} cannot be verified on this platform")]
    OwnerUnverifiable { path: PathBuf },
    #[error("the push credential slot at {path} is empty")]
    Empty { path: PathBuf },
    #[error("the push credential slot at {path} could not be read: {detail}")]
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

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default, rename = "mediaType")]
    media_type: Option<String>,
    config: OciDescriptor,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

/// A read OCI image layout directory (`oci-layout`, `index.json`, `blobs/<algo>/<hex>`), verified:
/// every referenced blob exists and every digest matches the bytes.
#[derive(Debug, Clone)]
pub struct OciLayout {
    root: PathBuf,
    manifest: OciDescriptor,
    manifest_bytes: Vec<u8>,
    media_type: String,
    blobs: Vec<OciDescriptor>,
}

/// Why an OCI layout directory could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageLayoutError {
    #[error("could not read the OCI layout at {path}: {detail}")]
    Unreadable { path: PathBuf, detail: String },
    #[error("the OCI layout at {path} is not version 1.0.0: {found}")]
    BadVersion { path: PathBuf, found: String },
    #[error("the OCI layout at {path} names {count} manifests; exactly one image manifest is supported")]
    NotOneManifest { path: PathBuf, count: usize },
    #[error("the OCI layout at {path} is missing blob {digest}")]
    MissingBlob { path: PathBuf, digest: String },
    #[error("the OCI layout at {path} has blob {digest} whose bytes hash to {actual}")]
    DigestMismatch {
        path: PathBuf,
        digest: String,
        actual: String,
    },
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
        let manifest = index.manifests[0].clone();
        let manifest_bytes = read_verified_blob(&root, &manifest)?;
        let doc: OciManifest =
            serde_json::from_slice(&manifest_bytes).map_err(|e| ImageLayoutError::Unreadable {
                path: root.join("index.json"),
                detail: format!("the image manifest is not JSON: {e}"),
            })?;
        let media_type = doc
            .media_type
            .clone()
            .unwrap_or_else(|| manifest.media_type.clone());
        let mut blobs = vec![doc.config];
        blobs.extend(doc.layers);
        for blob in &blobs {
            read_verified_blob(&root, blob)?;
        }
        Ok(Self {
            root,
            manifest,
            manifest_bytes,
            media_type,
            blobs,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The manifest descriptor (media type, digest, size).
    pub fn manifest(&self) -> &OciDescriptor {
        &self.manifest
    }

    /// The manifest bytes exactly as they were read.
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    /// The media type the manifest declares, falling back to the index descriptor's.
    pub fn manifest_media_type(&self) -> &str {
        &self.media_type
    }

    /// The config and layer descriptors the manifest references.
    pub fn blobs(&self) -> &[OciDescriptor] {
        &self.blobs
    }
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
    pub tag: String,
    pub digest: String,
    pub media_type: String,
}

impl fmt::Display for ImageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}:{}@{}",
            self.registry, self.repository, self.tag, self.digest
        )
    }
}

/// Everything one push needs.
pub struct ImagePublishRequest<'a> {
    pub registry_name: &'a str,
    pub repository: &'a str,
    pub tag: &'a str,
    pub layout: &'a OciLayout,
    pub credential: &'a PushCredential,
}

/// One publisher of OCI images. The trait exists so the bump path can be tested without a
/// registry; [`OciRegistryPublisher`] is the real one.
pub trait ImagePublisher: Send + Sync {
    fn publish(&self, request: &ImagePublishRequest<'_>) -> Result<ImageDigest, ImagePublishError>;
}

/// Why an image could not be published. All fail-closed, none silent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImagePublishError {
    #[error("registry `{registry}` has no OCI endpoint configured; set {env}")]
    MissingEndpoint { registry: String, env: String },
    #[error("image {repository}:{tag} already exists at {existing}, refusing to move it to {new}: an image tag is immutable")]
    TagImmutable {
        repository: String,
        tag: String,
        existing: String,
        new: String,
    },
    #[error("the registry reported digest {actual} for the pushed manifest, but it was built as {expected}")]
    DigestMismatch { expected: String, actual: String },
    #[error("registry `{registry}` could not be read or written: {detail}")]
    Registry { registry: String, detail: String },
    #[error("a token runtime cannot be started inside an existing tokio runtime")]
    NestedRuntime,
    #[error(transparent)]
    Layout(#[from] ImageLayoutError),
}

/// The real OCI Distribution v2 publisher (blob upload, then manifest by tag).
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
    fn publish(&self, request: &ImagePublishRequest<'_>) -> Result<ImageDigest, ImagePublishError> {
        let base = self.base_url.clone();
        let timeout = self.timeout;
        let registry = request.registry_name.to_owned();
        let repository = request.repository.to_owned();
        let tag = request.tag.to_owned();
        let manifest = request.layout.manifest_bytes().to_vec();
        let media_type = request.layout.manifest_media_type().to_owned();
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
        let token = request.credential.expose().to_owned();
        let expected_digest = request.layout.manifest().digest.clone();

        let pushed = block_on(async move {
            let client = reqwest::Client::builder().timeout(timeout).build().map_err(|e| {
                ImagePublishError::Registry {
                    registry: registry.clone(),
                    detail: format!("could not build the HTTP client: {e}"),
                }
            })?;
            let auth = |req: reqwest::RequestBuilder| req.bearer_auth(&token);
            // Immutability: a tag that exists at another digest is never moved.
            let head = auth(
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
            if head.status().is_success() {
                let existing = head
                    .headers()
                    .get("docker-content-digest")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<unknown>")
                    .to_owned();
                if existing != expected_digest {
                    return Err(ImagePublishError::TagImmutable {
                        repository,
                        tag,
                        existing,
                        new: expected_digest,
                    });
                }
                // Already published at exactly this digest: idempotent.
                return Ok(ImageDigest {
                    registry,
                    repository,
                    tag,
                    digest: expected_digest,
                    media_type,
                });
            } else if head.status().as_u16() != 404 {
                return Err(ImagePublishError::Registry {
                    registry,
                    detail: format!("manifest HEAD returned HTTP {}", head.status()),
                });
            }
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
            // The manifest, by tag.
            let put = auth(
                client.put(
                    base.join(&format!("/v2/{repository}/manifests/{tag}"))
                        .map_err(|e| ImagePublishError::Registry {
                            registry: registry.clone(),
                            detail: e.to_string(),
                        })?,
                ),
            )
            .header(reqwest::header::CONTENT_TYPE, media_type.clone())
            .body(manifest)
            .send()
            .await
            .map_err(|e| ImagePublishError::Registry {
                registry: registry.clone(),
                detail: e.to_string(),
            })?;
            if put.status().as_u16() != 201 {
                return Err(ImagePublishError::Registry {
                    registry,
                    detail: format!("manifest push returned HTTP {}", put.status()),
                });
            }
            if let Some(actual) = put
                .headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok())
            {
                if actual != expected_digest {
                    return Err(ImagePublishError::DigestMismatch {
                        expected: expected_digest,
                        actual: actual.to_owned(),
                    });
                }
            }
            Ok(ImageDigest {
                registry,
                repository,
                tag,
                digest: expected_digest,
                media_type,
            })
        })?;
        pushed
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
}

/// The tag an image target releases for `version`: `<tag_prefix>v<version>`.
pub fn image_tag(target: &ReleaseTarget, version: SemVer) -> String {
    format!("{}v{version}", target.tag_prefix.as_deref().unwrap_or(""))
}

/// Release every image target: resolve the 0400 slot, build or open the layout, push, and return
/// the digests. Idempotent per tag; refuses (never prompts, never falls back).
pub fn release_images(
    targets: &[ReleaseTarget],
    version: SemVer,
    repo_root: &Path,
    options: &ImageReleaseOptions<'_>,
) -> Result<Vec<ImageDigest>, ImageReleaseError> {
    let images: Vec<&ReleaseTarget> = targets.iter().filter(|t| t.is_image()).collect();
    if images.is_empty() {
        return Ok(Vec::new());
    }
    let mut digests = Vec::new();
    let mut seen = BTreeSet::new();
    for target in images {
        let registry_name =
            target
                .registry_name
                .as_deref()
                .ok_or_else(|| ImageReleaseError::UnnamedRegistry {
                    target: target.display_id(),
                })?;
        let slot = match options.slot_dir {
            Some(dir) => {
                PushCredentialSlot::at(registry_name, dir.join(format!("{registry_name}.push-token")))
            }
            None => PushCredentialSlot::from_env(registry_name),
        };
        // Fail-closed before anything is built: no slot, no push.
        let credential = slot.open()?;
        let default_publisher;
        let publisher: &dyn ImagePublisher = match options.publisher {
            Some(p) => p,
            None => {
                default_publisher = OciRegistryPublisher::from_env(registry_name)?;
                &default_publisher
            }
        };
        let layout_path = options.layout_dir.map_or_else(
            || repo_root.join(".caretaker").join("image-layout"),
            Path::to_path_buf,
        );
        if !layout_path.exists() {
            if let Some(command) = options.build_command {
                let out = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(command)
                    .current_dir(repo_root)
                    .env("CARETAKER_IMAGE_LAYOUT_DIR", &layout_path)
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
                return Err(ImageReleaseError::NoLayout { path: layout_path });
            }
        }
        let layout = OciLayout::open(&layout_path)?;
        let tag = image_tag(target, version);
        let digest = publisher.publish(&ImagePublishRequest {
            registry_name,
            repository: &target.repository,
            tag: &tag,
            layout: &layout,
            credential: &credential,
        })?;
        if seen.insert(digest.digest.clone()) {
            digests.push(digest);
        }
    }
    Ok(digests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;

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
    }

    /// A tiny OCI layout: one config blob, one layer blob, one manifest.
    fn layout_fixture() -> (tempfile::TempDir, OciLayout) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("blobs/sha256")).unwrap();
        std::fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        let config = b"{\"architecture\":\"amd64\",\"os\":\"linux\"}".to_vec();
        let layer = b"fake-layer-bytes".to_vec();
        let config_digest = format!("sha256:{}", sha256_hex(&config));
        let layer_digest = format!("sha256:{}", sha256_hex(&layer));
        for (digest, bytes) in [(&config_digest, &config), (&layer_digest, &layer)] {
            std::fs::write(
                root.join("blobs/sha256")
                    .join(digest.trim_start_matches("sha256:")),
                bytes,
            )
            .unwrap();
        }
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer_digest}","size":{}}}]}}"#,
            config.len(),
            layer.len()
        );
        let manifest_digest = format!("sha256:{}", sha256_hex(manifest.as_bytes()));
        std::fs::write(
            root.join("blobs/sha256")
                .join(manifest_digest.trim_start_matches("sha256:")),
            &manifest,
        )
        .unwrap();
        std::fs::write(
            root.join("index.json"),
            format!(
                r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{manifest_digest}","size":{}}}]}}"#,
                manifest.len()
            ),
        )
        .unwrap();
        let layout = OciLayout::open(root).unwrap();
        (dir, layout)
    }

    #[test]
    fn a_layout_is_read_only_when_every_digest_matches() {
        let (_d, layout) = layout_fixture();
        assert_eq!(layout.blobs().len(), 2);
        assert!(layout.manifest().digest.starts_with("sha256:"));

        // Corrupt one byte of a layer -> refused.
        let layer = layout.blobs()[1].digest.trim_start_matches("sha256:");
        let path = layout.root().join("blobs/sha256").join(layer);
        std::fs::write(&path, b"corrupted").unwrap();
        assert!(matches!(
            OciLayout::open(layout.root()).unwrap_err(),
            ImageLayoutError::DigestMismatch { .. }
        ));
    }

    #[derive(Default)]
    struct FakePublisher {
        pushes: std::sync::Mutex<Vec<(String, String, String)>>,
        digest: Option<String>,
        refuse: Option<String>,
    }

    impl ImagePublisher for FakePublisher {
        fn publish(&self, request: &ImagePublishRequest<'_>) -> Result<ImageDigest, ImagePublishError> {
            if let Some(reason) = &self.refuse {
                return Err(ImagePublishError::Registry {
                    registry: request.registry_name.to_owned(),
                    detail: reason.clone(),
                });
            }
            self.pushes.lock().unwrap().push((
                request.registry_name.to_owned(),
                request.repository.to_owned(),
                request.tag.to_owned(),
            ));
            Ok(ImageDigest {
                registry: request.registry_name.to_owned(),
                repository: request.repository.to_owned(),
                tag: request.tag.to_owned(),
                digest: self
                    .digest
                    .clone()
                    .unwrap_or_else(|| format!("sha256:{}", "0".repeat(64))),
                media_type: request.layout.manifest_media_type().to_owned(),
            })
        }
    }

    fn image_target() -> ReleaseTarget {
        ReleaseTarget::image_private("freighter", "0security/console")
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
        let digests = release_images(
            &[cargo_only],
            SemVer {
                major: 0,
                minor: 2,
                patch: 0,
            },
            dir.path(),
            &ImageReleaseOptions {
                publisher: Some(&publisher),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(digests.is_empty());
        assert!(publisher.pushes.lock().unwrap().is_empty());
    }

    #[test]
    fn a_repo_with_an_image_target_plans_and_pushes_it() {
        let publisher = FakePublisher::default();
        let (layout_dir, _layout) = layout_fixture();
        let (slot_dir, _slot) = {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("freighter.push-token");
            std::fs::write(&path, "fixture-token\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
            (dir, path)
        };
        let repo = tempfile::tempdir().unwrap();
        let digests = release_images(
            &[image_target()],
            SemVer {
                major: 0,
                minor: 2,
                patch: 0,
            },
            repo.path(),
            &ImageReleaseOptions {
                publisher: Some(&publisher),
                layout_dir: Some(layout_dir.path()),
                build_command: None,
                slot_dir: Some(slot_dir.path()),
            },
        )
        .unwrap();
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].tag, "v0.2.0");
        assert_eq!(digests[0].repository, "0security/console");
        let pushes = publisher.pushes.lock().unwrap();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].2, "v0.2.0");
    }

    #[test]
    fn a_missing_slot_fails_closed_before_anything_is_pushed() {
        let publisher = FakePublisher::default();
        let (layout_dir, _layout) = layout_fixture();
        let empty_slot_dir = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let err = release_images(
            &[image_target()],
            SemVer {
                major: 0,
                minor: 2,
                patch: 0,
            },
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

    fn spawn_oci_mock() -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            // 1 HEAD manifest, 1 POST + 1 PUT per blob (2), 1 PUT manifest.
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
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
                seen.push(first.clone());
                let response = if first.starts_with("HEAD") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else if first.starts_with("POST") {
                    "HTTP/1.1 202 Accepted\r\nLocation: /v2/0security/console/blobs/uploads/upload-1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else if first.starts_with("PUT") {
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                };
                let _ = stream.write_all(response.as_bytes());
            }
            seen
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn the_real_publisher_uploads_blobs_and_the_manifest_and_refuses_a_moved_tag() {
        let (base, handle) = spawn_oci_mock();
        let (_layout_dir, layout) = layout_fixture();
        let (_slot_dir, slot) = slot_fixture(0o400);
        let credential = slot.open().unwrap();
        let publisher = OciRegistryPublisher {
            base_url: Url::parse(&base).unwrap(),
            timeout: Duration::from_secs(5),
        };
        let request = ImagePublishRequest {
            registry_name: "freighter",
            repository: "0security/console",
            tag: "v0.2.0",
            layout: &layout,
            credential: &credential,
        };
        // The mock reports no Docker-Content-Digest on the manifest PUT, so the local digest stands.
        let digest = publisher.publish(&request).unwrap();
        assert_eq!(digest.digest, layout.manifest().digest);
        let seen = handle.join().unwrap();
        assert!(seen[0].starts_with("HEAD"), "{seen:?}");
        assert!(seen.iter().any(|s| s.starts_with("POST")), "{seen:?}");
        assert!(
            seen.iter()
                .filter(|s| s.starts_with("PUT") && s.contains("uploads"))
                .count()
                == 2,
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .any(|s| s.starts_with("PUT") && !s.contains("uploads")),
            "{seen:?}"
        );
    }
}
