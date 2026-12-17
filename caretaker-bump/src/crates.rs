//! Crate release targets: the `cargo publish` step at `apply`.
//!
//! A `.caretaker/release-targets.toml` target with `kind = "crate"` (the default) on the private
//! registry with `api = "cargo"` is published with `cargo publish` when the release is applied. The
//! rules that shape this module:
//!
//! 1. **The credential is read only through cargo's credential provider.** caretaker never reads
//!    the token: it requires `CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER` to be configured and
//!    hands cargo the provider's name. The token is produced by the provider in the runner image at
//!    request time; it is never in argv, a repository file, chat, or an environment value caretaker
//!    reads or prints. A missing provider is a typed refusal **before any build or publish**.
//! 2. **A published version is never moved.** The registry guard already refuses a published
//!    version *ahead* of history (Rule a, unwaivable); this step additionally refuses the exact
//!    version when the registry already holds it, before uploading anything.
//! 3. **The publish happens before the release commit**, so the crate name, version and digest can
//!    be recorded in the commit body and the signed evidence. A failed publish therefore leaves no
//!    release commit and no tag - there is nothing in git to unwind. A crate cannot be unpublished,
//!    so a failure *after* a successful publish (e.g. the commit step) is reported as what it is.
//! 4. **The digest is the packaged artefact's.** cargo writes
//!    `<target-dir>/package/<name>-<version>.crate`; its sha256 is the same checksum the registry
//!    index records, so the receipt identifies the published bytes.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::registry::{
    parse_published_semver, registry_env_name, PrivateRegistryApi, RegistryCheckReport, RegistryKind,
    ReleaseTarget,
};
use crate::version::SemVer;

/// Suffix of cargo's credential-provider variable: `freighter` ->
/// `CARGO_REGISTRIES_FREIGHTER_CREDENTIAL_PROVIDER`.
pub const CREDENTIAL_PROVIDER_ENV_SUFFIX: &str = "CREDENTIAL_PROVIDER";

/// Suffix of cargo's registry index variable: `CARGO_REGISTRIES_FREIGHTER_INDEX`.
pub const INDEX_ENV_SUFFIX: &str = "INDEX";

/// The cargo registry environment variable for `registry_name` and `suffix`
/// (`CARGO_REGISTRIES_<NAME>_<SUFFIX>`).
pub fn cargo_registry_env(registry_name: &str, suffix: &str) -> String {
    format!("CARGO_REGISTRIES_{}_{suffix}", registry_env_name(registry_name))
}

/// The credential-provider variable for `registry_name`.
pub fn credential_provider_env(registry_name: &str) -> String {
    cargo_registry_env(registry_name, CREDENTIAL_PROVIDER_ENV_SUFFIX)
}

/// The registry-index variable for `registry_name`.
pub fn index_env(registry_name: &str) -> String {
    cargo_registry_env(registry_name, INDEX_ENV_SUFFIX)
}

/// One published crate: what the release commit body and the signed evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrateReceipt {
    /// The named registry, e.g. `freighter` (never its address).
    pub registry: String,
    pub name: String,
    pub version: String,
    /// sha256 of the packaged `.crate`, prefixed `sha256:`.
    pub digest: String,
}

impl CrateReceipt {
    /// The record that goes into the release commit body and the evidence detail.
    pub fn render_full(&self) -> String {
        format!("{}/{}@{} {}", self.registry, self.name, self.version, self.digest)
    }
}

impl fmt::Display for CrateReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render_full())
    }
}

/// Everything one crate publish needs. `index_url` and `credential_provider` are configuration
/// values (never the token): the index address and the name of the provider cargo will run.
pub struct CratePublishRequest<'a> {
    pub registry_name: &'a str,
    pub crate_name: &'a str,
    pub version: SemVer,
    pub manifest_path: &'a Path,
    /// The checkout the manifest lives in; the dirty check runs here.
    pub repo_root: &'a Path,
    pub index_url: &'a str,
    pub credential_provider: &'a str,
    pub target_dir: &'a Path,
    pub cargo: &'a Path,
}

/// One publisher of crates. The trait exists so the apply path can be tested without a registry;
/// [`CargoRegistryPublisher`] is the real one.
pub trait CratePublisher: Send + Sync {
    fn publish(&self, request: &CratePublishRequest<'_>) -> Result<CrateReceipt, CrateReleaseError>;
}

/// How `kind = "crate"` targets are released (publisher and the configuration overrides tests use).
#[derive(Clone, Copy, Default)]
pub struct CrateReleaseOptions<'a> {
    /// The publisher; `None` uses [`CargoRegistryPublisher`].
    pub publisher: Option<&'a dyn CratePublisher>,
    /// Override the registry index URL (defaults to `CARGO_REGISTRIES_<NAME>_INDEX`).
    pub index_url: Option<&'a str>,
    /// Override the credential-provider value (defaults to
    /// `CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER`). `Some("")` means explicitly absent and is
    /// refused exactly like an unset variable.
    pub credential_provider: Option<&'a str>,
    /// Override the cargo binary (tests).
    pub cargo: Option<&'a Path>,
    /// Override the target directory the packaged `.crate` is read from (tests).
    pub target_dir: Option<&'a Path>,
}

impl fmt::Debug for CrateReleaseOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrateReleaseOptions")
            .field("publisher", &self.publisher.map(|_| "<publisher>"))
            .field("index_url", &self.index_url)
            .field(
                "credential_provider",
                &self.credential_provider.map(|_| "<provider>"),
            )
            .field("cargo", &self.cargo)
            .field("target_dir", &self.target_dir)
            .finish()
    }
}

/// Why a crate target could not be published. Every variant is fail-closed: none falls back to an
/// unauthenticated publish or asks the operator a question.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CrateReleaseError {
    #[error("crate target {target} has no registry_name")]
    UnnamedRegistry { target: String },
    #[error(
        "credential provider is not configured for `{registry}`: set {env} in the runner image; \
         the token is read only through that provider, never from argv, chat or an environment \
         value caretaker reads"
    )]
    MissingCredentialProvider { registry: String, env: String },
    #[error(
        "the cargo registry index for `{registry}` is not configured: set {env} (deployment \
         configuration, never a repository file)"
    )]
    MissingIndex { registry: String, env: String },
    #[error(
        "crate {name} {version} is already published to `{registry}`; a published version is never \
         moved"
    )]
    AlreadyPublished {
        registry: String,
        name: String,
        version: String,
    },
    #[error("cargo publish failed for {name} {version}: {detail}")]
    PublishFailed {
        name: String,
        version: String,
        detail: String,
    },
    #[error("the packaged crate {name} {version} was not found at {path}; cannot record its digest")]
    PackageArtifactMissing {
        name: String,
        version: String,
        path: PathBuf,
    },
    #[error("the packaged crate at {path} could not be read: {detail}")]
    PackageArtifactUnreadable { path: PathBuf, detail: String },
    #[error(
        "the manifest at {path} carries version {found}, not the release version {expected}; \
         refusing to publish a version the receipt would not name"
    )]
    ManifestVersionMismatch {
        path: PathBuf,
        found: String,
        expected: String,
    },
    #[error("the manifest at {path} has no [workspace.package] or [package] version")]
    ManifestVersionMissing { path: PathBuf },
    #[error("the manifest at {path} could not be read: {detail}")]
    ManifestUnreadable { path: PathBuf, detail: String },
    #[error(
        "the checkout at {repo} has an uncommitted change this release did not make: {path}; \
         the `--allow-dirty` allowance covers only the staged release manifest {manifest} and its \
         Cargo.lock/Cargo.toml.orig companions"
    )]
    UnexpectedDirty {
        repo: PathBuf,
        path: PathBuf,
        manifest: PathBuf,
    },
    #[error("could not read the git working-tree state at {repo}: {detail}")]
    DirtyCheckFailed { repo: PathBuf, detail: String },
    #[error("the manifest {path} is not inside the repository {repo}")]
    ManifestOutsideRepo { path: PathBuf, repo: PathBuf },
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value.map(str::trim).filter(|v| !v.is_empty()).map(str::to_owned)
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().and_then(|v| non_empty(Some(&v)))
}

/// The target directory cargo packages into: the explicit override, else `CARGO_TARGET_DIR`, else
/// `<repo_root>/target`.
fn resolve_target_dir(repo_root: &Path, options: &CrateReleaseOptions<'_>) -> PathBuf {
    if let Some(dir) = options.target_dir {
        return dir.to_path_buf();
    }
    if let Some(dir) = env_non_empty("CARGO_TARGET_DIR") {
        return PathBuf::from(dir);
    }
    repo_root.join("target")
}

/// The crate targets this step publishes: `kind = "crate"` on the private Cargo registry.
fn crate_targets(targets: &[ReleaseTarget]) -> Vec<&ReleaseTarget> {
    targets
        .iter()
        .filter(|t| {
            t.is_crate() && t.registry == RegistryKind::Private && t.api == Some(PrivateRegistryApi::Cargo)
        })
        .collect()
}

/// Whether any configured target would be published by [`release_crates`].
pub fn has_crate_targets(targets: &[ReleaseTarget]) -> bool {
    !crate_targets(targets).is_empty()
}

/// The version the manifest at `path` declares for the package: `[workspace.package]` first (what
/// the bump rewrites), then `[package]`. Read at publish time so the receipt names the version the
/// manifest actually carries, never `plan.next` alone.
pub fn manifest_version(path: &Path) -> Result<SemVer, CrateReleaseError> {
    let text = std::fs::read_to_string(path).map_err(|e| CrateReleaseError::ManifestUnreadable {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })?;
    let doc: toml::Value =
        text.parse()
            .map_err(|e: toml::de::Error| CrateReleaseError::ManifestUnreadable {
                path: path.to_path_buf(),
                detail: e.to_string(),
            })?;
    let raw = doc
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .or_else(|| doc.get("package").and_then(|p| p.get("version")))
        .and_then(toml::Value::as_str);
    let Some(raw) = raw else {
        return Err(CrateReleaseError::ManifestVersionMissing {
            path: path.to_path_buf(),
        });
    };
    SemVer::parse(raw).map_err(|e| CrateReleaseError::ManifestUnreadable {
        path: path.to_path_buf(),
        detail: format!("version {raw:?} is not semver: {e}"),
    })
}

/// Whether cargo may package a working tree that differs from HEAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirtyAllowance {
    /// No dirty path: no `--allow-dirty`.
    Clean,
    /// Exactly the staged release manifest (and its expected companions): `--allow-dirty`.
    AllowDirty,
}

impl DirtyAllowance {
    pub const fn allows_dirty(self) -> bool {
        matches!(self, Self::AllowDirty)
    }
}

/// The dirty paths `git status` reports for `repo_root`, repo-relative.
fn git_dirty_paths(repo_root: &Path) -> Result<std::collections::BTreeSet<PathBuf>, CrateReleaseError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=all"])
        .output()
        .map_err(|e| CrateReleaseError::DirtyCheckFailed {
            repo: repo_root.to_path_buf(),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(CrateReleaseError::DirtyCheckFailed {
            repo: repo_root.to_path_buf(),
            detail: caretaker_domain::redact::redact_text(String::from_utf8_lossy(&out.stderr).trim()),
        });
    }
    let mut dirty = std::collections::BTreeSet::new();
    let mut fields = out.stdout.split(|b| *b == 0).filter(|f| !f.is_empty());
    while let Some(field) = fields.next() {
        if field.len() < 4 {
            continue;
        }
        let status = &field[..2];
        let path = &field[3..];
        dirty.insert(PathBuf::from(String::from_utf8_lossy(path).into_owned()));
        // A rename/copy record carries the original path as the next NUL field.
        if status.contains(&b'R') || status.contains(&b'C') {
            let _ = fields.next();
        }
    }
    Ok(dirty)
}

fn repo_relative(repo_root: &Path, path: &Path) -> Result<PathBuf, CrateReleaseError> {
    let root = std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let full = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    full.strip_prefix(&root)
        .map(Path::to_path_buf)
        .map_err(|_| CrateReleaseError::ManifestOutsideRepo {
            path: path.to_path_buf(),
            repo: repo_root.to_path_buf(),
        })
}

/// The narrow dirty allowance for a publish: `--allow-dirty` only when the dirty set is exactly the
/// staged release manifest (plus a `Cargo.lock` or `Cargo.toml.orig` companion). Any other dirty
/// path is a typed refusal before the publish - never a blanket allowance.
pub fn dirty_allowance(repo_root: &Path, manifest_path: &Path) -> Result<DirtyAllowance, CrateReleaseError> {
    let dirty = git_dirty_paths(repo_root)?;
    if dirty.is_empty() {
        return Ok(DirtyAllowance::Clean);
    }
    let manifest = repo_relative(repo_root, manifest_path)?;
    let allowed: std::collections::BTreeSet<PathBuf> = [
        manifest.clone(),
        manifest.with_file_name("Cargo.lock"),
        PathBuf::from(format!("{}.orig", manifest.display())),
    ]
    .into_iter()
    .collect();
    // The allowance is for the release manifest; a dirty companion alone does not earn it.
    if !dirty.contains(&manifest) {
        let path = dirty.iter().next().cloned().unwrap_or_default();
        return Err(CrateReleaseError::UnexpectedDirty {
            repo: repo_root.to_path_buf(),
            path,
            manifest,
        });
    }
    if let Some(path) = dirty.iter().find(|p| !allowed.contains(*p)) {
        return Err(CrateReleaseError::UnexpectedDirty {
            repo: repo_root.to_path_buf(),
            path: path.clone(),
            manifest,
        });
    }
    Ok(DirtyAllowance::AllowDirty)
}

/// The argv of one `cargo publish`. `--allow-dirty` is present only for a
/// [`DirtyAllowance::AllowDirty`].
pub fn publish_args(request: &CratePublishRequest<'_>, allowance: DirtyAllowance) -> Vec<String> {
    let mut args = vec![
        "publish".to_owned(),
        "--registry".to_owned(),
        request.registry_name.to_owned(),
        "--package".to_owned(),
        request.crate_name.to_owned(),
        "--manifest-path".to_owned(),
        request.manifest_path.display().to_string(),
        "--target-dir".to_owned(),
        request.target_dir.display().to_string(),
    ];
    if allowance.allows_dirty() {
        args.push("--allow-dirty".to_owned());
    }
    args
}

/// Refuse a crate version the registry already holds, before any upload. The registry guard
/// already refuses a published version *ahead* of history (Rule a, unwaivable); a published
/// version *equal* to the one being released is just as immovable.
pub fn refuse_already_published(
    report: &RegistryCheckReport,
    version: SemVer,
) -> Result<(), CrateReleaseError> {
    for target in &report.targets {
        if !target.target.is_crate() || target.target.registry != RegistryKind::Private {
            continue;
        }
        for published in &target.published_versions {
            if parse_published_semver(published, "") == Some(version) {
                return Err(CrateReleaseError::AlreadyPublished {
                    registry: target
                        .target
                        .registry_name
                        .clone()
                        .unwrap_or_else(|| target.target.registry.to_string()),
                    name: target.target.repository.clone(),
                    version: version.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Publish every crate target, in configuration order (a dependency before its consumer).
///
/// The credential provider and the registry index are resolved for *every* target before the
/// first publish, so a missing configuration refuses fail-closed before anything is built.
#[tracing::instrument(err, skip(targets, options))]
pub fn release_crates(
    targets: &[ReleaseTarget],
    version: SemVer,
    repo_root: &Path,
    manifest_path: &Path,
    options: &CrateReleaseOptions<'_>,
) -> Result<Vec<CrateReceipt>, CrateReleaseError> {
    let targets = crate_targets(targets);
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    struct Resolved<'a> {
        target: &'a ReleaseTarget,
        registry_name: String,
        index_url: String,
        credential_provider: String,
    }

    let mut resolved = Vec::with_capacity(targets.len());
    let mut seen = std::collections::BTreeSet::new();
    for target in targets {
        let registry_name =
            target
                .registry_name
                .clone()
                .ok_or_else(|| CrateReleaseError::UnnamedRegistry {
                    target: target.display_id(),
                })?;
        if !seen.insert(target.repository.clone()) {
            continue;
        }
        let provider_env = credential_provider_env(&registry_name);
        let credential_provider = match options.credential_provider {
            Some(value) => non_empty(Some(value)),
            None => env_non_empty(&provider_env),
        }
        .ok_or_else(|| CrateReleaseError::MissingCredentialProvider {
            registry: registry_name.clone(),
            env: provider_env,
        })?;
        let index_name = index_env(&registry_name);
        let index_url = match options.index_url {
            Some(value) => non_empty(Some(value)),
            None => env_non_empty(&index_name),
        }
        .ok_or_else(|| CrateReleaseError::MissingIndex {
            registry: registry_name.clone(),
            env: index_name,
        })?;
        resolved.push(Resolved {
            target,
            registry_name,
            index_url,
            credential_provider,
        });
    }

    let target_dir = resolve_target_dir(repo_root, options);
    let cargo = options
        .cargo
        .map_or_else(|| PathBuf::from("cargo"), Path::to_path_buf);
    let default_publisher = CargoRegistryPublisher;
    let publisher: &dyn CratePublisher = options.publisher.unwrap_or(&default_publisher);

    let mut receipts = Vec::with_capacity(resolved.len());
    for item in resolved {
        let request = CratePublishRequest {
            registry_name: &item.registry_name,
            crate_name: &item.target.repository,
            version,
            manifest_path,
            repo_root,
            index_url: &item.index_url,
            credential_provider: &item.credential_provider,
            target_dir: &target_dir,
            cargo: &cargo,
        };
        receipts.push(publisher.publish(&request)?);
    }
    Ok(receipts)
}

/// The real publisher: `cargo publish` for one crate, then the packaged artefact's digest.
#[derive(Debug, Default, Clone, Copy)]
pub struct CargoRegistryPublisher;

impl CargoRegistryPublisher {
    pub fn new() -> Self {
        Self
    }
}

impl CratePublisher for CargoRegistryPublisher {
    fn publish(&self, request: &CratePublishRequest<'_>) -> Result<CrateReceipt, CrateReleaseError> {
        // The uploaded version is the manifest's, not the caller's claim: cargo packages what is
        // on disk. Refuse before running cargo when they disagree - the receipt would otherwise
        // name a version that was never uploaded.
        let manifest_version = manifest_version(request.manifest_path)?;
        if manifest_version != request.version {
            return Err(CrateReleaseError::ManifestVersionMismatch {
                path: request.manifest_path.to_path_buf(),
                found: manifest_version.to_string(),
                expected: request.version.to_string(),
            });
        }
        let version = manifest_version.to_string();
        // The staged manifest is uncommitted, so cargo's package dirty check would refuse it.
        // The allowance is narrow: only the release manifest (and its expected companions).
        let allowance = dirty_allowance(request.repo_root, request.manifest_path)?;
        let output = Command::new(request.cargo)
            .args(publish_args(request, allowance))
            // The registry address is deployment configuration. The credential provider is the
            // only credential path: cargo runs it and reads the token from it, caretaker never
            // does. Neither value is the token.
            .env(index_env(request.registry_name), request.index_url)
            .env(
                credential_provider_env(request.registry_name),
                request.credential_provider,
            )
            .output()
            .map_err(|e| CrateReleaseError::PublishFailed {
                name: request.crate_name.to_owned(),
                version: version.clone(),
                detail: format!("could not run cargo: {e}"),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(CrateReleaseError::PublishFailed {
                name: request.crate_name.to_owned(),
                version,
                detail: format!(
                    "cargo exited {}: {}",
                    output.status,
                    caretaker_domain::redact::redact_text(stderr.trim())
                ),
            });
        }
        let artifact = request
            .target_dir
            .join("package")
            .join(format!("{}-{version}.crate", request.crate_name));
        let bytes = std::fs::read(&artifact).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CrateReleaseError::PackageArtifactMissing {
                    name: request.crate_name.to_owned(),
                    version: version.clone(),
                    path: artifact.clone(),
                }
            } else {
                CrateReleaseError::PackageArtifactUnreadable {
                    path: artifact.clone(),
                    detail: e.to_string(),
                }
            }
        })?;
        Ok(CrateReceipt {
            registry: request.registry_name.to_owned(),
            name: request.crate_name.to_owned(),
            version,
            digest: format!("sha256:{}", hex::encode(Sha256::digest(&bytes))),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{
        check_registry, parse_release_targets, PublishedInventory, RegistryReadError, RegistrySource,
    };
    use std::sync::Mutex;

    fn crate_target() -> ReleaseTarget {
        ReleaseTarget::private("freighter", PrivateRegistryApi::Cargo, "wirefold")
    }

    struct FakeSource(PublishedInventory);

    impl RegistrySource for FakeSource {
        fn fetch_published(&self, _target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
            Ok(self.0.clone())
        }
    }

    struct RecordingPublisher {
        calls: Mutex<Vec<String>>,
        fail: bool,
    }

    impl CratePublisher for RecordingPublisher {
        fn publish(&self, request: &CratePublishRequest<'_>) -> Result<CrateReceipt, CrateReleaseError> {
            self.calls.lock().unwrap().push(format!(
                "{}@{} via {}",
                request.crate_name,
                request.version,
                credential_provider_env(request.registry_name)
            ));
            if self.fail {
                return Err(CrateReleaseError::PublishFailed {
                    name: request.crate_name.to_owned(),
                    version: request.version.to_string(),
                    detail: "registry refused".to_owned(),
                });
            }
            Ok(CrateReceipt {
                registry: request.registry_name.to_owned(),
                name: request.crate_name.to_owned(),
                version: request.version.to_string(),
                digest: "sha256:aa".to_owned(),
            })
        }
    }

    fn options<'a>(publisher: &'a RecordingPublisher) -> CrateReleaseOptions<'a> {
        CrateReleaseOptions {
            publisher: Some(publisher),
            index_url: Some("sparse+https://registry.invalid/index/"),
            credential_provider: Some("cargo:token-from-stdin"),
            cargo: None,
            target_dir: None,
        }
    }

    #[test]
    fn a_crate_target_parses_as_kind_crate_and_the_old_cargo_spelling_still_does() {
        let cfg = parse_release_targets(
            "[[target]]\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"cargo\"\nrepository = \"wirefold\"\n",
            "fixture",
        )
        .unwrap();
        assert_eq!(cfg.targets[0].kind, crate::registry::TargetKind::Crate);
        assert!(cfg.targets[0].is_crate());
        let cfg = parse_release_targets(
            "[[target]]\nkind = \"cargo\"\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"cargo\"\nrepository = \"wirefold\"\n",
            "fixture",
        )
        .unwrap();
        assert!(cfg.targets[0].is_crate());
    }

    #[test]
    fn the_publish_order_is_the_configuration_order() {
        let targets = vec![
            ReleaseTarget::private("freighter", PrivateRegistryApi::Cargo, "wirefold_derive"),
            ReleaseTarget::private("freighter", PrivateRegistryApi::Cargo, "wirefold"),
        ];
        let publisher = RecordingPublisher {
            calls: Mutex::new(Vec::new()),
            fail: false,
        };
        let receipts = release_crates(
            &targets,
            SemVer {
                major: 0,
                minor: 4,
                patch: 1,
            },
            Path::new("/repo"),
            Path::new("/repo/Cargo.toml"),
            &options(&publisher),
        )
        .unwrap();
        assert_eq!(receipts.len(), 2);
        let calls = publisher.calls.lock().unwrap().clone();
        assert_eq!(
            calls[0],
            "wirefold_derive@0.4.1 via CARGO_REGISTRIES_FREIGHTER_CREDENTIAL_PROVIDER"
        );
        assert_eq!(
            calls[1],
            "wirefold@0.4.1 via CARGO_REGISTRIES_FREIGHTER_CREDENTIAL_PROVIDER"
        );
    }

    #[test]
    fn a_missing_credential_provider_is_refused_before_any_publish() {
        let targets = vec![crate_target()];
        let publisher = RecordingPublisher {
            calls: Mutex::new(Vec::new()),
            fail: false,
        };
        let opts = CrateReleaseOptions {
            publisher: Some(&publisher),
            index_url: Some("sparse+https://registry.invalid/index/"),
            credential_provider: Some(""),
            cargo: None,
            target_dir: None,
        };
        let err = release_crates(
            &targets,
            SemVer {
                major: 0,
                minor: 4,
                patch: 1,
            },
            Path::new("/repo"),
            Path::new("/repo/Cargo.toml"),
            &opts,
        )
        .unwrap_err();
        assert!(
            matches!(err, CrateReleaseError::MissingCredentialProvider { .. }),
            "{err}"
        );
        assert!(publisher.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_missing_index_is_refused_before_any_publish() {
        let targets = vec![crate_target()];
        let publisher = RecordingPublisher {
            calls: Mutex::new(Vec::new()),
            fail: false,
        };
        let opts = CrateReleaseOptions {
            publisher: Some(&publisher),
            index_url: Some(""),
            credential_provider: Some("cargo:token-from-stdin"),
            cargo: None,
            target_dir: None,
        };
        let err = release_crates(
            &targets,
            SemVer {
                major: 1,
                minor: 0,
                patch: 0,
            },
            Path::new("/repo"),
            Path::new("/repo/Cargo.toml"),
            &opts,
        )
        .unwrap_err();
        assert!(matches!(err, CrateReleaseError::MissingIndex { .. }), "{err}");
        assert!(publisher.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_failed_publish_is_a_typed_error() {
        let targets = vec![crate_target()];
        let publisher = RecordingPublisher {
            calls: Mutex::new(Vec::new()),
            fail: true,
        };
        let err = release_crates(
            &targets,
            SemVer {
                major: 1,
                minor: 0,
                patch: 0,
            },
            Path::new("/repo"),
            Path::new("/repo/Cargo.toml"),
            &options(&publisher),
        )
        .unwrap_err();
        assert!(matches!(err, CrateReleaseError::PublishFailed { .. }), "{err}");
    }

    #[test]
    fn an_already_published_exact_version_is_refused_before_any_upload() {
        let target = crate_target();
        let source = FakeSource(PublishedInventory::from_versions(["0.4.1"]));
        let report = check_registry(
            &[target],
            SemVer {
                major: 0,
                minor: 4,
                patch: 1,
            },
            &std::collections::BTreeSet::new(),
            &source,
        );
        let err = refuse_already_published(
            &report,
            SemVer {
                major: 0,
                minor: 4,
                patch: 1,
            },
        )
        .unwrap_err();
        assert!(matches!(err, CrateReleaseError::AlreadyPublished { .. }), "{err}");
    }

    #[test]
    fn an_already_published_higher_version_is_the_unwaivable_guard_refusal() {
        let target = crate_target();
        let source = FakeSource(PublishedInventory::from_versions(["0.5.0"]));
        let report = check_registry(
            &[target],
            SemVer {
                major: 0,
                minor: 4,
                patch: 1,
            },
            &std::collections::BTreeSet::new(),
            &source,
        );
        assert!(report.enforce_for_apply(None).is_err());
        // Even an explicit unverified allowance cannot waive it.
        assert!(report.enforce_for_apply(Some("allowed")).is_err());
    }

    #[test]
    fn a_non_crate_target_is_not_published_by_this_step() {
        let targets = vec![ReleaseTarget::image_private("freighter", "0sec-labs/x")];
        let publisher = RecordingPublisher {
            calls: Mutex::new(Vec::new()),
            fail: false,
        };
        let receipts = release_crates(
            &targets,
            SemVer {
                major: 1,
                minor: 0,
                patch: 0,
            },
            Path::new("/repo"),
            Path::new("/repo/Cargo.toml"),
            &options(&publisher),
        )
        .unwrap();
        assert!(receipts.is_empty());
        assert!(publisher.calls.lock().unwrap().is_empty());
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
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

    /// A committed single-crate git repository whose manifest carries `version`.
    fn git_crate(version: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        git(p, &["init", "-q", "-b", "main"]);
        git(p, &["config", "user.name", "t"]);
        git(p, &["config", "user.email", "t@example.invalid"]);
        git(p, &["config", "commit.gpgsign", "false"]);
        std::fs::create_dir_all(p.join("src")).unwrap();
        std::fs::write(p.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            p.join("Cargo.toml"),
            format!("[package]\nname = \"td\"\nversion = \"{version}\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "feat: init"]);
        d
    }

    fn fake_cargo(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("fake-cargo");
        std::fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn request<'a>(
        repo_root: &'a Path,
        manifest: &'a Path,
        target_dir: &'a Path,
        cargo: &'a Path,
        version: SemVer,
    ) -> CratePublishRequest<'a> {
        CratePublishRequest {
            registry_name: "freighter",
            crate_name: "td",
            version,
            manifest_path: manifest,
            repo_root,
            index_url: "sparse+https://registry.invalid/index/",
            credential_provider: "cargo:token-from-stdin",
            target_dir,
            cargo,
        }
    }

    fn release_version() -> SemVer {
        SemVer {
            major: 0,
            minor: 1,
            patch: 1,
        }
    }

    /// G1: the real publisher refuses a manifest that is not the release version, before cargo runs.
    #[test]
    fn the_real_publisher_refuses_a_pre_bump_manifest_before_running_cargo() {
        let d = git_crate("0.1.0");
        let p = d.path();
        let manifest = p.join("Cargo.toml");
        let target = p.join("target");
        let marker = p.join("cargo-ran");
        let tools = tempfile::tempdir().unwrap();
        let cargo = fake_cargo(tools.path(), &format!("touch '{}'\n", marker.display()));

        let err = CargoRegistryPublisher
            .publish(&request(p, &manifest, &target, &cargo, release_version()))
            .unwrap_err();

        assert!(
            matches!(err, CrateReleaseError::ManifestVersionMismatch { .. }),
            "{err}"
        );
        assert!(!marker.exists(), "cargo ran before the manifest version check");
    }

    /// G1 + G2: the receipt names the version the manifest carried (the one cargo uploaded), the
    /// digest is the packaged artefact's, and a clean tree needs no dirty allowance.
    #[test]
    fn the_real_publisher_receipts_the_version_the_manifest_carried() {
        let d = git_crate("0.1.1");
        let p = d.path();
        let manifest = p.join("Cargo.toml");
        let target = p.join("target");
        let tools = tempfile::tempdir().unwrap();
        let cargo = fake_cargo(
            tools.path(),
            &format!(
                "mkdir -p '{}'\nprintf 'fake crate' > '{}'\n",
                target.join("package").display(),
                target.join("package/td-0.1.1.crate").display()
            ),
        );

        let receipt = CargoRegistryPublisher
            .publish(&request(p, &manifest, &target, &cargo, release_version()))
            .unwrap();

        assert_eq!(receipt.version, "0.1.1");
        assert_eq!(receipt.name, "td");
        assert_eq!(receipt.registry, "freighter");
        assert_eq!(
            receipt.digest,
            format!("sha256:{}", hex::encode(Sha256::digest(b"fake crate")))
        );
    }

    /// G2: the allowance is exactly the staged release manifest (and its expected companions),
    /// never a blanket `--allow-dirty`.
    #[test]
    fn the_dirty_allowance_is_only_the_release_manifest() {
        let d = git_crate("0.1.1");
        let p = d.path();
        let manifest = p.join("Cargo.toml");
        assert_eq!(dirty_allowance(p, &manifest).unwrap(), DirtyAllowance::Clean);

        // The staged release manifest is the one dirty path the release makes.
        std::fs::write(
            &manifest,
            "[package]\nname = \"td\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        assert_eq!(dirty_allowance(p, &manifest).unwrap(), DirtyAllowance::AllowDirty);

        // Cargo.lock is an expected companion of the manifest.
        std::fs::write(p.join("Cargo.lock"), "# lock\n").unwrap();
        assert_eq!(dirty_allowance(p, &manifest).unwrap(), DirtyAllowance::AllowDirty);

        // Any other dirty file refuses, typed, before the publish.
        std::fs::write(p.join("src/lib.rs"), "// stray\n").unwrap();
        let err = dirty_allowance(p, &manifest).unwrap_err();
        assert!(matches!(err, CrateReleaseError::UnexpectedDirty { .. }), "{err}");
    }

    /// G2: `--allow-dirty` is in the argv only for the narrow allowance.
    #[test]
    fn allow_dirty_is_only_in_argv_for_the_narrow_allowance() {
        let d = git_crate("0.1.1");
        let p = d.path();
        let manifest = p.join("Cargo.toml");
        let target = p.join("target");
        let req = request(p, &manifest, &target, Path::new("cargo"), release_version());
        assert!(publish_args(&req, DirtyAllowance::AllowDirty).contains(&"--allow-dirty".to_owned()));
        assert!(!publish_args(&req, DirtyAllowance::Clean).contains(&"--allow-dirty".to_owned()));
    }

    /// G2 against the REAL cargo (no fake binary): cargo's package step refuses a dirty packaged
    /// manifest without `--allow-dirty` and accepts it with the flag. This is the behavior the
    /// narrow allowance exists for.
    #[test]
    fn real_cargo_refuses_a_dirty_manifest_unless_allow_dirty() {
        let d = git_crate("0.1.0");
        let p = d.path();
        std::fs::write(
            p.join("Cargo.toml"),
            "[package]\nname = \"td\"\nversion = \"0.1.1\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let target = p.join("target");
        let run = |extra: &[&str]| {
            Command::new("cargo")
                .args(["package", "--no-verify", "--manifest-path"])
                .arg(p.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target)
                .args(extra)
                .env("CARGO_NET_OFFLINE", "true")
                .output()
                .unwrap()
        };
        let refused = run(&[]);
        assert!(
            !refused.status.success(),
            "cargo packaged a dirty manifest without --allow-dirty"
        );
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains("--allow-dirty"), "{stderr}");
        let allowed = run(&["--allow-dirty"]);
        assert!(
            allowed.status.success(),
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );
    }
}
