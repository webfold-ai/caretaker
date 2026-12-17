//! Registry release guard: refuse to plan or apply a release while a configured registry holds a
//! version or tag that git history did not earn.
//!
//! Configuration lives in `.caretaker/release-targets.toml` at the repository root:
//!
//! ```toml
//! [[target]]
//! registry = "docker.io"
//! repository = "webfold/terredactal"
//! ```
//!
//! A private registry is a named target with an API surface (the Cargo sparse index or the OCI
//! distribution API). The registry's address is deployment configuration, never written here:
//!
//! ```toml
//! [[target]]
//! registry = "private"
//! registry_name = "freighter"
//! api = "cargo"
//! repository = "pii-core"
//! ```
//!
//! A target is a Cargo artifact by default. An OCI image is the same schema with
//! `kind = "image"`; its tags are read through the OCI distribution API and its push credential
//! comes from a 0400 slot (see `crate::image`):
//!
//! ```toml
//! [[target]]
//! kind = "image"
//! registry = "private"
//! registry_name = "freighter"
//! api = "oci"
//! repository = "0security/console"
//! ```
//!
//! Rules are fail-closed with named reasons:
//! - (a) `registry-ahead-of-history`: a published semver version is strictly greater than the
//!   version git history earned.
//! - (b) `registry-tag-history-never-earned`: a published `vX.Y.Z` tag has no git tag of that
//!   name on the remote.
//! - (c) `registry-unverified`: a configured registry could not be read (network error, HTTP 404
//!   or other non-success status, timeout, or unparseable response). Never treated as a pass:
//!   `plan` reports `registry-unverified` and exits non-zero, and `apply` refuses without an
//!   explicit allowance reason recorded in the commit and signed evidence receipt.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::history::{remote_git_tags, HistoryError};
use crate::image::PushCredentialSlot;
use crate::version::SemVer;

/// Default path to the per-repository release target configuration, relative to the repo root.
pub const DEFAULT_TARGETS_FILE: &str = ".caretaker/release-targets.toml";

/// Default HTTP request timeout for anonymous registry reads.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum number of paginated tag pages fetched from a single registry target before failing closed.
const MAX_PAGINATION_PAGES: usize = 50;

const USER_AGENT: &str = concat!(
    "caretaker-bump/",
    env!("CARGO_PKG_VERSION"),
    " (https://github.com/webfold-ai/caretaker)"
);

/// Supported release registries read by the guard.
///
/// `Private` is a named registry whose address comes from deployment configuration (the
/// environment), never from a repository file; its API surface is [`PrivateRegistryApi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RegistryKind {
    #[serde(rename = "docker.io", alias = "dockerhub", alias = "docker-hub")]
    DockerHub,
    #[serde(rename = "ghcr.io", alias = "ghcr")]
    Ghcr,
    #[serde(rename = "crates.io", alias = "crates-io")]
    CratesIo,
    #[serde(rename = "private")]
    Private,
}

/// What a release target publishes: a Cargo crate (the default) or an OCI image.
///
/// The kind is not a new guard: an image target is read through the same registry adapters and is
/// judged by the same rules (a published tag ahead of history refuses, an unreadable registry never
/// passes). It adds what only an image has: a push credential slot and a pushed digest. A crate
/// target adds what only a crate has: the `cargo publish` step at apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TargetKind {
    #[default]
    #[serde(rename = "crate", alias = "cargo")]
    Crate,
    #[serde(rename = "image")]
    Image,
}

impl TargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crate => "crate",
            Self::Image => "image",
        }
    }

    pub const fn is_image(self) -> bool {
        matches!(self, Self::Image)
    }

    pub const fn is_crate(self) -> bool {
        matches!(self, Self::Crate)
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `skip_serializing_if` helper: a crate target keeps the exact TOML shape it had before `kind`
/// existed, so adding the field changes no existing repository's config round-trip.
fn is_crate_kind(kind: &TargetKind) -> bool {
    matches!(kind, TargetKind::Crate)
}

impl RegistryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DockerHub => "docker.io",
            Self::Ghcr => "ghcr.io",
            Self::CratesIo => "crates.io",
            Self::Private => "private",
        }
    }
}

/// The API surface a private registry target is read through: the Cargo sparse index or the OCI
/// distribution API. Both live on the same named registry (e.g. `freighter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PrivateRegistryApi {
    #[serde(rename = "cargo")]
    Cargo,
    #[serde(rename = "oci")]
    Oci,
}

impl PrivateRegistryApi {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Oci => "oci",
        }
    }
}

impl fmt::Display for PrivateRegistryApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for RegistryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One configured release target in `.caretaker/release-targets.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTarget {
    /// Cargo crate (the default) or OCI image.
    #[serde(default, skip_serializing_if = "is_crate_kind")]
    pub kind: TargetKind,
    pub registry: RegistryKind,
    pub repository: String,
    /// Optional tag namespace prefix (e.g. `"freighter-"` for `freighter-v2.0.1`).
    /// When omitted, standard `vX.Y.Z` tags are inspected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_prefix: Option<String>,
    /// Name of the private registry (e.g. `freighter`); required with, and only valid with,
    /// `registry = "private"`. The registry's address is deployment configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_name: Option<String>,
    /// API surface of a private registry target; required with, and only valid with,
    /// `registry = "private"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<PrivateRegistryApi>,
}

impl ReleaseTarget {
    pub fn new(registry: RegistryKind, repository: impl Into<String>) -> Self {
        Self {
            kind: TargetKind::Crate,
            registry,
            repository: repository.into(),
            tag_prefix: None,
            registry_name: None,
            api: None,
        }
    }

    /// A private-registry target: a named registry (e.g. `freighter`) and the API surface it is
    /// read through. The registry's address is deployment configuration, not part of the target.
    pub fn private(
        registry_name: impl Into<String>,
        api: PrivateRegistryApi,
        repository: impl Into<String>,
    ) -> Self {
        Self {
            kind: TargetKind::Crate,
            registry: RegistryKind::Private,
            repository: repository.into(),
            tag_prefix: None,
            registry_name: Some(registry_name.into()),
            api: Some(api),
        }
    }

    /// An OCI image target on a named private registry. Its address is deployment configuration and
    /// its push credential comes from a 0400 slot, never from this file.
    pub fn image_private(registry_name: impl Into<String>, repository: impl Into<String>) -> Self {
        Self {
            kind: TargetKind::Image,
            registry: RegistryKind::Private,
            repository: repository.into(),
            tag_prefix: None,
            registry_name: Some(registry_name.into()),
            api: Some(PrivateRegistryApi::Oci),
        }
    }

    pub fn with_kind(mut self, kind: TargetKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn with_tag_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.tag_prefix = Some(prefix.into());
        self
    }

    /// Whether this target publishes an OCI image.
    pub const fn is_image(&self) -> bool {
        self.kind.is_image()
    }

    /// Whether this target publishes a Cargo crate.
    pub const fn is_crate(&self) -> bool {
        self.kind.is_crate()
    }

    pub fn display_id(&self) -> String {
        let base = match (self.registry, self.registry_name.as_deref(), self.api) {
            (RegistryKind::Private, Some(name), Some(api)) => {
                format!("{name}/{api}/{}", self.repository)
            }
            (RegistryKind::Private, Some(name), None) => format!("{name}/{}", self.repository),
            _ => format!("{}/{}", self.registry, self.repository),
        };
        match self.kind {
            TargetKind::Crate => base,
            TargetKind::Image => format!("image:{base}"),
        }
    }

    /// Docker Hub repository path (`library/<name>` when no namespace is given).
    pub fn docker_hub_path(&self) -> String {
        if self.repository.contains('/') {
            self.repository.clone()
        } else {
            format!("library/{}", self.repository)
        }
    }

    pub fn validate(&self) -> Result<(), TargetConfigError> {
        let repo = self.repository.as_str();
        if repo.is_empty()
            || repo.starts_with('/')
            || repo.ends_with('/')
            || repo.contains("..")
            || repo.contains("//")
            || !repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        {
            return Err(TargetConfigError::InvalidTarget {
                target: self.display_id(),
                reason: "repository name must be non-empty ASCII path characters without traversal"
                    .to_owned(),
            });
        }
        match self.registry {
            RegistryKind::Private => {
                let Some(name) = self.registry_name.as_deref() else {
                    return Err(TargetConfigError::InvalidTarget {
                        target: self.display_id(),
                        reason: "private registry target requires `registry_name` (e.g. \"freighter\")"
                            .to_owned(),
                    });
                };
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return Err(TargetConfigError::InvalidTarget {
                        target: self.display_id(),
                        reason: "registry_name must be non-empty ASCII letters, digits, `-`, `_` or `.`"
                            .to_owned(),
                    });
                }
                match self.api {
                    None => {
                        return Err(TargetConfigError::InvalidTarget {
                            target: self.display_id(),
                            reason: "private registry target requires `api` = \"cargo\" or \"oci\""
                                .to_owned(),
                        });
                    }
                    Some(PrivateRegistryApi::Cargo) if self.is_image() => {
                        return Err(TargetConfigError::InvalidTarget {
                            target: self.display_id(),
                            reason: "an image target is read through the OCI distribution API; set `api = \"oci\"`"
                                .to_owned(),
                        });
                    }
                    Some(PrivateRegistryApi::Cargo) if repo.contains('/') => {
                        return Err(TargetConfigError::InvalidTarget {
                            target: self.display_id(),
                            reason: "cargo private registry repository must be a bare crate name without `/`"
                                .to_owned(),
                        });
                    }
                    Some(PrivateRegistryApi::Cargo | PrivateRegistryApi::Oci) => {}
                }
            }
            kind => {
                if self.is_image() {
                    return Err(TargetConfigError::InvalidTarget {
                        target: self.display_id(),
                        reason: "an image target publishes to the private registry: set registry = \"private\" with registry_name and api = \"oci\""
                            .to_owned(),
                    });
                }
                if self.registry_name.is_some() || self.api.is_some() {
                    return Err(TargetConfigError::InvalidTarget {
                        target: self.display_id(),
                        reason: format!(
                            "`registry_name` and `api` are only valid for registry = \"private\", not {kind}"
                        ),
                    });
                }
                match kind {
                    RegistryKind::CratesIo if self.is_image() => {
                        return Err(TargetConfigError::InvalidTarget {
                            target: self.display_id(),
                            reason: "crates.io publishes crates, not OCI images".to_owned(),
                        });
                    }
                    RegistryKind::CratesIo if repo.contains('/') => {
                        return Err(TargetConfigError::InvalidTarget {
                            target: self.display_id(),
                            reason: "crates.io repository must be a bare crate name without `/`".to_owned(),
                        });
                    }
                    RegistryKind::Ghcr if !repo.contains('/') => {
                        return Err(TargetConfigError::InvalidTarget {
                            target: self.display_id(),
                            reason: "ghcr.io repository must include owner/name".to_owned(),
                        });
                    }
                    RegistryKind::DockerHub if repo.split('/').count() > 2 => {
                        return Err(TargetConfigError::InvalidTarget {
                            target: self.display_id(),
                            reason: "docker.io repository must be `name` or `namespace/name`".to_owned(),
                        });
                    }
                    _ => {}
                }
            }
        }
        if let Some(prefix) = &self.tag_prefix {
            if prefix.is_empty() || prefix.chars().any(char::is_whitespace) {
                return Err(TargetConfigError::InvalidTarget {
                    target: self.display_id(),
                    reason: "tag_prefix must be non-empty and contain no whitespace".to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Top-level schema of `.caretaker/release-targets.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTargetsConfig {
    #[serde(default, rename = "target")]
    pub targets: Vec<ReleaseTarget>,
}

/// Errors while loading or validating `.caretaker/release-targets.toml`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetConfigError {
    #[error("could not read release targets file {path}: {error}")]
    Io { path: String, error: String },
    #[error("could not parse release targets file {path}: {error}")]
    Parse { path: String, error: String },
    #[error("invalid release target {target}: {reason}")]
    InvalidTarget { target: String, reason: String },
}

/// Parse and validate a `.caretaker/release-targets.toml` document.
pub fn parse_release_targets(src: &str, path_label: &str) -> Result<ReleaseTargetsConfig, TargetConfigError> {
    let cfg: ReleaseTargetsConfig = toml::from_str(src).map_err(|e| TargetConfigError::Parse {
        path: path_label.to_owned(),
        error: e.to_string(),
    })?;
    for target in &cfg.targets {
        target.validate()?;
    }
    Ok(cfg)
}

/// Load release targets for `repo_root`.
///
/// - When `explicit_path` is `Some`, the file must exist and parse validly.
/// - When `explicit_path` is `None`, reads `<repo_root>/.caretaker/release-targets.toml` if
///   present and returns `Ok(None)` when absent.
pub fn load_release_targets(
    repo_root: &Path,
    explicit_path: Option<&Path>,
) -> Result<Option<ReleaseTargetsConfig>, TargetConfigError> {
    let (path, required): (PathBuf, bool) = match explicit_path {
        Some(p) if p.is_relative() => (repo_root.join(p), true),
        Some(p) => (p.to_path_buf(), true),
        None => (repo_root.join(DEFAULT_TARGETS_FILE), false),
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => return Ok(None),
        Err(e) => {
            return Err(TargetConfigError::Io {
                path: path.display().to_string(),
                error: e.to_string(),
            })
        }
    };
    let label = path.display().to_string();
    parse_release_targets(&text, &label).map(Some)
}

/// Published tags and versions observed on a single registry target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedInventory {
    /// Raw published tags (e.g. `["v0.2.0", "v0.1.1", "latest"]` for OCI registries).
    pub tags: Vec<String>,
    /// Published version strings (e.g. `["0.1.0", "0.1.1"]` from crates.io, or semvers parsed
    /// from OCI tags).
    pub versions: Vec<String>,
}

impl PublishedInventory {
    pub fn from_tags<I, S>(tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::from_tags_with_prefix(tags, "")
    }

    pub fn from_tags_with_prefix<I, S>(tags: I, prefix: &str) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let tags: Vec<String> = tags.into_iter().map(Into::into).collect();
        let versions = extract_semver_strings(&tags, prefix);
        Self { tags, versions }
    }

    pub fn from_versions<I, S>(versions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            tags: Vec::new(),
            versions: versions.into_iter().map(Into::into).collect(),
        }
    }
}

/// Failure when querying an upstream registry anonymously.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryReadError {
    #[error("registry {target} returned HTTP {status}: {detail}")]
    HttpStatus {
        target: String,
        status: u16,
        detail: String,
    },
    #[error("registry {target} timed out: {detail}")]
    Timeout { target: String, detail: String },
    #[error("network error reading registry {target}: {detail}")]
    Network { target: String, detail: String },
    #[error("invalid response from registry {target}: {detail}")]
    Parse { target: String, detail: String },
    #[error("registry adapter mismatch for {target}: {detail}")]
    UnsupportedRegistry { target: String, detail: String },
}

/// Read-only abstraction over a release registry.
///
/// The guard logic in [`check_registry`] is a pure function over this trait and the set of remote
/// git tags, allowing deterministic unit tests with a fake source.
pub trait RegistrySource {
    fn fetch_published(&self, target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError>;
}

/// Named fail-closed reason codes emitted by the registry guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RegistryReason {
    /// Rule (a): a published semver version is strictly greater than the history-earned version.
    #[serde(rename = "registry-ahead-of-history")]
    RegistryAheadOfHistory,
    /// Rule (b): a published `vX.Y.Z` tag has no git tag of that name on the remote.
    #[serde(rename = "registry-tag-history-never-earned")]
    RegistryTagHistoryNeverEarned,
    /// Rule (c): a configured registry could not be read (network error, 404, timeout, parse error).
    #[serde(rename = "registry-unverified")]
    RegistryUnverified,
}

impl RegistryReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegistryAheadOfHistory => "registry-ahead-of-history",
            Self::RegistryTagHistoryNeverEarned => "registry-tag-history-never-earned",
            Self::RegistryUnverified => "registry-unverified",
        }
    }
}

impl fmt::Display for RegistryReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One concrete violation or verification failure produced by the registry guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryFinding {
    pub reason: RegistryReason,
    pub registry: RegistryKind,
    pub repository: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<String>,
    pub detail: String,
}

impl fmt::Display for RegistryFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.published {
            Some(p) => write!(
                f,
                "{}: {}/{} ({p}): {}",
                self.reason, self.registry, self.repository, self.detail
            ),
            None => write!(
                f,
                "{}: {}/{}: {}",
                self.reason, self.registry, self.repository, self.detail
            ),
        }
    }
}

/// Aggregate or per-target verdict of the registry guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryStatus {
    #[serde(rename = "not-configured")]
    NotConfigured,
    #[serde(rename = "verified")]
    Verified,
    #[serde(rename = "registry-unverified")]
    Unverified,
    #[serde(rename = "refused")]
    Refused,
}

impl RegistryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not-configured",
            Self::Verified => "verified",
            Self::Unverified => "registry-unverified",
            Self::Refused => "refused",
        }
    }
}

impl fmt::Display for RegistryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Guard result for one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetCheckReport {
    pub target: ReleaseTarget,
    pub status: RegistryStatus,
    pub published_tags: Vec<String>,
    pub published_versions: Vec<String>,
    pub findings: Vec<RegistryFinding>,
}

/// Full guard report across every configured target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryCheckReport {
    pub history_earned: SemVer,
    pub status: RegistryStatus,
    pub targets: Vec<TargetCheckReport>,
    pub findings: Vec<RegistryFinding>,
}

/// What `apply` records about the registry guard in its outcome, commit body, and evidence event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryReceipt {
    /// No `.caretaker/release-targets.toml` targets were configured for this repository.
    NotConfigured,
    /// Every configured registry target was read and verified clean against history and remote tags.
    Verified { targets_checked: usize },
    /// At least one configured registry target was unreadable (`registry-unverified`), and the
    /// caller passed an explicit non-blank allowance reason.
    UnverifiedAllowed {
        reason: String,
        findings: Vec<RegistryFinding>,
    },
}

impl RegistryReceipt {
    /// Operator-facing summary printed by `caretakers-bump apply` and `caretakerctl bump`.
    pub fn describe(&self) -> Option<String> {
        match self {
            Self::NotConfigured => None,
            Self::Verified { targets_checked } => {
                Some(format!("registry: verified ({targets_checked} target(s))"))
            }
            Self::UnverifiedAllowed { reason, findings } => Some(format!(
                "registry: registry-unverified allowed ({} target error(s)); reason: {reason}",
                findings.len()
            )),
        }
    }

    /// Commit-body / evidence-event note when an explicit unverified-registry allowance was used.
    pub fn allowance_note(&self) -> Option<String> {
        match self {
            Self::UnverifiedAllowed { reason, .. } => Some(format!("registry-unverified allowed: {reason}")),
            Self::NotConfigured | Self::Verified { .. } => None,
        }
    }
}

/// Failure returned when the registry guard refuses `plan` or `apply`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryGuardError {
    #[error("release refused by registry guard ({reasons}): {summary}")]
    Refused { reasons: String, summary: String },
    #[error(
        "registry-unverified: could not verify one or more configured registries ({summary}); \
         pass --allow-unverified-registry <reason> to record an explicit allowance on apply"
    )]
    Unverified { summary: String },
    #[error("--allow-unverified-registry requires a non-blank reason")]
    BlankAllowanceReason,
}

/// Failure before registry evaluation can run (bad config or unreadable remote git tags).
#[derive(Debug, thiserror::Error)]
pub enum RegistryCheckSetupError {
    #[error(transparent)]
    Config(#[from] TargetConfigError),
    #[error("could not read git tags from remote `{remote}` to verify published registry tags: {source}")]
    RemoteTags {
        remote: String,
        #[source]
        source: HistoryError,
    },
}

/// Validate the `--allow-unverified-registry` reason up front, before reading or writing anything.
pub fn validate_unverified_allowance(reason: Option<&str>) -> Result<Option<String>, RegistryGuardError> {
    match reason.map(str::trim) {
        None => Ok(None),
        Some("") => Err(RegistryGuardError::BlankAllowanceReason),
        Some(trimmed) => Ok(Some(trimmed.to_owned())),
    }
}

impl RegistryCheckReport {
    pub fn format_findings(&self) -> String {
        self.findings
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub fn has_reason(&self, reason: RegistryReason) -> bool {
        self.findings.iter().any(|f| f.reason == reason)
    }

    /// Enforce the guard for `plan`: fails closed on Rules (a), (b), and (c).
    pub fn enforce_for_plan(&self) -> Result<(), RegistryGuardError> {
        match self.status {
            RegistryStatus::NotConfigured | RegistryStatus::Verified => Ok(()),
            RegistryStatus::Unverified => Err(RegistryGuardError::Unverified {
                summary: self.format_findings(),
            }),
            RegistryStatus::Refused => Err(RegistryGuardError::Refused {
                reasons: self.refusal_reason_list(),
                summary: self.format_findings(),
            }),
        }
    }

    /// Enforce the guard for `apply`:
    /// - Rules (a) and (b) always refuse and can never be waived.
    /// - Rule (c) refuses unless `allow_unverified_reason` is a non-blank string, which is then
    ///   returned in [`RegistryReceipt::UnverifiedAllowed`] so `apply` records it in the commit
    ///   body and signed evidence receipt.
    pub fn enforce_for_apply(
        &self,
        allow_unverified_reason: Option<&str>,
    ) -> Result<RegistryReceipt, RegistryGuardError> {
        let allowance = validate_unverified_allowance(allow_unverified_reason)?;
        match self.status {
            RegistryStatus::NotConfigured => Ok(RegistryReceipt::NotConfigured),
            RegistryStatus::Verified => Ok(RegistryReceipt::Verified {
                targets_checked: self.targets.len(),
            }),
            RegistryStatus::Refused => Err(RegistryGuardError::Refused {
                reasons: self.refusal_reason_list(),
                summary: self.format_findings(),
            }),
            RegistryStatus::Unverified => match allowance {
                Some(reason) => Ok(RegistryReceipt::UnverifiedAllowed {
                    reason,
                    findings: self.findings.clone(),
                }),
                None => Err(RegistryGuardError::Unverified {
                    summary: self.format_findings(),
                }),
            },
        }
    }

    fn refusal_reason_list(&self) -> String {
        let reasons: BTreeSet<&'static str> = self
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    f.reason,
                    RegistryReason::RegistryAheadOfHistory | RegistryReason::RegistryTagHistoryNeverEarned
                )
            })
            .map(|f| f.reason.as_str())
            .collect();
        reasons.into_iter().collect::<Vec<_>>().join(", ")
    }
}

/// Rule (a) predicate: is a published version strictly ahead of the version history earned?
#[inline]
fn version_exceeds_history(published: SemVer, history_earned: SemVer) -> bool {
    published > history_earned
}

/// Rule (b) predicate: is a published `vX.Y.Z` tag absent from the remote's git tags?
#[inline]
fn tag_missing_from_remote(tag: &str, remote_git_tags: &BTreeSet<String>) -> bool {
    !remote_git_tags.contains(tag)
}

/// Parse an exact `MAJOR.MINOR.PATCH` triple (three ASCII-digit segments, no extra dots or junk).
fn parse_strict_triple(s: &str) -> Option<SemVer> {
    let mut parts = s.split('.');
    let major = parse_digits(parts.next()?)?;
    let minor = parse_digits(parts.next()?)?;
    let patch = parse_digits(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(SemVer { major, minor, patch })
}

fn parse_digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Match an exact `<prefix>vX.Y.Z` tag (used by Rule b).
pub fn parse_v_semver_tag(tag: &str, prefix: &str) -> Option<SemVer> {
    let rest = tag.strip_prefix(prefix)?;
    let bare = rest.strip_prefix('v')?;
    parse_strict_triple(bare)
}

/// Parse any published semver string (`vX.Y.Z`, `X.Y.Z`, or with `-prerelease` / `+build`),
/// respecting an optional `prefix`. Rejects partial tags like `0`, `0.1`, `latest`, or `1.2.3.4`.
pub fn parse_published_semver(raw: &str, prefix: &str) -> Option<SemVer> {
    let rest = raw.strip_prefix(prefix)?;
    let bare = rest.strip_prefix('v').unwrap_or(rest);
    let (core, suffix) = match bare.find(['-', '+']) {
        Some(idx) => (&bare[..idx], Some(&bare[idx..])),
        None => (bare, None),
    };
    if let Some(sfx) = suffix {
        // Must have a non-empty identifier after `-` or `+` using valid semver identifier chars.
        let ident = &sfx[1..];
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+'))
        {
            return None;
        }
    }
    parse_strict_triple(core)
}

fn extract_semver_strings(tags: &[String], prefix: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for tag in tags {
        if let Some(v) = parse_published_semver(tag, prefix) {
            seen.insert(v);
        }
    }
    seen.into_iter().map(|v| v.to_string()).collect()
}

/// Pure evaluation of one target's published inventory against history and remote git tags.
pub fn evaluate_target_inventory(
    target: &ReleaseTarget,
    history_earned: SemVer,
    remote_git_tags: &BTreeSet<String>,
    inventory: &PublishedInventory,
) -> TargetCheckReport {
    let prefix = target.tag_prefix.as_deref().unwrap_or("");
    let mut findings = Vec::new();

    // Collect every published semver across tags and explicit version entries, deduplicated by
    // SemVer so a single offending version produces one clear Rule (a) finding.
    let mut published_semvers: BTreeMap<SemVer, String> = BTreeMap::new();
    for tag in &inventory.tags {
        if let Some(ver) = parse_published_semver(tag, prefix) {
            let prefer_tag = parse_v_semver_tag(tag, prefix).is_some();
            match published_semvers.get(&ver) {
                None => {
                    published_semvers.insert(ver, tag.clone());
                }
                Some(existing) if prefer_tag && parse_v_semver_tag(existing, prefix).is_none() => {
                    published_semvers.insert(ver, tag.clone());
                }
                Some(_) => {}
            }
        }
    }
    for v_str in &inventory.versions {
        if let Some(ver) = parse_published_semver(v_str, "") {
            published_semvers.entry(ver).or_insert_with(|| v_str.clone());
        }
    }

    // Rule (a): published semver strictly greater than history-earned version.
    for (ver, label) in &published_semvers {
        if version_exceeds_history(*ver, history_earned) {
            findings.push(RegistryFinding {
                reason: RegistryReason::RegistryAheadOfHistory,
                registry: target.registry,
                repository: target.repository.clone(),
                published: Some(label.clone()),
                detail: format!(
                    "published version {ver} is strictly greater than history-earned version {history_earned}"
                ),
            });
        }
    }

    // Rule (b): published `vX.Y.Z` tag (or `<prefix>vX.Y.Z`) with no matching git tag on the remote.
    let unique_tags: BTreeSet<&str> = inventory.tags.iter().map(String::as_str).collect();
    for tag in unique_tags {
        if parse_v_semver_tag(tag, prefix).is_some() && tag_missing_from_remote(tag, remote_git_tags) {
            findings.push(RegistryFinding {
                reason: RegistryReason::RegistryTagHistoryNeverEarned,
                registry: target.registry,
                repository: target.repository.clone(),
                published: Some(tag.to_owned()),
                detail: format!("published tag {tag} has no matching git tag on the remote"),
            });
        }
    }

    let status = if findings.is_empty() {
        RegistryStatus::Verified
    } else {
        RegistryStatus::Refused
    };

    TargetCheckReport {
        target: target.clone(),
        status,
        published_tags: inventory.tags.clone(),
        published_versions: inventory.versions.clone(),
        findings,
    }
}

/// Pure check over a [`RegistrySource`]: reads every configured target and evaluates Rules (a), (b),
/// and (c). Never performs git I/O or loads files itself.
pub fn check_registry<S: RegistrySource + ?Sized>(
    targets: &[ReleaseTarget],
    history_earned: SemVer,
    remote_git_tags: &BTreeSet<String>,
    source: &S,
) -> RegistryCheckReport {
    if targets.is_empty() {
        return RegistryCheckReport {
            history_earned,
            status: RegistryStatus::NotConfigured,
            targets: Vec::new(),
            findings: Vec::new(),
        };
    }

    let mut target_reports = Vec::with_capacity(targets.len());
    let mut all_findings = Vec::new();
    let mut saw_refusal = false;
    let mut saw_unverified = false;

    for target in targets {
        let report = match source.fetch_published(target) {
            Ok(inventory) => evaluate_target_inventory(target, history_earned, remote_git_tags, &inventory),
            Err(err) => TargetCheckReport {
                target: target.clone(),
                status: RegistryStatus::Unverified,
                published_tags: Vec::new(),
                published_versions: Vec::new(),
                findings: vec![RegistryFinding {
                    reason: RegistryReason::RegistryUnverified,
                    registry: target.registry,
                    repository: target.repository.clone(),
                    published: None,
                    detail: err.to_string(),
                }],
            },
        };
        match report.status {
            RegistryStatus::Refused => saw_refusal = true,
            RegistryStatus::Unverified => saw_unverified = true,
            RegistryStatus::Verified | RegistryStatus::NotConfigured => {}
        }
        all_findings.extend(report.findings.iter().cloned());
        target_reports.push(report);
    }

    let status = if saw_refusal {
        RegistryStatus::Refused
    } else if saw_unverified {
        RegistryStatus::Unverified
    } else {
        RegistryStatus::Verified
    };

    RegistryCheckReport {
        history_earned,
        status,
        targets: target_reports,
        findings: all_findings,
    }
}

/// Load `.caretaker/release-targets.toml` for `repo_root`, read remote git tags when targets are
/// configured, and run [`check_registry`].
pub fn check_repo_registry(
    repo_root: &Path,
    targets_file: Option<&Path>,
    git_remote: &str,
    history_earned: SemVer,
    source: &dyn RegistrySource,
    remote_tags_override: Option<&BTreeSet<String>>,
) -> Result<RegistryCheckReport, RegistryCheckSetupError> {
    let Some(cfg) = load_release_targets(repo_root, targets_file)? else {
        return Ok(RegistryCheckReport {
            history_earned,
            status: RegistryStatus::NotConfigured,
            targets: Vec::new(),
            findings: Vec::new(),
        });
    };
    if cfg.targets.is_empty() {
        return Ok(RegistryCheckReport {
            history_earned,
            status: RegistryStatus::NotConfigured,
            targets: Vec::new(),
            findings: Vec::new(),
        });
    }
    let fetched_tags;
    let remote_tags = match remote_tags_override {
        Some(tags) => tags,
        None => {
            fetched_tags = remote_git_tags(repo_root, git_remote).map_err(|source| {
                RegistryCheckSetupError::RemoteTags {
                    remote: git_remote.to_owned(),
                    source,
                }
            })?;
            &fetched_tags
        }
    };
    Ok(check_registry(&cfg.targets, history_earned, remote_tags, source))
}

// ---------------------------------------------------------------------------------------------
// Anonymous HTTP registry adapters: Docker Hub, GHCR, crates.io
// ---------------------------------------------------------------------------------------------

fn build_http_client(timeout: Duration, target_id: &str) -> Result<reqwest::Client, RegistryReadError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| RegistryReadError::Network {
            target: target_id.to_owned(),
            detail: format!("failed to build HTTP client: {e}"),
        })
}

fn map_reqwest_error(target_id: &str, err: &reqwest::Error) -> RegistryReadError {
    if err.is_timeout() {
        RegistryReadError::Timeout {
            target: target_id.to_owned(),
            detail: err.to_string(),
        }
    } else {
        RegistryReadError::Network {
            target: target_id.to_owned(),
            detail: err.to_string(),
        }
    }
}

/// Run an async HTTP future synchronously without panicking if the caller is already inside a
/// Tokio runtime.
fn run_async<F, T>(fut: F, target_id: &str) -> Result<T, RegistryReadError>
where
    F: Future<Output = Result<T, RegistryReadError>> + Send + 'static,
    T: Send + 'static,
{
    let target_owned = target_id.to_owned();
    let run = move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| RegistryReadError::Network {
                target: target_owned,
                detail: format!("could not start async runtime: {e}"),
            })?;
        rt.block_on(fut)
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(run).join().unwrap_or_else(|_| {
            Err(RegistryReadError::Network {
                target: target_id.to_owned(),
                detail: "registry HTTP worker thread panicked".to_owned(),
            })
        })
    } else {
        run()
    }
}

fn ensure_same_origin(base: &Url, candidate: &Url, target_id: &str) -> Result<(), RegistryReadError> {
    if candidate.scheme() != base.scheme()
        || candidate.host_str() != base.host_str()
        || candidate.port_or_known_default() != base.port_or_known_default()
    {
        return Err(RegistryReadError::Parse {
            target: target_id.to_owned(),
            detail: format!("pagination link escaped origin: {candidate}"),
        });
    }
    Ok(())
}

/// Parse RFC 5988 `Link` header and return the target URL for `rel="next"` if present.
fn parse_link_next(header: &str) -> Option<String> {
    for part in header.split(',') {
        let mut segments = part.split(';');
        let uri_part = segments.next()?.trim();
        let inner = uri_part.strip_prefix('<')?.strip_suffix('>')?.trim();
        let is_next = segments.any(|param| {
            let p = param.trim();
            if let Some(val) = p.strip_prefix("rel=") {
                let unquoted = val.trim().trim_matches('"');
                unquoted
                    .split_whitespace()
                    .any(|r| r.eq_ignore_ascii_case("next"))
            } else {
                false
            }
        });
        if is_next && !inner.is_empty() {
            return Some(inner.to_owned());
        }
    }
    None
}

/// Anonymous Docker Hub public tags API client (`https://hub.docker.com/v2/repositories/{repo}/tags`).
#[derive(Debug, Clone)]
pub struct DockerHubSource {
    base_url: String,
    timeout: Duration,
}

impl Default for DockerHubSource {
    fn default() -> Self {
        Self::new()
    }
}

impl DockerHubSource {
    pub const DEFAULT_BASE_URL: &'static str = "https://hub.docker.com";

    pub fn new() -> Self {
        Self {
            base_url: Self::DEFAULT_BASE_URL.to_owned(),
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[derive(Debug, Deserialize)]
struct DockerHubTagsPage {
    #[serde(default)]
    next: Option<String>,
    results: Vec<DockerHubTagEntry>,
}

#[derive(Debug, Deserialize)]
struct DockerHubTagEntry {
    name: String,
}

impl RegistrySource for DockerHubSource {
    fn fetch_published(&self, target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
        let target_id = target.display_id();
        if target.registry != RegistryKind::DockerHub {
            return Err(RegistryReadError::UnsupportedRegistry {
                target: target_id,
                detail: "DockerHubSource only handles docker.io targets".to_owned(),
            });
        }
        let base = Url::parse(&self.base_url).map_err(|e| RegistryReadError::Parse {
            target: target_id.clone(),
            detail: format!("invalid base URL: {e}"),
        })?;
        let repo_path = target.docker_hub_path();
        let initial_url = base
            .join(&format!("/v2/repositories/{repo_path}/tags?page_size=100"))
            .map_err(|e| RegistryReadError::Parse {
                target: target_id.clone(),
                detail: format!("invalid tags URL: {e}"),
            })?;
        let timeout = self.timeout;
        let tid = target_id.clone();
        let prefix = target.tag_prefix.clone().unwrap_or_default();

        run_async(
            async move {
                let client = build_http_client(timeout, &tid)?;
                let mut next_url = Some(initial_url);
                let mut tags = Vec::new();
                let mut pages = 0usize;

                while let Some(url) = next_url.take() {
                    if pages >= MAX_PAGINATION_PAGES {
                        return Err(RegistryReadError::Parse {
                            target: tid,
                            detail: format!(
                                "Docker Hub tag pagination exceeded {MAX_PAGINATION_PAGES} pages"
                            ),
                        });
                    }
                    pages += 1;
                    let resp = client
                        .get(url)
                        .send()
                        .await
                        .map_err(|e| map_reqwest_error(&tid, &e))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let body = resp.text().await.unwrap_or_default();
                        return Err(RegistryReadError::HttpStatus {
                            target: tid,
                            status: status.as_u16(),
                            detail: truncate_detail(&body),
                        });
                    }
                    let page: DockerHubTagsPage =
                        resp.json().await.map_err(|e| RegistryReadError::Parse {
                            target: tid.clone(),
                            detail: format!("failed to parse Docker Hub tags JSON: {e}"),
                        })?;
                    tags.extend(page.results.into_iter().map(|r| r.name));
                    if let Some(next_str) = page.next {
                        let resolved = base.join(&next_str).map_err(|e| RegistryReadError::Parse {
                            target: tid.clone(),
                            detail: format!("invalid Docker Hub next URL {next_str:?}: {e}"),
                        })?;
                        ensure_same_origin(&base, &resolved, &tid)?;
                        next_url = Some(resolved);
                    }
                }
                Ok(PublishedInventory::from_tags_with_prefix(tags, &prefix))
            },
            &target_id,
        )
    }
}

/// Anonymous GHCR OCI Distribution v2 client (`GET /token?...` + `GET /v2/{repo}/tags/list`).
#[derive(Debug, Clone)]
pub struct GhcrSource {
    base_url: String,
    timeout: Duration,
}

impl Default for GhcrSource {
    fn default() -> Self {
        Self::new()
    }
}

impl GhcrSource {
    pub const DEFAULT_BASE_URL: &'static str = "https://ghcr.io";

    pub fn new() -> Self {
        Self {
            base_url: Self::DEFAULT_BASE_URL.to_owned(),
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[derive(Debug, Deserialize)]
struct GhcrTokenResponse {
    token: String,
}

#[derive(Debug, Deserialize)]
struct OciTagsListResponse {
    #[serde(default)]
    tags: Option<Vec<String>>,
}

impl RegistrySource for GhcrSource {
    fn fetch_published(&self, target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
        let target_id = target.display_id();
        if target.registry != RegistryKind::Ghcr {
            return Err(RegistryReadError::UnsupportedRegistry {
                target: target_id,
                detail: "GhcrSource only handles ghcr.io targets".to_owned(),
            });
        }
        let base = Url::parse(&self.base_url).map_err(|e| RegistryReadError::Parse {
            target: target_id.clone(),
            detail: format!("invalid base URL: {e}"),
        })?;
        let token_url = base
            .join(&format!(
                "/token?service=ghcr.io&scope=repository:{}:pull",
                target.repository
            ))
            .map_err(|e| RegistryReadError::Parse {
                target: target_id.clone(),
                detail: format!("invalid token URL: {e}"),
            })?;
        let initial_url = base
            .join(&format!("/v2/{}/tags/list?n=100", target.repository))
            .map_err(|e| RegistryReadError::Parse {
                target: target_id.clone(),
                detail: format!("invalid tags URL: {e}"),
            })?;
        let timeout = self.timeout;
        let tid = target_id.clone();
        let prefix = target.tag_prefix.clone().unwrap_or_default();

        run_async(
            async move {
                let client = build_http_client(timeout, &tid)?;
                // Step 1: anonymous pull token exchange.
                let tok_resp = client
                    .get(token_url)
                    .send()
                    .await
                    .map_err(|e| map_reqwest_error(&tid, &e))?;
                let tok_status = tok_resp.status();
                if !tok_status.is_success() {
                    let body = tok_resp.text().await.unwrap_or_default();
                    return Err(RegistryReadError::HttpStatus {
                        target: tid,
                        status: tok_status.as_u16(),
                        detail: format!("GHCR token endpoint rejected request: {}", truncate_detail(&body)),
                    });
                }
                let tok: GhcrTokenResponse = tok_resp.json().await.map_err(|e| RegistryReadError::Parse {
                    target: tid.clone(),
                    detail: format!("failed to parse GHCR token JSON: {e}"),
                })?;
                if tok.token.is_empty() {
                    return Err(RegistryReadError::Parse {
                        target: tid,
                        detail: "GHCR token endpoint returned an empty token".to_owned(),
                    });
                }

                // Step 2: paginated OCI tags list with the anonymous bearer token.
                let mut next_url = Some(initial_url);
                let mut tags = Vec::new();
                let mut pages = 0usize;

                while let Some(url) = next_url.take() {
                    if pages >= MAX_PAGINATION_PAGES {
                        return Err(RegistryReadError::Parse {
                            target: tid,
                            detail: format!("GHCR tag pagination exceeded {MAX_PAGINATION_PAGES} pages"),
                        });
                    }
                    pages += 1;
                    let resp = client
                        .get(url)
                        .bearer_auth(&tok.token)
                        .header(reqwest::header::ACCEPT, "application/json")
                        .send()
                        .await
                        .map_err(|e| map_reqwest_error(&tid, &e))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let body = resp.text().await.unwrap_or_default();
                        return Err(RegistryReadError::HttpStatus {
                            target: tid,
                            status: status.as_u16(),
                            detail: truncate_detail(&body),
                        });
                    }
                    let link_header = resp
                        .headers()
                        .get(reqwest::header::LINK)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let page: OciTagsListResponse =
                        resp.json().await.map_err(|e| RegistryReadError::Parse {
                            target: tid.clone(),
                            detail: format!("failed to parse GHCR tags/list JSON: {e}"),
                        })?;
                    if let Some(page_tags) = page.tags {
                        tags.extend(page_tags);
                    }
                    if let Some(next_str) = link_header.as_deref().and_then(parse_link_next) {
                        let resolved = base.join(&next_str).map_err(|e| RegistryReadError::Parse {
                            target: tid.clone(),
                            detail: format!("invalid GHCR Link URL {next_str:?}: {e}"),
                        })?;
                        ensure_same_origin(&base, &resolved, &tid)?;
                        next_url = Some(resolved);
                    }
                }
                Ok(PublishedInventory::from_tags_with_prefix(tags, &prefix))
            },
            &target_id,
        )
    }
}

/// Anonymous crates.io public API client (`https://crates.io/api/v1/crates/{crate}`).
#[derive(Debug, Clone)]
pub struct CratesIoSource {
    base_url: String,
    timeout: Duration,
}

impl Default for CratesIoSource {
    fn default() -> Self {
        Self::new()
    }
}

impl CratesIoSource {
    pub const DEFAULT_BASE_URL: &'static str = "https://crates.io";

    pub fn new() -> Self {
        Self {
            base_url: Self::DEFAULT_BASE_URL.to_owned(),
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[derive(Debug, Deserialize)]
struct CratesIoCrateResponse {
    versions: Vec<CratesIoVersionEntry>,
}

#[derive(Debug, Deserialize)]
struct CratesIoVersionEntry {
    num: String,
}

impl RegistrySource for CratesIoSource {
    fn fetch_published(&self, target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
        let target_id = target.display_id();
        if target.registry != RegistryKind::CratesIo {
            return Err(RegistryReadError::UnsupportedRegistry {
                target: target_id,
                detail: "CratesIoSource only handles crates.io targets".to_owned(),
            });
        }
        let base = Url::parse(&self.base_url).map_err(|e| RegistryReadError::Parse {
            target: target_id.clone(),
            detail: format!("invalid base URL: {e}"),
        })?;
        let url = base
            .join(&format!("/api/v1/crates/{}", target.repository))
            .map_err(|e| RegistryReadError::Parse {
                target: target_id.clone(),
                detail: format!("invalid crates.io URL: {e}"),
            })?;
        let timeout = self.timeout;
        let tid = target_id.clone();

        run_async(
            async move {
                let client = build_http_client(timeout, &tid)?;
                let resp = client
                    .get(url)
                    .send()
                    .await
                    .map_err(|e| map_reqwest_error(&tid, &e))?;
                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(RegistryReadError::HttpStatus {
                        target: tid,
                        status: status.as_u16(),
                        detail: truncate_detail(&body),
                    });
                }
                let data: CratesIoCrateResponse =
                    resp.json().await.map_err(|e| RegistryReadError::Parse {
                        target: tid.clone(),
                        detail: format!("failed to parse crates.io JSON: {e}"),
                    })?;
                let versions: Vec<String> = data.versions.into_iter().map(|v| v.num).collect();
                Ok(PublishedInventory::from_versions(versions))
            },
            &target_id,
        )
    }
}

/// Deployment configuration for one named private registry. The address is internal
/// infrastructure, so it comes from the environment, never from a repository file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivateRegistryEndpoint {
    /// Cargo sparse index root (e.g. the value cargo's `[registries.<name>] index` uses); a
    /// `sparse+https://` prefix is accepted and stripped.
    pub cargo_index_url: Option<String>,
    /// OCI Distribution API base URL (`/v2/...` is appended).
    pub oci_url: Option<String>,
    /// Path to a credential file (mode 0400) holding the registry token for the guard's read. A
    /// path, never a value: the token is read at request time and never logged.
    pub token_file: Option<PathBuf>,
}

/// Environment prefix for a named private registry: `freighter` ->
/// `CARETAKERS_BUMP_REGISTRY_FREIGHTER_`, with `INDEX_URL`, `URL` and `TOKEN_FILE` suffixes.
pub fn private_registry_env_prefix(name: &str) -> String {
    format!("CARETAKERS_BUMP_REGISTRY_{}_", registry_env_name(name))
}

/// Upper-case environment form of a registry name (`freighter` -> `FREIGHTER`).
pub fn registry_env_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Reader for `registry = "private"` targets: a named registry whose address is deployment
/// configuration. It never carries a token value; `..._TOKEN_FILE` is a path to a 0400 credential
/// read at request time and never logged.
#[derive(Debug, Clone)]
pub struct PrivateRegistrySource {
    timeout: Duration,
    endpoints: BTreeMap<String, PrivateRegistryEndpoint>,
}

impl Default for PrivateRegistrySource {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivateRegistrySource {
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_HTTP_TIMEOUT,
            endpoints: BTreeMap::new(),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Inject an endpoint (tests and embedded callers); wins over the environment.
    pub fn with_endpoint(mut self, name: impl Into<String>, endpoint: PrivateRegistryEndpoint) -> Self {
        self.endpoints.insert(name.into(), endpoint);
        self
    }

    fn endpoint_for(&self, name: &str) -> PrivateRegistryEndpoint {
        if let Some(endpoint) = self.endpoints.get(name) {
            return endpoint.clone();
        }
        let prefix = private_registry_env_prefix(name);
        let env = |suffix: &str| {
            std::env::var(format!("{prefix}{suffix}"))
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        PrivateRegistryEndpoint {
            cargo_index_url: env("INDEX_URL"),
            oci_url: env("URL"),
            token_file: env("TOKEN_FILE").map(PathBuf::from),
        }
    }

    fn token(
        &self,
        registry_name: &str,
        endpoint: &PrivateRegistryEndpoint,
        target_id: &str,
    ) -> Result<Option<String>, RegistryReadError> {
        let Some(path) = &endpoint.token_file else {
            return Ok(None);
        };
        // The read token is held to the same standard as the push slot: regular, 0400, owned by
        // the caller. A token file that is world-readable is not a credential file.
        let credential = PushCredentialSlot::at(registry_name, path)
            .open_existing()
            .map_err(|e| RegistryReadError::Network {
                target: target_id.to_owned(),
                detail: e.to_string(),
            })?;
        Ok(Some(credential.expose().to_owned()))
    }

    fn fetch_cargo(
        &self,
        target: &ReleaseTarget,
        base: &str,
        token: Option<String>,
    ) -> Result<PublishedInventory, RegistryReadError> {
        let target_id = target.display_id();
        let base = base.strip_prefix("sparse+").unwrap_or(base);
        let base = if base.ends_with('/') {
            base.to_owned()
        } else {
            format!("{base}/")
        };
        let url = Url::parse(&base)
            .and_then(|b| b.join(&cargo_sparse_index_path(&target.repository)))
            .map_err(|e| RegistryReadError::Parse {
                target: target_id.clone(),
                detail: format!("invalid cargo sparse index URL: {e}"),
            })?;
        let timeout = self.timeout;
        let tid = target_id.clone();
        let registry_name = target
            .registry_name
            .clone()
            .unwrap_or_else(|| "private".to_owned());
        run_async(
            async move {
                let client = build_http_client(timeout, &tid)?;
                let mut req = client.get(url).header(reqwest::header::ACCEPT, "text/plain");
                if let Some(token) = token.as_deref() {
                    // Cargo's registry auth is the token in the Authorization header, bare (no
                    // Bearer scheme); the OCI surface below is the one that uses Bearer.
                    req = req.header(reqwest::header::AUTHORIZATION, token);
                }
                let resp = req.send().await.map_err(|e| map_reqwest_error(&tid, &e))?;
                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(RegistryReadError::HttpStatus {
                        target: tid,
                        status: status.as_u16(),
                        detail: private_registry_error_detail(status.as_u16(), &body, &registry_name),
                    });
                }
                let body = resp.text().await.map_err(|e| RegistryReadError::Network {
                    target: tid.clone(),
                    detail: format!("failed to read the cargo sparse index body: {e}"),
                })?;
                let mut versions = Vec::new();
                for line in body.lines().filter(|line| !line.trim().is_empty()) {
                    let entry: CargoIndexEntry =
                        serde_json::from_str(line).map_err(|e| RegistryReadError::Parse {
                            target: tid.clone(),
                            detail: format!("failed to parse a cargo sparse index line: {e}"),
                        })?;
                    versions.push(entry.vers);
                }
                Ok(PublishedInventory::from_versions(versions))
            },
            &target_id,
        )
    }

    fn fetch_oci(
        &self,
        target: &ReleaseTarget,
        base_url: &str,
        token: Option<String>,
    ) -> Result<PublishedInventory, RegistryReadError> {
        let target_id = target.display_id();
        let base = Url::parse(base_url).map_err(|e| RegistryReadError::Parse {
            target: target_id.clone(),
            detail: format!("invalid private registry OCI URL: {e}"),
        })?;
        let initial_url = base
            .join(&format!("/v2/{}/tags/list?n=100", target.repository))
            .map_err(|e| RegistryReadError::Parse {
                target: target_id.clone(),
                detail: format!("invalid OCI tags URL: {e}"),
            })?;
        let timeout = self.timeout;
        let tid = target_id.clone();
        let prefix = target.tag_prefix.clone().unwrap_or_default();
        let registry_name = target
            .registry_name
            .clone()
            .unwrap_or_else(|| "private".to_owned());
        run_async(
            async move {
                let client = build_http_client(timeout, &tid)?;
                let mut next_url = Some(initial_url);
                let mut tags = Vec::new();
                let mut pages = 0usize;
                while let Some(url) = next_url.take() {
                    if pages >= MAX_PAGINATION_PAGES {
                        return Err(RegistryReadError::Parse {
                            target: tid,
                            detail: format!(
                                "private registry tag pagination exceeded {MAX_PAGINATION_PAGES} pages"
                            ),
                        });
                    }
                    pages += 1;
                    let mut req = client
                        .get(url)
                        .header(reqwest::header::ACCEPT, "application/json");
                    if let Some(token) = token.as_deref() {
                        req = req.bearer_auth(token);
                    }
                    let resp = req.send().await.map_err(|e| map_reqwest_error(&tid, &e))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let body = resp.text().await.unwrap_or_default();
                        return Err(RegistryReadError::HttpStatus {
                            target: tid,
                            status: status.as_u16(),
                            detail: private_registry_error_detail(status.as_u16(), &body, &registry_name),
                        });
                    }
                    let link_header = resp
                        .headers()
                        .get(reqwest::header::LINK)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let page: OciTagsListResponse =
                        resp.json().await.map_err(|e| RegistryReadError::Parse {
                            target: tid.clone(),
                            detail: format!("failed to parse OCI tags/list JSON: {e}"),
                        })?;
                    if let Some(page_tags) = page.tags {
                        tags.extend(page_tags);
                    }
                    if let Some(next_str) = link_header.as_deref().and_then(parse_link_next) {
                        let resolved = base.join(&next_str).map_err(|e| RegistryReadError::Parse {
                            target: tid.clone(),
                            detail: format!("invalid OCI Link URL {next_str:?}: {e}"),
                        })?;
                        ensure_same_origin(&base, &resolved, &tid)?;
                        next_url = Some(resolved);
                    }
                }
                Ok(PublishedInventory::from_tags_with_prefix(tags, &prefix))
            },
            &target_id,
        )
    }
}

impl RegistrySource for PrivateRegistrySource {
    fn fetch_published(&self, target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
        let target_id = target.display_id();
        if target.registry != RegistryKind::Private {
            return Err(RegistryReadError::UnsupportedRegistry {
                target: target_id,
                detail: "PrivateRegistrySource only handles registry = \"private\" targets".to_owned(),
            });
        }
        let name = target
            .registry_name
            .as_deref()
            .ok_or_else(|| RegistryReadError::UnsupportedRegistry {
                target: target_id.clone(),
                detail: "private registry target has no registry_name".to_owned(),
            })?;
        let api = target.api.ok_or_else(|| RegistryReadError::UnsupportedRegistry {
            target: target_id.clone(),
            detail: "private registry target has no api (cargo or oci)".to_owned(),
        })?;
        let endpoint = self.endpoint_for(name);
        let prefix = private_registry_env_prefix(name);
        let token = self.token(name, &endpoint, &target_id)?;
        match api {
            PrivateRegistryApi::Cargo => {
                let Some(base) = endpoint.cargo_index_url.as_deref() else {
                    return Err(RegistryReadError::UnsupportedRegistry {
                        target: target_id,
                        detail: format!(
                            "private registry `{name}` has no Cargo index configured; set {prefix}INDEX_URL"
                        ),
                    });
                };
                self.fetch_cargo(target, base, token)
            }
            PrivateRegistryApi::Oci => {
                let Some(base) = endpoint.oci_url.as_deref() else {
                    return Err(RegistryReadError::UnsupportedRegistry {
                        target: target_id,
                        detail: format!(
                            "private registry `{name}` has no OCI URL configured; set {prefix}URL"
                        ),
                    });
                };
                self.fetch_oci(target, base, token)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct CargoIndexEntry {
    vers: String,
}

/// Sparse-index path for a crate name (Cargo's registry index layout).
fn cargo_sparse_index_path(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

/// A 401/403 names the concrete credential slot; the token value is never echoed.
fn private_registry_error_detail(status: u16, body: &str, registry_name: &str) -> String {
    if status == 401 || status == 403 {
        let env = registry_env_name(registry_name);
        return format!(
            "authentication required for registry `{registry_name}`: set CARGO_REGISTRIES_{env}_CREDENTIAL_PROVIDER for cargo, or CARETAKERS_BUMP_REGISTRY_{env}_TOKEN_FILE for the guard; the token is never read from the repository"
        );
    }
    truncate_detail(body)
}

/// Composite HTTP registry source dispatching Docker Hub, GHCR, crates.io and named private
/// registry targets.
#[derive(Debug, Clone)]
pub struct HttpRegistrySource {
    pub docker_hub: DockerHubSource,
    pub ghcr: GhcrSource,
    pub crates_io: CratesIoSource,
    pub private: PrivateRegistrySource,
}

impl Default for HttpRegistrySource {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpRegistrySource {
    pub fn new() -> Self {
        Self {
            docker_hub: DockerHubSource::new(),
            ghcr: GhcrSource::new(),
            crates_io: CratesIoSource::new(),
            private: PrivateRegistrySource::new(),
        }
    }

    /// Build a source using canonical public registry URLs, allowing optional base-URL overrides
    /// via `CARETAKERS_BUMP_DOCKER_HUB_URL`, `CARETAKERS_BUMP_GHCR_URL`, and
    /// `CARETAKERS_BUMP_CRATES_IO_URL` (used for mirrors and offline integration tests).
    pub fn from_env() -> Self {
        let mut s = Self::new();
        if let Ok(u) = std::env::var("CARETAKERS_BUMP_DOCKER_HUB_URL") {
            if !u.trim().is_empty() {
                s.docker_hub = s.docker_hub.with_base_url(u.trim());
            }
        }
        if let Ok(u) = std::env::var("CARETAKERS_BUMP_GHCR_URL") {
            if !u.trim().is_empty() {
                s.ghcr = s.ghcr.with_base_url(u.trim());
            }
        }
        if let Ok(u) = std::env::var("CARETAKERS_BUMP_CRATES_IO_URL") {
            if !u.trim().is_empty() {
                s.crates_io = s.crates_io.with_base_url(u.trim());
            }
        }
        s
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.docker_hub = self.docker_hub.with_timeout(timeout);
        self.ghcr = self.ghcr.with_timeout(timeout);
        self.crates_io = self.crates_io.with_timeout(timeout);
        self.private = self.private.with_timeout(timeout);
        self
    }
}

impl RegistrySource for HttpRegistrySource {
    fn fetch_published(&self, target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
        match target.registry {
            RegistryKind::DockerHub => self.docker_hub.fetch_published(target),
            RegistryKind::Ghcr => self.ghcr.fetch_published(target),
            RegistryKind::CratesIo => self.crates_io.fetch_published(target),
            RegistryKind::Private => self.private.fetch_published(target),
        }
    }
}

fn truncate_detail(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "empty response body".to_owned();
    }
    const LIMIT: usize = 200;
    let mut out: String = trimmed.chars().take(LIMIT).collect();
    if trimmed.chars().count() > LIMIT {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Deterministic in-memory fake registry source for unit tests (zero network I/O).
    #[derive(Default)]
    struct FakeRegistrySource {
        responses: BTreeMap<(RegistryKind, String), Result<PublishedInventory, RegistryReadError>>,
    }

    impl FakeRegistrySource {
        fn with_tags(mut self, registry: RegistryKind, repo: &str, tags: &[&str]) -> Self {
            self.responses.insert(
                (registry, repo.to_owned()),
                Ok(PublishedInventory {
                    tags: tags.iter().map(|s| (*s).to_owned()).collect(),
                    versions: Vec::new(),
                }),
            );
            self
        }

        fn with_versions(mut self, registry: RegistryKind, repo: &str, versions: &[&str]) -> Self {
            self.responses.insert(
                (registry, repo.to_owned()),
                Ok(PublishedInventory::from_versions(versions.iter().copied())),
            );
            self
        }

        fn with_error(mut self, registry: RegistryKind, repo: &str, err: RegistryReadError) -> Self {
            self.responses.insert((registry, repo.to_owned()), Err(err));
            self
        }
    }

    impl RegistrySource for FakeRegistrySource {
        fn fetch_published(&self, target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
            self.responses
                .get(&(target.registry, target.repository.clone()))
                .cloned()
                .unwrap_or_else(|| {
                    Err(RegistryReadError::HttpStatus {
                        target: target.display_id(),
                        status: 404,
                        detail: "not configured in fake source".to_owned(),
                    })
                })
        }
    }

    fn tag_set(tags: &[&str]) -> BTreeSet<String> {
        tags.iter().map(|s| (*s).to_owned()).collect()
    }

    fn v(s: &str) -> SemVer {
        SemVer::parse(s).unwrap()
    }

    /// Real-case fixture (terredactal incident): history earned 0.1.1, registry holds
    /// `v0.2.0`, `v0.1.1`, and `latest` -> refused with reason (a) `registry-ahead-of-history`.
    #[test]
    fn terredactal_real_case_refused_with_registry_ahead_of_history() {
        let target = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal");
        let source = FakeRegistrySource::default().with_tags(
            RegistryKind::DockerHub,
            "webfold/terredactal",
            &["v0.2.0", "v0.1.1", "latest"],
        );
        let remote_tags = tag_set(&["v0.1.0", "v0.1.1"]);

        let report = check_registry(&[target], v("0.1.1"), &remote_tags, &source);
        assert_eq!(report.status, RegistryStatus::Refused);
        assert!(
            report.has_reason(RegistryReason::RegistryAheadOfHistory),
            "expected registry-ahead-of-history in findings: {:?}",
            report.findings
        );
        let ahead = report
            .findings
            .iter()
            .find(|f| f.reason == RegistryReason::RegistryAheadOfHistory)
            .unwrap();
        assert_eq!(ahead.published.as_deref(), Some("v0.2.0"));
        assert!(
            report.has_reason(RegistryReason::RegistryTagHistoryNeverEarned),
            "v0.2.0 also lacks a remote git tag: {:?}",
            report.findings
        );

        let plan_err = report.enforce_for_plan().unwrap_err().to_string();
        assert!(plan_err.contains("registry-ahead-of-history"), "{plan_err}");

        // Cannot be waived on apply, even with an unverified-registry allowance reason.
        let apply_err = report
            .enforce_for_apply(Some("emergency override attempt"))
            .unwrap_err()
            .to_string();
        assert!(apply_err.contains("registry-ahead-of-history"), "{apply_err}");
    }

    /// Rule (a) isolated (git tags contain `v0.2.0` so Rule (b) does not mask the mutation, plus
    /// crates.io and bare-semver OCI tags): fails immediately when `version_exceeds_history` is removed.
    #[test]
    fn rule_a_published_version_ahead_of_history_is_refused() {
        // Case 1: OCI tag v0.2.0 exists in git tags, but computed history version is 0.1.1.
        let docker_target = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal");
        let docker_source = FakeRegistrySource::default().with_tags(
            RegistryKind::DockerHub,
            "webfold/terredactal",
            &["v0.2.0", "v0.1.1", "latest"],
        );
        let report = check_registry(
            &[docker_target],
            v("0.1.1"),
            &tag_set(&["v0.1.0", "v0.1.1", "v0.2.0"]),
            &docker_source,
        );
        assert_eq!(report.status, RegistryStatus::Refused);
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert_eq!(report.findings[0].reason, RegistryReason::RegistryAheadOfHistory);
        assert_eq!(report.findings[0].published.as_deref(), Some("v0.2.0"));
        assert!(report.enforce_for_plan().is_err());
        assert!(report.enforce_for_apply(None).is_err());

        // Case 2: crates.io published 0.2.0 while history earned 0.1.1.
        let crate_target = ReleaseTarget::new(RegistryKind::CratesIo, "caretaker");
        let crate_source = FakeRegistrySource::default().with_versions(
            RegistryKind::CratesIo,
            "caretaker",
            &["0.1.0", "0.1.1", "0.2.0"],
        );
        let crate_report = check_registry(&[crate_target], v("0.1.1"), &tag_set(&["v0.1.0"]), &crate_source);
        assert_eq!(crate_report.status, RegistryStatus::Refused);
        assert_eq!(crate_report.findings.len(), 1);
        assert_eq!(
            crate_report.findings[0].reason,
            RegistryReason::RegistryAheadOfHistory
        );

        // Case 3: bare semver OCI tag `0.2.0` (no `v` prefix) still trips Rule (a).
        let bare_target = ReleaseTarget::new(RegistryKind::Ghcr, "webfold-ai/demo");
        let bare_source = FakeRegistrySource::default().with_tags(
            RegistryKind::Ghcr,
            "webfold-ai/demo",
            &["0.2.0", "latest"],
        );
        let bare_report = check_registry(&[bare_target], v("0.1.1"), &tag_set(&[]), &bare_source);
        assert_eq!(bare_report.status, RegistryStatus::Refused);
        assert_eq!(
            bare_report.findings[0].reason,
            RegistryReason::RegistryAheadOfHistory
        );
    }

    /// Rule (b) isolated (published tag version <= history_earned so Rule (a) cannot fire): fails
    /// immediately when `tag_missing_from_remote` is removed.
    #[test]
    fn rule_b_published_v_tag_without_remote_git_tag_is_refused() {
        // Case 1: v0.1.5 <= history 0.2.0 (Rule a silent), but v0.1.5 is not on the git remote.
        let target = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal");
        let source = FakeRegistrySource::default().with_tags(
            RegistryKind::DockerHub,
            "webfold/terredactal",
            &["v0.1.0", "v0.1.1", "v0.1.5", "latest"],
        );
        let report = check_registry(
            std::slice::from_ref(&target),
            v("0.2.0"),
            &tag_set(&["v0.1.0", "v0.1.1"]),
            &source,
        );
        assert_eq!(report.status, RegistryStatus::Refused);
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert_eq!(
            report.findings[0].reason,
            RegistryReason::RegistryTagHistoryNeverEarned
        );
        assert_eq!(report.findings[0].published.as_deref(), Some("v0.1.5"));
        let err = report.enforce_for_plan().unwrap_err().to_string();
        assert!(err.contains("registry-tag-history-never-earned"), "{err}");
        // Rule (b) cannot be waived by an unverified-registry allowance either.
        assert!(report.enforce_for_apply(Some("try to waive")).is_err());

        // Case 2: v0.1.1 hand-pushed to registry before git tag v0.1.1 exists on remote.
        let pre_tag_source = FakeRegistrySource::default().with_tags(
            RegistryKind::DockerHub,
            "webfold/terredactal",
            &["v0.1.1", "latest"],
        );
        let pre_tag = check_registry(&[target], v("0.1.1"), &tag_set(&["v0.1.0"]), &pre_tag_source);
        assert_eq!(pre_tag.status, RegistryStatus::Refused);
        assert_eq!(pre_tag.findings.len(), 1);
        assert_eq!(
            pre_tag.findings[0].reason,
            RegistryReason::RegistryTagHistoryNeverEarned
        );
        assert_eq!(pre_tag.findings[0].published.as_deref(), Some("v0.1.1"));
    }

    /// Rule (c): unreadable registry (network error, 404, timeout) is never a pass; plan reports
    /// `registry-unverified` and fails; apply refuses without an explicit non-blank allowance reason
    /// and records the reason in the receipt when allowed.
    #[test]
    fn rule_c_unreadable_registry_is_never_a_pass_and_apply_requires_recorded_allowance() {
        let target = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal");
        let errors = [
            RegistryReadError::Network {
                target: target.display_id(),
                detail: "connection refused".to_owned(),
            },
            RegistryReadError::HttpStatus {
                target: target.display_id(),
                status: 404,
                detail: "repository not found".to_owned(),
            },
            RegistryReadError::Timeout {
                target: target.display_id(),
                detail: "request timed out after 15s".to_owned(),
            },
        ];

        for err in errors {
            let source =
                FakeRegistrySource::default().with_error(RegistryKind::DockerHub, "webfold/terredactal", err);
            let report = check_registry(
                std::slice::from_ref(&target),
                v("0.1.1"),
                &tag_set(&["v0.1.0"]),
                &source,
            );
            assert_eq!(report.status, RegistryStatus::Unverified);
            assert_eq!(report.findings.len(), 1);
            assert_eq!(report.findings[0].reason, RegistryReason::RegistryUnverified);

            // Plan reports registry-unverified and fails (never a pass).
            let plan_err = report.enforce_for_plan().unwrap_err();
            assert!(plan_err.to_string().contains("registry-unverified"), "{plan_err}");

            // Apply refuses without an allowance and refuses a blank reason.
            assert!(matches!(
                report.enforce_for_apply(None),
                Err(RegistryGuardError::Unverified { .. })
            ));
            assert!(matches!(
                report.enforce_for_apply(Some("  \t ")),
                Err(RegistryGuardError::BlankAllowanceReason)
            ));

            // Apply with an explicit reason succeeds and records the reason in the receipt.
            let receipt = report
                .enforce_for_apply(Some("  initial release before hub repo exists  "))
                .unwrap();
            assert_eq!(
                receipt.allowance_note().as_deref(),
                Some("registry-unverified allowed: initial release before hub repo exists")
            );
            assert!(receipt
                .describe()
                .unwrap()
                .contains("initial release before hub repo exists"));
        }
    }

    /// Mixed multi-target case: an unverified allowance for one unreadable target must never waive
    /// a hard Rule (a) or (b) refusal on another target.
    #[test]
    fn unverified_allowance_never_waives_a_hard_refusal_on_another_target() {
        let t_hub = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal");
        let t_ghcr = ReleaseTarget::new(RegistryKind::Ghcr, "webfold-ai/terredactal");
        let source = FakeRegistrySource::default()
            .with_tags(
                RegistryKind::DockerHub,
                "webfold/terredactal",
                &["v0.2.0", "v0.1.1", "latest"],
            )
            .with_error(
                RegistryKind::Ghcr,
                "webfold-ai/terredactal",
                RegistryReadError::Timeout {
                    target: t_ghcr.display_id(),
                    detail: "timed out".to_owned(),
                },
            );
        let report = check_registry(
            &[t_hub, t_ghcr],
            v("0.1.1"),
            &tag_set(&["v0.1.0", "v0.1.1"]),
            &source,
        );
        assert_eq!(report.status, RegistryStatus::Refused);
        assert!(report.has_reason(RegistryReason::RegistryAheadOfHistory));
        assert!(report.has_reason(RegistryReason::RegistryUnverified));
        assert!(matches!(
            report.enforce_for_apply(Some("ghcr outage")),
            Err(RegistryGuardError::Refused { .. })
        ));
    }

    /// Clean path across Docker Hub, GHCR, and crates.io: rolling tags (`latest`, `0`, `0.1`,
    /// `0.1.1`) and remote-backed `vX.Y.Z` tags <= history_earned pass cleanly.
    #[test]
    fn clean_multi_registry_path_passes() {
        let targets = vec![
            ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal"),
            ReleaseTarget::new(RegistryKind::Ghcr, "webfold-ai/terredactal"),
            ReleaseTarget::new(RegistryKind::CratesIo, "terredactal"),
        ];
        let source = FakeRegistrySource::default()
            .with_tags(
                RegistryKind::DockerHub,
                "webfold/terredactal",
                &["latest", "0", "0.1", "0.1.1", "v0.1.0", "v0.1.1"],
            )
            .with_tags(
                RegistryKind::Ghcr,
                "webfold-ai/terredactal",
                &["latest", "v0.1.1", "sha-deadbeef"],
            )
            .with_versions(RegistryKind::CratesIo, "terredactal", &["0.1.0", "0.1.1"]);

        let report = check_registry(&targets, v("0.1.2"), &tag_set(&["v0.1.0", "v0.1.1"]), &source);
        assert_eq!(report.status, RegistryStatus::Verified);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(report.enforce_for_plan().is_ok());
        assert_eq!(
            report.enforce_for_apply(None).unwrap(),
            RegistryReceipt::Verified { targets_checked: 3 }
        );
    }

    #[test]
    fn tag_prefix_scopes_version_and_git_tag_checks() {
        let target =
            ReleaseTarget::new(RegistryKind::Ghcr, "webfold-ai/freighter").with_tag_prefix("freighter-");
        let source = FakeRegistrySource::default().with_tags(
            RegistryKind::Ghcr,
            "webfold-ai/freighter",
            &["v9.9.9", "freighter-v2.0.1", "latest"],
        );
        // Unrelated `v9.9.9` is ignored; `freighter-v2.0.1` is present in remote tags and <= 2.0.2.
        let clean = check_registry(
            std::slice::from_ref(&target),
            v("2.0.2"),
            &tag_set(&["freighter-v2.0.1"]),
            &source,
        );
        assert_eq!(clean.status, RegistryStatus::Verified);

        // Missing remote git tag `freighter-v2.0.1` triggers Rule (b).
        let missing = check_registry(&[target], v("2.0.2"), &tag_set(&["v2.0.1"]), &source);
        assert_eq!(missing.status, RegistryStatus::Refused);
        assert_eq!(
            missing.findings[0].reason,
            RegistryReason::RegistryTagHistoryNeverEarned
        );
    }

    #[test]
    fn prerelease_ordering_against_stable_history_version() {
        let target = ReleaseTarget::new(RegistryKind::CratesIo, "demo");
        let source =
            FakeRegistrySource::default().with_versions(RegistryKind::CratesIo, "demo", &["0.2.0-rc.1"]);
        // 0.2.0-rc.1 > 0.1.1 -> refused.
        let ahead = check_registry(std::slice::from_ref(&target), v("0.1.1"), &tag_set(&[]), &source);
        assert_eq!(ahead.status, RegistryStatus::Refused);
        assert_eq!(ahead.findings[0].reason, RegistryReason::RegistryAheadOfHistory);

        // Releasing stable 0.2.0 after 0.2.0-rc.1 is allowed.
        let ok = check_registry(&[target], v("0.2.0"), &tag_set(&[]), &source);
        assert_eq!(ok.status, RegistryStatus::Verified);
    }

    #[test]
    fn config_parsing_and_validation() {
        let toml = r#"
[[target]]
registry = "docker.io"
repository = "webfold/terredactal"

[[target]]
registry = "ghcr.io"
repository = "webfold-ai/freighter"
tag_prefix = "freighter-"

[[target]]
registry = "crates.io"
repository = "caretaker"
"#;
        let cfg = parse_release_targets(toml, ".caretaker/release-targets.toml").unwrap();
        assert_eq!(cfg.targets.len(), 3);
        assert_eq!(cfg.targets[0].registry, RegistryKind::DockerHub);
        assert_eq!(cfg.targets[0].repository, "webfold/terredactal");
        assert_eq!(cfg.targets[1].registry, RegistryKind::Ghcr);
        assert_eq!(cfg.targets[1].tag_prefix.as_deref(), Some("freighter-"));
        assert_eq!(cfg.targets[2].registry, RegistryKind::CratesIo);

        // Unknown fields fail closed.
        let bad_field = "[[target]]\nregistry = \"docker.io\"\nrepo = \"webfold/terredactal\"\n";
        assert!(parse_release_targets(bad_field, "x").is_err());

        // Traversal or invalid shapes fail closed.
        for bad in [
            "[[target]]\nregistry = \"docker.io\"\nrepository = \"../etc/passwd\"\n",
            "[[target]]\nregistry = \"crates.io\"\nrepository = \"org/crate\"\n",
            "[[target]]\nregistry = \"ghcr.io\"\nrepository = \"missing-owner\"\n",
        ] {
            assert!(parse_release_targets(bad, "x").is_err(), "{bad}");
        }

        // Absent default config file returns Ok(None); explicit missing path fails closed.
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(load_release_targets(tmp.path(), None).unwrap(), None);
        assert!(load_release_targets(tmp.path(), Some(Path::new("missing.toml"))).is_err());
    }

    /// Schema parse (red-then-green: the private fields were rejected before this kind existed)
    /// and one plan emitted with the target named.
    #[test]
    fn private_registry_target_parses_and_plans_with_its_name() {
        let toml = r#"
[[target]]
registry = "private"
registry_name = "freighter"
api = "cargo"
repository = "pii-core"

[[target]]
registry = "private"
registry_name = "freighter"
api = "oci"
repository = "webfold/pii-svc"
"#;
        let cfg = parse_release_targets(toml, ".caretaker/release-targets.toml").unwrap();
        assert_eq!(cfg.targets.len(), 2);
        assert_eq!(cfg.targets[0].registry, RegistryKind::Private);
        assert_eq!(cfg.targets[0].registry_name.as_deref(), Some("freighter"));
        assert_eq!(cfg.targets[0].api, Some(PrivateRegistryApi::Cargo));
        assert_eq!(cfg.targets[1].api, Some(PrivateRegistryApi::Oci));
        assert_eq!(cfg.targets[0].display_id(), "freighter/cargo/pii-core");
        assert_eq!(cfg.targets[1].display_id(), "freighter/oci/webfold/pii-svc");

        // One plan emitted, naming the private target.
        let source =
            FakeRegistrySource::default().with_versions(RegistryKind::Private, "pii-core", &["0.1.0"]);
        let report = check_registry(
            std::slice::from_ref(&cfg.targets[0]),
            v("0.1.1"),
            &tag_set(&[]),
            &source,
        );
        assert_eq!(report.status, RegistryStatus::Verified);
        assert_eq!(report.targets.len(), 1);
        assert_eq!(
            report.targets[0].target.registry_name.as_deref(),
            Some("freighter")
        );
        assert_eq!(report.targets[0].target.display_id(), "freighter/cargo/pii-core");
        assert!(report.enforce_for_plan().is_ok());
    }

    #[test]
    fn private_registry_target_requires_name_and_api_and_rejects_them_elsewhere() {
        for bad in [
            "[[target]]\nregistry = \"private\"\napi = \"cargo\"\nrepository = \"pii-core\"\n",
            "[[target]]\nregistry = \"private\"\nregistry_name = \"freighter\"\nrepository = \"pii-core\"\n",
            "[[target]]\nregistry = \"private\"\nregistry_name = \"../freighter\"\napi = \"cargo\"\nrepository = \"pii-core\"\n",
            "[[target]]\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"npm\"\nrepository = \"pii-core\"\n",
            "[[target]]\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"cargo\"\nrepository = \"org/pii-core\"\n",
            "[[target]]\nregistry = \"docker.io\"\nregistry_name = \"freighter\"\nrepository = \"webfold/terredactal\"\n",
            "[[target]]\nregistry = \"docker.io\"\napi = \"oci\"\nrepository = \"webfold/terredactal\"\n",
        ] {
            assert!(parse_release_targets(bad, "x").is_err(), "{bad}");
        }
    }

    #[test]
    fn an_image_target_is_the_same_guard_over_a_kind_field() {
        let cfg = parse_release_targets(
            "[[target]]\nkind = \"image\"\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"oci\"\nrepository = \"0security/console\"\n",
            "x",
        )
        .unwrap();
        assert_eq!(cfg.targets[0].kind, TargetKind::Image);
        assert!(cfg.targets[0].is_image());
        assert_eq!(
            cfg.targets[0].display_id(),
            "image:freighter/oci/0security/console"
        );

        // A published image tag ahead of history refuses, exactly like a crate version.
        let source = FakeRegistrySource::default().with_tags(
            RegistryKind::Private,
            "0security/console",
            &["v0.2.0", "v0.1.1", "latest"],
        );
        let report = check_registry(&cfg.targets, v("0.1.1"), &tag_set(&["v0.1.0", "v0.1.1"]), &source);
        assert_eq!(report.status, RegistryStatus::Refused);
        assert!(report.has_reason(RegistryReason::RegistryAheadOfHistory));
        assert!(report.enforce_for_plan().is_err());

        // An unreadable registry never passes, image or not.
        let unreadable = FakeRegistrySource::default().with_error(
            RegistryKind::Private,
            "0security/console",
            RegistryReadError::HttpStatus {
                target: "image:freighter/oci/0security/console".to_owned(),
                status: 401,
                detail: "auth required".to_owned(),
            },
        );
        let report = check_registry(&cfg.targets, v("0.1.1"), &tag_set(&[]), &unreadable);
        assert_eq!(report.status, RegistryStatus::Unverified);
        assert!(report.enforce_for_plan().is_err());
    }

    #[test]
    fn an_image_target_must_be_read_through_an_oci_api_and_never_crates_io() {
        for bad in [
            "[[target]]\nkind = \"image\"\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"cargo\"\nrepository = \"0security/console\"\n",
            "[[target]]\nkind = \"image\"\nregistry = \"crates.io\"\nrepository = \"caretaker\"\n",
            "[[target]]\nkind = \"image\"\nregistry = \"docker.io\"\nrepository = \"webfold/terredactal\"\n",
            "[[target]]\nkind = \"image\"\nregistry = \"ghcr.io\"\nrepository = \"webfold-ai/console\"\n",
            "[[target]]\nkind = \"image\"\nregistry = \"docker.io\"\n",
            "[[target]]\nkind = \"layer\"\nregistry = \"docker.io\"\nrepository = \"webfold/terredactal\"\n",
        ] {
            assert!(parse_release_targets(bad, "x").is_err(), "{bad}");
        }
    }

    #[test]
    fn a_repo_without_a_target_file_is_unchanged_and_one_with_an_image_target_loads_it() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_release_targets(dir.path(), None).unwrap().is_none());
        std::fs::create_dir_all(dir.path().join(".caretaker")).unwrap();
        std::fs::write(
            dir.path().join(".caretaker/release-targets.toml"),
            "[[target]]\nkind = \"image\"\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"oci\"\nrepository = \"0security/console\"\n",
        )
        .unwrap();
        let cfg = load_release_targets(dir.path(), None).unwrap().unwrap();
        assert_eq!(cfg.targets.len(), 1);
        assert!(cfg.targets[0].is_image());
    }

    #[test]
    fn private_registry_source_without_an_endpoint_is_unverified_not_a_pass() {
        let target = ReleaseTarget::private("unconfigured", PrivateRegistryApi::Cargo, "demo");
        let source =
            PrivateRegistrySource::new().with_endpoint("unconfigured", PrivateRegistryEndpoint::default());
        let err = source.fetch_published(&target).unwrap_err();
        let RegistryReadError::UnsupportedRegistry { detail, .. } = err else {
            panic!("expected UnsupportedRegistry, got {err:?}");
        };
        assert!(
            detail.contains("CARETAKERS_BUMP_REGISTRY_UNCONFIGURED_INDEX_URL"),
            "{detail}"
        );
        assert_eq!(
            private_registry_env_prefix("freighter"),
            "CARETAKERS_BUMP_REGISTRY_FREIGHTER_"
        );
    }

    #[test]
    fn link_header_parser_extracts_next_relation() {
        assert_eq!(
            parse_link_next(r#"</v2/astral-sh/uv/tags/list?last=0.1.39&n=5>; rel="next""#).as_deref(),
            Some("/v2/astral-sh/uv/tags/list?last=0.1.39&n=5")
        );
        assert_eq!(
            parse_link_next(r#"</prev>; rel="prev", </next-page?n=100>; rel=next"#).as_deref(),
            Some("/next-page?n=100")
        );
        assert_eq!(parse_link_next(r#"</only-prev>; rel="prev""#), None);
    }

    #[test]
    fn private_registry_cargo_index_adapter_reads_versions() {
        let (base, handle) = spawn_http_mock(1, |path, _req| match path {
            "/index/de/mo/demo" => (
                200,
                vec![],
                "{\"name\":\"demo\",\"vers\":\"0.1.0\"}\n{\"name\":\"demo\",\"vers\":\"0.1.1\"}\n".to_owned(),
            ),
            other => (404, vec![], format!("unexpected {other}")),
        });
        let src = PrivateRegistrySource::new().with_endpoint(
            "freighter",
            PrivateRegistryEndpoint {
                cargo_index_url: Some(format!("{base}/index/")),
                ..Default::default()
            },
        );
        let target = ReleaseTarget::private("freighter", PrivateRegistryApi::Cargo, "demo");
        let inv = src.fetch_published(&target).unwrap();
        assert_eq!(inv.versions, vec!["0.1.0", "0.1.1"]);
        handle.join().unwrap();
    }

    #[test]
    fn private_registry_oci_adapter_reads_tags_and_versions() {
        let (base, handle) = spawn_http_mock(1, |path, _req| match path {
            "/v2/webfold/sentryfold/tags/list?n=100" => (
                200,
                vec![],
                r#"{"name":"webfold/sentryfold","tags":["v0.1.1","latest"]}"#.to_owned(),
            ),
            other => (404, vec![], format!("unexpected {other}")),
        });
        let src = PrivateRegistrySource::new().with_endpoint(
            "freighter",
            PrivateRegistryEndpoint {
                oci_url: Some(base),
                ..Default::default()
            },
        );
        let target = ReleaseTarget::private("freighter", PrivateRegistryApi::Oci, "webfold/sentryfold");
        let inv = src.fetch_published(&target).unwrap();
        assert_eq!(inv.tags, vec!["v0.1.1", "latest"]);
        assert_eq!(inv.versions, vec!["0.1.1"]);
        handle.join().unwrap();
    }

    #[test]
    fn private_registry_401_names_the_credential_slot_without_echoing_a_token() {
        let (base, handle) = spawn_http_mock(1, |_path, _req| {
            (
                401,
                vec![],
                r#"{"errors":[{"message":"auth required"}]}"#.to_owned(),
            )
        });
        let src = PrivateRegistrySource::new().with_endpoint(
            "freighter",
            PrivateRegistryEndpoint {
                oci_url: Some(base),
                ..Default::default()
            },
        );
        let target = ReleaseTarget::private("freighter", PrivateRegistryApi::Oci, "webfold/sentryfold");
        let err = src.fetch_published(&target).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("401"), "{msg}");
        assert!(
            msg.contains("CARGO_REGISTRIES_FREIGHTER_CREDENTIAL_PROVIDER"),
            "{msg}"
        );
        assert!(
            msg.contains("CARETAKERS_BUMP_REGISTRY_FREIGHTER_TOKEN_FILE"),
            "{msg}"
        );
        assert!(!msg.contains("auth required"), "{msg}");
        handle.join().unwrap();
    }

    #[test]
    fn private_registry_reads_the_token_file_and_sends_cargo_a_bare_authorization() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("freighter-cargo-token");
        std::fs::write(&token_path, "test-token-not-a-secret\n").unwrap();
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o400)).unwrap();

        let (base, handle) = spawn_http_mock(1, |path, req| {
            assert_eq!(path, "/index/de/mo/demo");
            assert!(
                req.to_ascii_lowercase()
                    .contains("authorization: test-token-not-a-secret"),
                "the cargo index must receive the bare token: {req}"
            );
            assert!(
                !req.to_ascii_lowercase().contains("bearer "),
                "cargo does not use a Bearer scheme: {req}"
            );
            (200, vec![], "{\"name\":\"demo\",\"vers\":\"0.1.0\"}\n".to_owned())
        });
        let src = PrivateRegistrySource::new().with_endpoint(
            "freighter",
            PrivateRegistryEndpoint {
                cargo_index_url: Some(format!("{base}/index/")),
                token_file: Some(token_path),
                ..Default::default()
            },
        );
        let target = ReleaseTarget::private("freighter", PrivateRegistryApi::Cargo, "demo");
        let inv = src.fetch_published(&target).unwrap();
        assert_eq!(inv.versions, vec!["0.1.0"]);
        handle.join().unwrap();
    }

    /// Tiny deterministic HTTP server on 127.0.0.1:0 so real Docker Hub, GHCR, crates.io and
    /// private-registry HTTP adapters are tested end-to-end without touching the internet.
    fn spawn_http_mock<F>(expected_requests: usize, handler: F) -> (String, std::thread::JoinHandle<()>)
    where
        F: Fn(&str, &str) -> (u16, Vec<(&'static str, String)>, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_bytes = Vec::new();
                let mut chunk = [0u8; 1024];
                while !req_bytes.windows(4).any(|w| w == b"\r\n\r\n") && req_bytes.len() < 8192 {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req_bytes.extend_from_slice(&chunk[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&req_bytes).into_owned();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, headers, body) = handler(path, &req);
                let mut resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                resp.push_str(&body);
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn docker_hub_http_adapter_paginates_and_handles_404() {
        let (base, handle) = spawn_http_mock(3, |path, _req| {
            match path {
            "/v2/repositories/webfold/terredactal/tags?page_size=100" => (
                200,
                vec![],
                r#"{"count":3,"next":"/v2/repositories/webfold/terredactal/tags?page=2","results":[{"name":"v0.1.1"},{"name":"latest"}]}"#.to_owned(),
            ),
            "/v2/repositories/webfold/terredactal/tags?page=2" => (
                200,
                vec![],
                r#"{"count":3,"next":null,"results":[{"name":"v0.2.0"}]}"#.to_owned(),
            ),
            _ => (404, vec![], r#"{"message":"not found"}"#.to_owned()),
        }
        });

        let src = DockerHubSource::new().with_base_url(&base);
        let ok_target = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal");
        let inv = src.fetch_published(&ok_target).unwrap();
        assert_eq!(inv.tags, vec!["v0.1.1", "latest", "v0.2.0"]);
        assert_eq!(inv.versions, vec!["0.1.1", "0.2.0"]);

        let missing = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/missing");
        let err = src.fetch_published(&missing).unwrap_err();
        assert!(matches!(err, RegistryReadError::HttpStatus { status: 404, .. }));
        handle.join().unwrap();
    }

    #[test]
    fn ghcr_http_adapter_fetches_anonymous_token_and_paginates_link_header() {
        let (base, handle) = spawn_http_mock(3, |path, req| match path {
            "/token?service=ghcr.io&scope=repository:webfold-ai/freighter:pull" => {
                (200, vec![], r#"{"token":"anon-tok-123"}"#.to_owned())
            }
            "/v2/webfold-ai/freighter/tags/list?n=100" => {
                assert!(
                    req.contains("authorization: Bearer anon-tok-123")
                        || req.contains("Authorization: Bearer anon-tok-123"),
                    "missing bearer header in request: {req}"
                );
                (
                    200,
                    vec![(
                        "Link",
                        r#"</v2/webfold-ai/freighter/tags/list?last=v2.0.0&n=100>; rel="next""#.to_owned(),
                    )],
                    r#"{"name":"webfold-ai/freighter","tags":["v2.0.0"]}"#.to_owned(),
                )
            }
            "/v2/webfold-ai/freighter/tags/list?last=v2.0.0&n=100" => (
                200,
                vec![],
                r#"{"name":"webfold-ai/freighter","tags":["v2.0.1","latest"]}"#.to_owned(),
            ),
            other => (404, vec![], format!("unexpected path {other}")),
        });

        let src = GhcrSource::new().with_base_url(&base);
        let target = ReleaseTarget::new(RegistryKind::Ghcr, "webfold-ai/freighter");
        let inv = src.fetch_published(&target).unwrap();
        assert_eq!(inv.tags, vec!["v2.0.0", "v2.0.1", "latest"]);
        assert_eq!(inv.versions, vec!["2.0.0", "2.0.1"]);
        handle.join().unwrap();
    }

    #[test]
    fn crates_io_http_adapter_reads_versions_and_sends_user_agent() {
        let (base, handle) = spawn_http_mock(2, |path, req| match path {
            "/api/v1/crates/everystate" => {
                assert!(
                    req.to_ascii_lowercase().contains("user-agent: caretaker-bump/"),
                    "missing descriptive user-agent: {req}"
                );
                (
                    200,
                    vec![],
                    r#"{"crate":{"id":"everystate"},"versions":[{"num":"0.4.8"},{"num":"0.4.9"}]}"#
                        .to_owned(),
                )
            }
            _ => (404, vec![], r#"{"errors":[{"detail":"Not Found"}]}"#.to_owned()),
        });

        let src = CratesIoSource::new().with_base_url(&base);
        let target = ReleaseTarget::new(RegistryKind::CratesIo, "everystate");
        let inv = src.fetch_published(&target).unwrap();
        assert!(inv.tags.is_empty());
        assert_eq!(inv.versions, vec!["0.4.8", "0.4.9"]);

        let missing = ReleaseTarget::new(RegistryKind::CratesIo, "no-such-crate");
        assert!(matches!(
            src.fetch_published(&missing),
            Err(RegistryReadError::HttpStatus { status: 404, .. })
        ));
        handle.join().unwrap();
    }

    #[test]
    fn http_adapter_reports_timeout_as_unverified() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_millis(600));
            }
        });
        let src = HttpRegistrySource::new().with_timeout(Duration::from_millis(150));
        let src = HttpRegistrySource {
            docker_hub: src.docker_hub.with_base_url(format!("http://{addr}")),
            ..src
        };
        let target = ReleaseTarget::new(RegistryKind::DockerHub, "webfold/terredactal");
        let report = check_registry(&[target], v("0.1.1"), &tag_set(&["v0.1.0"]), &src);
        assert_eq!(report.status, RegistryStatus::Unverified);
        assert!(
            report.findings[0].detail.contains("timed out"),
            "{:?}",
            report.findings
        );
        handle.join().unwrap();
    }
}
