//! Layered policy bundles — TOML.
//!
//! The durable shape. Loaded by the daemon at startup and on policy
//! rotation. Evaluated per `Change` (or pre-`Change` decision on a
//! plan). Bundles are pinned by SHA-256 digest; the daemon rejects an
//! update without a corresponding rollout event.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod authorize;
pub use authorize::CedarStubAuthorizer;
pub mod automerge;
pub mod baseline;
pub mod waiver;

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;

use caretaker_domain::digest::Digest;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy parse: {0}")]
    Parse(String),

    #[error("policy schema: {0}")]
    Schema(String),

    #[error("policy not found: {0}")]
    NotFound(String),

    #[error("policy version mismatch: expected {expected}, got {actual}")]
    VersionMismatch { expected: String, actual: String },
}

pub type PolicyResult<T> = std::result::Result<T, PolicyError>;

/// A single layer of policy. The effective policy is a stack of layers
/// — built-in defaults at the bottom, repo-local at the top.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyLayer {
    pub name: String,
    pub source: LayerSource,
    pub schema: String,
    pub data: PolicyData,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerSource {
    Builtin,
    Global,
    Tenant,
    Team,
    RepositoryInherited,
    RepositoryLocal,
    Exception,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct PolicyData {
    #[serde(default)]
    pub meta: Meta,
    #[serde(default)]
    pub enrolment: Enrolment,
    #[serde(default)]
    pub managers: Managers,
    #[serde(default)]
    pub datasources: Datasources,
    #[serde(default)]
    pub verification: Verification,
    #[serde(default)]
    pub automerge: AutoMerge,
    #[serde(default)]
    pub schedule: Schedule,
    #[serde(default)]
    pub concurrency: Concurrency,
    #[serde(default)]
    pub exceptions: Exceptions,
    #[serde(default)]
    pub merge: MergePolicy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Meta {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Enrolment {
    #[serde(default)]
    pub match_: Vec<EnrolmentRule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EnrolmentRule {
    pub kind: Option<String>,
    pub lifecycle: Option<String>,
    pub namespace: Option<String>,
    pub team: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Managers {
    #[serde(default)]
    pub cargo: Option<ManagerCargo>,
    #[serde(default)]
    pub rust_toolchain: Option<ManagerRustToolchain>,
    #[serde(default)]
    pub actions_gitea: Option<ManagerProvider>,
    #[serde(default)]
    pub actions_github: Option<ManagerProvider>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ManagerCargo {
    pub enabled: bool,
    pub manifest_paths: Vec<String>,
    pub lockfile_paths: Vec<String>,
    pub respect_patches: bool,
    pub respect_replaces: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ManagerRustToolchain {
    pub enabled: bool,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ManagerProvider {
    pub enabled: bool,
    pub provider: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Datasources {
    #[serde(default)]
    pub crates_io: Option<DatasourceCfg>,
    #[serde(default)]
    pub private_cargo: Option<DatasourceCfg>,
    #[serde(default)]
    pub advisories: Option<AdvisoriesCfg>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DatasourceCfg {
    pub kind: String,
    pub endpoint: Option<String>,
    pub cache_ttl_seconds: Option<u64>,
    pub negative_cache_ttl: Option<u64>,
    pub respect_yanked: Option<bool>,
    pub minimum_release_age_days: Option<u32>,
    pub credential_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AdvisoriesCfg {
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Verification {
    pub default_profile: Option<String>,
    pub profiles: std::collections::BTreeMap<String, ProfileCfg>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ProfileCfg {
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AutoMerge {
    pub allow: Vec<AutoMergeRule>,
    pub deny: Vec<AutoMergeRule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AutoMergeRule {
    #[serde(default)]
    pub update_types: Vec<String>,
    #[serde(default)]
    pub direct: Option<bool>,
    #[serde(default)]
    pub required_checks: Vec<String>,
    #[serde(default)]
    pub release_age_days_min: Option<u32>,
    #[serde(default)]
    pub dependency_roles: Vec<String>,
    #[serde(default)]
    pub advisory_severity_at_or_above: Option<String>,
    #[serde(default)]
    pub repository_tiers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Schedule {
    pub update_window: Option<String>,
    pub blackout_windows: Vec<Blackout>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Blackout {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Concurrency {
    pub global_max_open_changes: Option<u32>,
    pub per_repo_max_open: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Exceptions {
    pub default_expiry_days: Option<u32>,
    pub require_security_approver: Option<bool>,
    pub require_owner: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct MergePolicy {
    pub strategy: Option<String>,
    pub allow_force_push: Option<bool>,
    pub require_signed_commits: Option<bool>,
    pub protect_branches: Vec<String>,
}

/// A policy bundle — the loaded form, with its digest pinned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub layers: Vec<PolicyLayer>,
    pub digest: Digest,
    pub loaded_at: DateTime<Utc>,
}

impl PolicyBundle {
    /// Parse a TOML document into one layer.
    pub fn parse_layer(text: &str) -> PolicyResult<PolicyLayer> {
        let value: toml::Value =
            toml::from_str(text).map_err(|e| PolicyError::Parse(e.message().to_owned()))?;
        let name = value
            .get("meta")
            .and_then(|v| v.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed")
            .to_owned();
        let source = value
            .get("__source__")
            .and_then(|v| v.as_str())
            .and_then(|s| match s {
                "builtin" => Some(LayerSource::Builtin),
                "global" => Some(LayerSource::Global),
                "tenant" => Some(LayerSource::Tenant),
                "team" => Some(LayerSource::Team),
                "repository_inherited" => Some(LayerSource::RepositoryInherited),
                "repository_local" => Some(LayerSource::RepositoryLocal),
                "exception" => Some(LayerSource::Exception),
                _ => None,
            })
            .unwrap_or(LayerSource::RepositoryLocal);
        let schema = value
            .get("__schema__")
            .and_then(|v| v.as_str())
            .unwrap_or("caretaker-policy/v1")
            .to_owned();
        let data: PolicyData =
            toml::from_str(text).map_err(|e| PolicyError::Parse(e.message().to_owned()))?;
        Ok(PolicyLayer {
            name,
            source,
            schema,
            data,
        })
    }

    /// Build a bundle from one or more layers, deep-merging. The
    /// effective `digest` is `sha256` over a deterministic serialisation
    /// of the merged shape.
    pub fn stack(layers: Vec<PolicyLayer>) -> PolicyResult<Self> {
        if layers.is_empty() {
            return Err(PolicyError::NotFound("no layers provided".to_owned()));
        }
        // Merge: later layers override earlier ones.
        let mut merged = PolicyData::default();
        for layer in &layers {
            merge_into(&mut merged, &layer.data);
        }
        let serialised = serde_json::to_string(&merged).map_err(|e| PolicyError::Schema(e.to_string()))?;
        let mut hasher = sha2::Sha256::new();
        hasher.update(serialised.as_bytes());
        let bytes = hasher.finalize();
        Ok(PolicyBundle {
            digest: Digest::sha256_hex(&hex::encode(bytes)),
            layers,
            loaded_at: Utc::now(),
        })
    }

    pub fn merged(&self) -> PolicyData {
        let mut merged = PolicyData::default();
        for layer in &self.layers {
            merge_into(&mut merged, &layer.data);
        }
        merged
    }
}

fn merge_into(base: &mut PolicyData, overlay: &PolicyData) {
    if overlay.meta.name.is_some() {
        base.meta.name = overlay.meta.name.clone();
    }
    if overlay.meta.description.is_some() {
        base.meta.description = overlay.meta.description.clone();
    }
    if !overlay.enrolment.match_.is_empty() {
        base.enrolment.match_ = overlay.enrolment.match_.clone();
    }
    if overlay.managers.cargo.is_some() {
        base.managers.cargo = overlay.managers.cargo.clone();
    }
    if overlay.managers.rust_toolchain.is_some() {
        base.managers.rust_toolchain = overlay.managers.rust_toolchain.clone();
    }
    if overlay.datasources.crates_io.is_some() {
        base.datasources.crates_io = overlay.datasources.crates_io.clone();
    }
    if overlay.datasources.private_cargo.is_some() {
        base.datasources.private_cargo = overlay.datasources.private_cargo.clone();
    }
    if overlay.verification.default_profile.is_some() {
        base.verification.default_profile = overlay.verification.default_profile.clone();
    }
    if !overlay.verification.profiles.is_empty() {
        for (k, v) in &overlay.verification.profiles {
            base.verification.profiles.insert(k.clone(), v.clone());
        }
    }
    if !overlay.automerge.allow.is_empty() {
        base.automerge.allow = overlay.automerge.allow.clone();
    }
    if !overlay.automerge.deny.is_empty() {
        base.automerge.deny = overlay.automerge.deny.clone();
    }
    if overlay.schedule.update_window.is_some() {
        base.schedule.update_window = overlay.schedule.update_window.clone();
    }
    if !overlay.schedule.blackout_windows.is_empty() {
        base.schedule.blackout_windows = overlay.schedule.blackout_windows.clone();
    }
    if overlay.concurrency.global_max_open_changes.is_some() {
        base.concurrency.global_max_open_changes = overlay.concurrency.global_max_open_changes;
    }
    if overlay.concurrency.per_repo_max_open.is_some() {
        base.concurrency.per_repo_max_open = overlay.concurrency.per_repo_max_open;
    }
    if overlay.exceptions.default_expiry_days.is_some() {
        base.exceptions.default_expiry_days = overlay.exceptions.default_expiry_days;
    }
    if overlay.exceptions.require_security_approver.is_some() {
        base.exceptions.require_security_approver = overlay.exceptions.require_security_approver;
    }
    if overlay.exceptions.require_owner.is_some() {
        base.exceptions.require_owner = overlay.exceptions.require_owner;
    }
    if overlay.merge.strategy.is_some() {
        base.merge.strategy = overlay.merge.strategy.clone();
    }
    if overlay.merge.allow_force_push.is_some() {
        base.merge.allow_force_push = overlay.merge.allow_force_push;
    }
    if overlay.merge.require_signed_commits.is_some() {
        base.merge.require_signed_commits = overlay.merge.require_signed_commits;
    }
    if !overlay.merge.protect_branches.is_empty() {
        let mut set: BTreeSet<String> = base.merge.protect_branches.iter().cloned().collect();
        for b in &overlay.merge.protect_branches {
            set.insert(b.clone());
        }
        base.merge.protect_branches = set.into_iter().collect();
    }
}

/// A small loader that loads layers from in-memory text, useful for
/// tests and for embedding the defaults in `caretakerd`.
#[derive(Debug, Default, Clone)]
pub struct PolicyLoader {
    pub embedded_builtins: Vec<String>,
}

impl PolicyLoader {
    pub fn with_defaults() -> Self {
        Self {
            embedded_builtins: vec![include_str!("../../examples/minimal-config.toml").to_owned()],
        }
    }

    pub fn load_embedded(&self) -> PolicyResult<PolicyBundle> {
        let mut layers = Vec::new();
        for src in &self.embedded_builtins {
            layers.push(PolicyBundle::parse_layer(src)?);
        }
        PolicyBundle::stack(layers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config() {
        let layer = PolicyBundle::parse_layer(include_str!("../../examples/minimal-config.toml")).unwrap();
        assert!(layer.data.managers.cargo.is_some());
        assert!(!layer.data.verification.profiles.is_empty());
    }

    #[test]
    fn stacked_bundle_produces_a_digest() {
        let layer = PolicyBundle::parse_layer(include_str!("../../examples/minimal-config.toml")).unwrap();
        let bundle = PolicyBundle::stack(vec![layer]).unwrap();
        let digest = bundle.digest.to_string();
        assert!(digest.starts_with("sha256:"));
        assert!(digest.len() > 10);
    }
}
