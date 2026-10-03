//! Repository inventory + Rust classification.
//!
//! The inventory keeps a record per repository the daemon manages:
//! tier, lifecycle, kind, ownership, and the policy bundle that applies.
//! Phase-1 inspections run from disk for known clone-on-disk repos; the
//! adapters are queried for hosted repos.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use walkdir::WalkDir;

use caretaker_cargo::manifest::parse_semantic;
use caretaker_domain::{identifier::RepositoryId, BranchName, GitSha, ProviderKind, TenantId};

pub mod classify;
pub mod config;
pub mod policy_assignment;
pub mod tier;

#[derive(Debug, Error)]
pub enum InventoryError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("toml: {0}")]
    Toml(String),

    #[error("missing: {0}")]
    Missing(String),
}

/// The canonical repository record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryRecord {
    pub id: RepositoryId,
    pub tenant_id: TenantId,
    pub forge_kind: ProviderKind,
    pub instance: String,
    pub namespace: String,
    pub name: String,
    pub native_id: String,
    pub canonical_uri: String,
    pub default_branch: BranchName,
    pub head_sha: Option<GitSha>,
    pub classification: RepositoryClassification,
    pub ownership: Ownership,
    pub policy_bundle: PolicyAssignment,
    pub lifecycle_state: LifecycleState,
    pub enroll_mode: EnrolMode,
    pub last_synced_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryClassification {
    pub kind: RepositoryKind,
    pub criticality: Criticality,
    pub exposure: Exposure,
    pub release_mode: ReleaseMode,
    /// Discovered during the periodic inspect. `languages` are a
    /// name → byte-share map.
    pub languages: BTreeMap<String, f32>,
    /// True if the repository carries `Cargo.toml` at the root or in
    /// any workspace member.
    pub has_cargo_manifest: bool,
    pub has_cargo_lock: bool,
    pub has_rust_toolchain_file: bool,
    /// Heuristic Rust-ness score (0.0–1.0). 1.0 means `Cargo.toml` +
    /// lockfile + toolchain + 100% Rust files at the root.
    pub rust_score: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryKind {
    /// Library crate published to crates.io.
    RustLibrary,
    /// CLI binary crate.
    RustCli,
    /// Long-running service (HTTP server, gRPC server, daemon).
    RustService,
    /// Internal shared crate (workspace-local).
    RustInternalLibrary,
    /// Mixed: workspace with multiple crate kinds.
    RustWorkspace,
    /// Container / Terraform / Helm repository.
    Infra,
    /// Non-Rust, non-infra (e.g., TypeScript dashboard).
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Criticality {
    /// Internet-facing tier-0 service: outages cost money.
    Tier0,
    /// Internal critical service: humans depend on it.
    Tier1,
    /// Non-critical internal service.
    Tier2,
    /// Tier-3 = dev tooling / personal.
    Tier3,
}

impl Criticality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tier0 => "tier-0",
            Self::Tier1 => "tier-1",
            Self::Tier2 => "tier-2",
            Self::Tier3 => "tier-3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    Public,
    Internal,
    CustomerHosted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseMode {
    /// Published to crates.io (or to a private Cargo registry).
    CratesIo,
    /// Internal registry only.
    PrivateRegistry,
    /// Never published — workspace-internal only.
    Internal,
    /// No crate publishing. (Docker image, edge binary, etc.)
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ownership {
    pub team: Option<String>,
    pub maintainers: Vec<String>,
    pub escalation: Option<String>,
    pub codeowners_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct PolicyAssignment {
    pub bundle_name: Option<String>,
    pub bundle_digest: Option<String>,
    pub tenant_overlay: Option<String>,
    pub repo_overlay: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    Active,
    Maintenance,
    Frozen,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrolMode {
    /// Only emit events; never open PRs/MRs.
    Observe,
    /// Open PRs/MRs; humans merge.
    Assist,
    /// Open PRs/MRs + candidate merge validation + merge API execution.
    Authoritative,
}

impl EnrolMode {
    pub fn writes(self) -> bool {
        !matches!(self, Self::Observe)
    }
    pub fn merges(self) -> bool {
        matches!(self, Self::Authoritative)
    }
}

/// Heuristics used by `inspect_path`. The classifier keeps rules
/// configurable via `caretaker-policy` — Phase 1 ships a default ruleset
/// and reads repo-local overrides on the periodic inspect.
#[derive(Debug, Clone)]
pub struct Inspector;

impl Inspector {
    /// Inspect a local checkout. Returns a `RepositoryClassification`.
    /// Errors when the path is not a recognised repository (no
    /// `Cargo.toml` *and* no infra file markers); the caller decides
    /// whether that's a "skip me" or a "fail me" signal.
    pub fn inspect(&self, root: &Path) -> Result<RepositoryClassification, InventoryError> {
        let manifest_path = root.join("Cargo.toml");
        let lock_path = root.join("Cargo.lock");
        let toolchain_path = root.join("rust-toolchain.toml");
        let toolchain_other = root.join("rust-toolchain");

        let has_cargo_manifest = manifest_path.exists();
        let has_cargo_lock = lock_path.exists();
        let has_rust_toolchain_file = toolchain_path.exists() || toolchain_other.exists();

        let (kind, languages, rust_score) = if has_cargo_manifest {
            let text = std::fs::read_to_string(&manifest_path).map_err(InventoryError::Io)?;
            let cargo_manifest = parse_semantic(&text).map_err(|e| InventoryError::Toml(e.to_string()))?;
            let mut map = BTreeMap::new();
            map.insert("Rust".to_owned(), 1.0_f32.min(rust_file_share(root)));
            (
                classify::kind_from_manifest(&cargo_manifest),
                map,
                classify::rust_score(&cargo_manifest, rust_file_share(root)),
            )
        } else {
            (RepositoryKind::Other, BTreeMap::new(), 0.0)
        };

        Ok(RepositoryClassification {
            kind,
            criticality: Criticality::Tier3,
            exposure: Exposure::Internal,
            release_mode: ReleaseMode::Internal,
            languages,
            has_cargo_manifest,
            has_cargo_lock,
            has_rust_toolchain_file,
            rust_score,
        })
    }
}

fn rust_file_share(root: &Path) -> f32 {
    let mut total = 0u64;
    let mut rust = 0u64;
    for entry in WalkDir::new(root).max_depth(8).into_iter().flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str());
        match ext {
            Some("rs") => {
                rust += 1;
                total += 1;
            }
            Some("toml") | Some("lock") => {
                // Rust manifests; counted but small weight.
                total += 1;
            }
            Some("py") | Some("ts") | Some("tsx") | Some("js") | Some("go") | Some("java") | Some("rb")
            | Some("cs") => {
                total += 1;
            }
            _ => {}
        }
    }
    if total == 0 {
        return 0.0;
    }
    (rust as f32) / (total as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifier_uses_cargo_manifest() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"[package]
name = "demo"
version = "0.0.1"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("lib.rs"), "// lib").unwrap();
        let c = Inspector.inspect(dir.path()).unwrap();
        assert!(c.has_cargo_manifest);
        assert!(!c.has_cargo_lock);
        assert!(c.rust_score > 0.0);
    }

    #[test]
    fn non_rust_repo_is_classified_other() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "# nothing").unwrap();
        let c = Inspector.inspect(dir.path()).unwrap();
        assert_eq!(c.kind, RepositoryKind::Other);
        assert!(!c.has_cargo_manifest);
    }
}
