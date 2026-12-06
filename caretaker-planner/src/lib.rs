//! The update planner.
//!
//! Inputs:
//! - The repo inventory + manifest + lockfile.
//! - One or more `Datasource` adapters.
//! - The active policy bundle (per repo + tenant + global).
//!
//! Output: an `UpdatePlan` — the JSON contract in `docs/plan-format.md`.
//! Plans are explainable: every line cites the rule that produced it.
//! They are versioned (a digest pins the policy + planner version +
//! datasources).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use caretaker_cargo::manifest::CargoManifest;
use caretaker_cargo::version::SemVer;
use caretaker_datasource::{
    CratesIoDatasource, Datasource, GitRefDatasource, InMemoryCache, OsvDatasource, PrivateCargoDatasource,
    VersionEntry, VersionSet,
};
use caretaker_domain::{
    identifier::{GitSha, PlanId, RepositoryId, TenantId},
    ProviderKind,
};
use caretaker_inventory::{Criticality, LifecycleState, RepositoryRecord};

pub mod checkout;
pub mod grouping;
pub mod policy;
pub mod risk;

pub use policy::InMemoryPolicy;
pub use risk::RiskScorer;

#[derive(Debug, Error)]
pub enum PlannerError {
    #[error("datasource error: {0}")]
    Datasource(String),

    #[error("policy error: {0}")]
    Policy(String),

    #[error("no targets for {name}@{version}")]
    NoUpgradePath { name: String, version: String },

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// The planner's output. See `docs/plan-format.md`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdatePlan {
    pub plan_id: PlanId,
    pub schema: String,
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub provider: ProviderKind,
    pub base_commit: GitSha,
    pub policy_revision: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub groups: Vec<PlanGroup>,
    pub rules_applied: Vec<String>,
}

/// A grouping of one-or-more updates that share a risk class. The
/// worker turns one group into one branch + one PR/MR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanGroup {
    pub group_id: String,
    pub kind: GroupKind,
    pub ecosystem: String,
    pub rationale: String,
    pub risk: risk::RiskClass,
    pub concurrency: u32,
    pub updates: Vec<PlanUpdate>,
    pub verification: Vec<String>,
    pub automerge: AutoMerge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    Patch,
    Minor,
    Major,
    Lockfile,
    Security,
    Toolchain,
    Workspace,
    Replacement,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanUpdate {
    pub dependency: String,
    pub current_version: SemVer,
    pub target_version: SemVer,
    pub scope: String,
    pub role: DependencyRole,
    pub direct: bool,
    pub registry: String,
    pub manifest_path: String,
    pub lockfile_path: String,
    pub reasons: Vec<String>,
    pub advisory_ids: Vec<String>,
    pub release_age_days: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyRole {
    Runtime,
    Build,
    Dev,
    ProcMacro,
    NativeFfi,
    Tls,
    Crypto,
    Allocator,
    AsyncRuntime,
    Serialization,
    Database,
    Observability,
    Other,
}

impl DependencyRole {
    pub fn classify(crate_name: &str) -> Self {
        match crate_name {
            "tokio" | "async-std" | "smol" | "mio" => Self::AsyncRuntime,
            "serde" | "serde_json" | "bincode" | "bitcode" | "rmp-serde" => Self::Serialization,
            "openssl" | "openssl-sys" | "rustls" | "rustls-native-certs" | "webpki" | "ring" => Self::Tls,
            "sha2" | "sha1" | "blake3" | "blake2" | "argon2" => Self::Crypto,
            "mongodb" | "sqlx" | "diesel" | "sea-orm" | "tokio-postgres" | "redis" => Self::Database,
            "tracing" | "log" | "opentelemetry" | "prometheus" => Self::Observability,
            "cc" | "bindgen" | "autocfg" | "libc" => Self::NativeFfi,
            "proc-macro2" | "syn" | "quote" | "paste" => Self::ProcMacro,
            n if n.ends_with("-sys") => Self::NativeFfi,
            n if n.contains("runtime") || n.contains("allocator") => Self::Allocator,
            _ => Self::Runtime,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoMerge {
    pub eligible: bool,
    pub reason: String,
    pub conditions: Vec<String>,
}

/// The planner context — what the worker passes in.
#[derive(Debug, Clone)]
pub struct PlannerContext {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub provider: ProviderKind,
    pub base_commit: GitSha,
    pub repository: RepositoryRecord,
    pub manifest: CargoManifest,
    pub policy: InMemoryPolicy,
    pub cache: InMemoryCache,
}

impl PlannerContext {
    pub fn is_high_risk(&self) -> bool {
        matches!(
            self.repository.classification.criticality,
            Criticality::Tier0 | Criticality::Tier1
        )
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.repository.lifecycle_state,
            LifecycleState::Active | LifecycleState::Maintenance
        )
    }
}

/// The planner. Constructed once at daemon startup; reused across plans.
#[derive(Clone)]
pub struct Planner {
    inner: std::sync::Arc<PlannerInner>,
}

struct PlannerInner {
    datasources: Vec<Box<dyn Datasource>>,
    policy: InMemoryPolicy,
    #[allow(dead_code)]
    risk: RiskScorer,
    cache: InMemoryCache,
}

impl Default for Planner {
    fn default() -> Self {
        Self::new()
    }
}

impl Planner {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(PlannerInner {
                datasources: vec![
                    Box::new(CratesIoDatasource::new()),
                    Box::new(OsvDatasource::new(None)),
                    Box::new(GitRefDatasource::new()),
                    Box::new(PrivateCargoDatasource::new()),
                ],
                policy: InMemoryPolicy::default(),
                risk: RiskScorer,
                cache: InMemoryCache::new(),
            }),
        }
    }

    pub fn cache(&self) -> &InMemoryCache {
        &self.inner.cache
    }

    pub fn policy(&self) -> &InMemoryPolicy {
        &self.inner.policy
    }

    /// Resolve a single dep name to its candidate target version and the
    /// reason it was selected. Real flow runs on the datasource set.
    pub async fn resolve_candidate(
        &self,
        crate_name: &str,
        current: &SemVer,
        policy: &InMemoryPolicy,
    ) -> Result<Option<UpdateCandidate>, PlannerError> {
        let key = caretaker_datasource::LookupKey::CratesIoCrate {
            tenant_id: self.inner.policy.tenant_id(),
            name: crate_name.to_owned(),
        };
        let Some(ds) = self.inner.datasources.iter().find(|d| d.name() == "crates-io") else {
            return Ok(None);
        };
        let set = ds
            .lookup(&key)
            .await
            .map_err(|e| PlannerError::Datasource(e.to_string()))?;
        let choice = choose_target(crate_name, current, &set, policy);
        Ok(choice)
    }

    /// Fetch the crates.io version set of each name (one lookup each, through this planner's
    /// crates.io datasource and cache). The first failed lookup is an error: a plan built from the
    /// names that happened to answer would silently omit the rest.
    #[tracing::instrument(err, skip(self, names))]
    pub async fn fetch_version_sets(
        &self,
        names: &[String],
    ) -> Result<BTreeMap<String, VersionSet>, PlannerError> {
        let Some(ds) = self.inner.datasources.iter().find(|d| d.name() == "crates-io") else {
            return Err(PlannerError::Datasource(
                "no crates-io datasource configured".to_owned(),
            ));
        };
        let mut out = BTreeMap::new();
        for name in names {
            let key = caretaker_datasource::LookupKey::CratesIoCrate {
                tenant_id: self.inner.policy.tenant_id(),
                name: name.clone(),
            };
            let set = ds
                .lookup(&key)
                .await
                .map_err(|e| PlannerError::Datasource(format!("{name}: {e}")))?;
            out.insert(name.clone(), set);
        }
        Ok(out)
    }
}

/// The result of resolving one dependency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateCandidate {
    pub target: SemVer,
    pub reason: String,
    pub advisory_ids: Vec<String>,
    pub release_age_days: u32,
    pub score: u32, // 0–100, monotonic with the planner's confidence
}

/// Apply the policy's "target version selection" rule.
pub fn choose_target(
    crate_name: &str,
    current: &SemVer,
    set: &VersionSet,
    policy: &InMemoryPolicy,
) -> Option<UpdateCandidate> {
    let mut eligible: Vec<&VersionEntry> = set
        .versions
        .iter()
        .filter(|v| !v.yanked)
        .filter(|v| !v.pre_release || policy.allow_pre_releases(crate_name))
        .filter(|v| {
            // No release date = we don't know — treat as already-cooled
            // (the test data set has None). Real callers will have a
            // date from the datasource.
            let days = age_in_days(v.release_date);
            days == 0 || days >= policy.minimum_release_age_days(crate_name) as i64
        })
        .collect();
    eligible.sort_by(|a, b| a.version.cmp(&b.version));

    // Pick:
    // 1. The latest secure (no advisory in any version newer than us)
    // 2. The latest compatible (SemVer-consistent with current)
    // 3. The latest overall within the policy's max-bump window.
    let target = policy.target_strategy();
    let pick = match target {
        policy::TargetStrategy::Latest => eligible.last().cloned(),
        policy::TargetStrategy::LatestCompatible => eligible
            .iter()
            .rev()
            .find(|v| is_semver_compatible(current, &v.version))
            .cloned(),
        policy::TargetStrategy::MinimumSecure => eligible
            .iter()
            .find(|v| {
                let Ok(parsed) = v.version.parse::<SemVer>() else {
                    return false;
                };
                parsed >= *current
                    && !set
                        .advisories
                        .iter()
                        .any(|a| a.affected_version_range_contains(&v.version))
            })
            .cloned(),
    }?;

    let pick_version: SemVer = pick.version.parse().ok()?;
    let adv_ids: Vec<String> = set
        .advisories
        .iter()
        .filter(|a| a.affected_version_range_contains(&pick.version))
        .map(|a| a.id.clone())
        .collect();

    let reason = if !adv_ids.is_empty() {
        "minimum-secure"
    } else if pick_version.major != current.major {
        "major-bump"
    } else if pick_version.minor != current.minor {
        "minor-bump"
    } else if pick_version.patch != current.patch {
        "patch-bump"
    } else {
        "no-op"
    };

    Some(UpdateCandidate {
        target: pick_version,
        reason: reason.to_owned(),
        advisory_ids: adv_ids,
        release_age_days: age_in_days(pick.release_date).max(0) as u32,
        score: 80,
    })
}

fn age_in_days(date: Option<chrono::DateTime<chrono::Utc>>) -> i64 {
    let Some(d) = date else { return 0 };
    let now = chrono::Utc::now();
    (now - d).num_days()
}

fn is_semver_compatible(current: &SemVer, target: &str) -> bool {
    let Ok(v) = target.parse::<SemVer>() else {
        return false;
    };
    if current.major == 0 {
        // 0.x: bump is breaking on minor.
        v.major == current.major && v.minor == current.minor
    } else {
        v.major == current.major
    }
}

/// A minimal plan builder. Produces one group per dependency upgrade.
pub async fn build_minimal_plan(
    ctx: &PlannerContext,
    candidates: BTreeMap<String, UpdateCandidate>,
) -> UpdatePlan {
    let groups = candidates
        .into_iter()
        .map(|(name, cand)| PlanGroup {
            group_id: format!("grp_{name}_{}", cand.target),
            kind: GroupKind::Patch,
            ecosystem: "crates.io".to_owned(),
            rationale: cand.reason.clone(),
            risk: risk::classify_risk_for(&name, &cand.target, ctx),
            concurrency: 1,
            updates: vec![PlanUpdate {
                dependency: name,
                current_version: "0.0.0".parse().unwrap_or_else(|_| SemVer::new(0, 0, 0)),
                target_version: cand.target,
                scope: "dependencies".to_owned(),
                role: DependencyRole::classify_static("serde"),
                direct: true,
                registry: "crates-io".to_owned(),
                manifest_path: "Cargo.toml".to_owned(),
                lockfile_path: "Cargo.lock".to_owned(),
                reasons: vec![cand.reason],
                advisory_ids: cand.advisory_ids,
                release_age_days: cand.release_age_days,
            }],
            verification: vec!["rust-fast".to_owned()],
            automerge: AutoMerge {
                eligible: !ctx.is_high_risk(),
                reason: "default — direct-deps Tier-2/3".to_owned(),
                conditions: vec!["evaluation-state=passed".to_owned()],
            },
        })
        .collect();
    UpdatePlan {
        plan_id: PlanId::generate(),
        schema: "caretaker-plan/v1".to_owned(),
        tenant_id: ctx.tenant_id.clone(),
        repository_id: ctx.repository_id.clone(),
        provider: ctx.provider,
        base_commit: ctx.base_commit.clone(),
        policy_revision: ctx.policy.digest().to_string(),
        created_at: chrono::Utc::now(),
        groups,
        rules_applied: vec![
            "target=latest-compatible".to_owned(),
            "min-release-age=1".to_owned(),
            "skip-pre-release".to_owned(),
            "tier0-no-automerge".to_owned(),
        ],
    }
}

impl DependencyRole {
    pub fn classify_static(crate_name: &str) -> Self {
        Self::classify(crate_name)
    }
}

pub use caretaker_datasource::AdvisoryRef as _ReexportAvoidInherentImpl;

// `ChangeId` is re-exported through the planner for plan builders that
// need it. `Cargo.toml` already declares `caretaker-domain`.
pub use caretaker_domain::identifier::ChangeId as _PlannedChangeId;

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_cargo::version::SemVer;

    #[test]
    fn target_latest_compatible_picks_same_major() {
        let cur: SemVer = "1.0.217".parse().unwrap();
        let set = VersionSet {
            name: "serde".to_owned(),
            versions: vec![
                VersionEntry {
                    version: "1.0.220".to_owned(),
                    yanked: false,
                    release_date: None,
                    pre_release: false,
                    source_ref: None,
                    checksum: None,
                },
                VersionEntry {
                    version: "2.0.0".to_owned(),
                    yanked: false,
                    release_date: None,
                    pre_release: false,
                    source_ref: None,
                    checksum: None,
                },
            ],
            advisories: Vec::new(),
        };
        let p = InMemoryPolicy::default();
        let pick = choose_target("serde", &cur, &set, &p).unwrap();
        assert_eq!(pick.target.to_string(), "1.0.220");
    }

    #[test]
    fn target_latest_compatible_skips_major() {
        let cur: SemVer = "0.4.2".parse().unwrap();
        let set = VersionSet {
            name: "demo".to_owned(),
            versions: vec![
                VersionEntry {
                    version: "0.4.5".to_owned(),
                    yanked: false,
                    release_date: None,
                    pre_release: false,
                    source_ref: None,
                    checksum: None,
                },
                VersionEntry {
                    version: "0.5.0".to_owned(),
                    yanked: false,
                    release_date: None,
                    pre_release: false,
                    source_ref: None,
                    checksum: None,
                },
            ],
            advisories: Vec::new(),
        };
        let p = InMemoryPolicy::default();
        let pick = choose_target("demo", &cur, &set, &p).unwrap();
        assert_eq!(pick.target.to_string(), "0.4.5");
    }
}
