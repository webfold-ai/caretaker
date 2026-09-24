//! In-memory policy representation. The durable form lives in
//! `caretaker-policy`; the planner uses this leaner shape.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use caretaker_domain::{identifier::TenantId, Digest};

use super::PlanGroup;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InMemoryPolicy {
    pub tenant_id: TenantId,
    pub target_strategy: TargetStrategy,
    pub minimum_release_age_days: BTreeMap<String, u32>,
    pub default_minimum_release_age_days: u32,
    pub allow_pre_releases_for: BTreeMap<String, bool>,
    pub grouping: GroupingPolicy,
    pub automerge: AutoMergePolicy,
}

impl Default for InMemoryPolicy {
    fn default() -> Self {
        Self {
            tenant_id: TenantId::generate(),
            target_strategy: TargetStrategy::LatestCompatible,
            minimum_release_age_days: BTreeMap::new(),
            default_minimum_release_age_days: 1,
            allow_pre_releases_for: BTreeMap::new(),
            grouping: GroupingPolicy::default(),
            automerge: AutoMergePolicy::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetStrategy {
    Latest,
    LatestCompatible,
    MinimumSecure,
}

impl Default for TargetStrategy {
    fn default() -> Self {
        Self::LatestCompatible
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupingPolicy {
    pub max_per_group: u32,
    pub coalesce_lockfile_only: bool,
    pub group_by_ecosystem: bool,
}

impl Default for GroupingPolicy {
    fn default() -> Self {
        Self {
            max_per_group: 8,
            coalesce_lockfile_only: true,
            group_by_ecosystem: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoMergePolicy {
    pub allow: Vec<AutoMergeRule>,
    pub deny: Vec<AutoMergeRule>,
    pub require_signing: bool,
}

impl Default for AutoMergePolicy {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
            require_signing: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoMergeRule {
    pub update_types: Vec<String>,
    pub repositories: Vec<String>,
    pub roles: Vec<String>,
    pub tiers: Vec<String>,
}

impl InMemoryPolicy {
    pub fn digest(&self) -> Digest {
        // Phase 1 placeholder — Phase 2 replaces with a content-addressed
        // digest that pins every field including the package overrides.
        Digest::sha256_hex("policy-unhashed-placeholder")
    }

    pub fn tenant_id(&self) -> TenantId {
        self.tenant_id.clone()
    }

    pub fn target_strategy(&self) -> TargetStrategy {
        self.target_strategy
    }

    pub fn minimum_release_age_days(&self, crate_name: &str) -> u32 {
        self.minimum_release_age_days
            .get(crate_name)
            .copied()
            .unwrap_or(self.default_minimum_release_age_days)
    }

    pub fn allow_pre_releases(&self, crate_name: &str) -> bool {
        self.allow_pre_releases_for
            .get(crate_name)
            .copied()
            .unwrap_or(false)
    }
}

/// Coalesce a list of groups into a tighter grouping when permitted by
/// the policy. Phase 1 ships an identity function — Phase 2 implements
/// the real rules.
pub fn group_updates(policy: &GroupingPolicy, groups: Vec<PlanGroup>) -> Vec<PlanGroup> {
    let _ = policy;
    groups
}
