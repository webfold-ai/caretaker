//! Inventory file loader — static, durable record of which repositories
//! exist on which forges, with their tier classification.
//!
//! The daemon loads this file at startup (`--inventory path.json`) and
//! uses it for two things:
//!
//! 1. **Tier-0 config-layer deny**: refuse to start if a Tier-0
//!    repository has bot credentials configured. Without this, an
//!    operator could deploy the daemon with a Tier-0 token + webhook
//!    secret and rely on the runtime authorizer to refuse the merge —
//!    but the bot would still be able to **post comments**, **create
//!    branches**, **push commits** via the forge API, and **publish
//!    status checks**. None of those are gated by `Action::Merge`, so
//!    the Tier-0 deny-list alone doesn't help. The config-layer check
//!    is the only way to guarantee that no Tier-0 bot credentials are
//!    loaded into the process.
//!
//! 2. **Inventory baseline**: the file is the canonical source of
//!    truth for "what repositories does caretaker know about?". The
//!    periodic inspector (Phase 2) walks the inventory to refresh
//!    classification metadata (head SHA, languages, etc.).
//!
//! ## Schema
//!
//! ```json
//! {
//!   "repositories": [
//!     {
//!       "forge": "github",
//!       "instance": "github.com",
//!       "namespace": "webfold-ai",
//!       "name": "stripe-webhook-handler",
//!       "tier": "tier-0",
//!       "human_review_required": true
//!     }
//!   ]
//! }
//! ```
//!
//! The forge key matches `caretaker_domain::ProviderKind::as_str()`.
//! `instance` is the host (github.com, gitlab.example.com, etc.).
//! For Tier-0 + GitHub, the join key is `instance:namespace/name`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use caretaker_domain::forge_kind::ProviderKind;

use crate::{Criticality, RepositoryId, TenantId};

/// Top-level inventory config loaded from disk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InventoryConfig {
    pub repositories: Vec<InventoryEntry>,
}

/// One repository entry. The combination of `forge` + `instance` +
/// `namespace` + `name` is unique.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InventoryEntry {
    pub forge: String,
    #[serde(default)]
    pub instance: String,
    pub namespace: String,
    pub name: String,
    pub tier: String,
    /// Tier-0/1 by default require human review; this flag overrides
    /// the default. The auditor's §3.7 evidence shows the value of
    /// this flag on every merge.
    #[serde(default)]
    pub human_review_required: Option<bool>,
    /// Default tenant for this repository. Phase-2: read from a
    /// tenant registry; Phase 1: per-tenant config.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

/// Outcome of the Tier-0 config-layer deny check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TierCheckOutcome {
    /// No Tier-0 conflicts; the daemon may start.
    Allow,
    /// The given forge adapter(s) would handle Tier-0 repositories;
    /// refuse to start.
    Refuse(Vec<RefusedForge>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedForge {
    pub forge_path: String,
    pub forge: String,
    pub instance: String,
    pub tier_repositories: Vec<String>,
}

/// Lookup table for tier resolution. Maps
/// `(forge, instance, namespace, name) -> InventoryEntry`.
#[derive(Debug, Clone, Default)]
pub struct TierLookup {
    by_full: BTreeMap<(String, String, String, String), InventoryEntry>,
    by_repo: BTreeMap<String, Vec<InventoryEntry>>,
}

impl InventoryConfig {
    /// Load and parse an inventory config from disk. Phase-1 schema:
    /// JSON only (Phase-2: TOML + sign).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, InventoryConfigError> {
        let bytes = std::fs::read(path.as_ref()).map_err(|e| InventoryConfigError::Io(e.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|e| InventoryConfigError::Parse(e.to_string()))
    }

    /// Build the lookup table.
    pub fn lookup(&self) -> TierLookup {
        let mut by_full = BTreeMap::new();
        let mut by_repo = BTreeMap::new();
        for entry in &self.repositories {
            by_full.insert(
                (
                    entry.forge.clone(),
                    entry.instance.clone(),
                    entry.namespace.clone(),
                    entry.name.clone(),
                ),
                entry.clone(),
            );
            // Index by `namespace/name` so callers can resolve
            // without knowing the forge.
            by_repo
                .entry(format!("{}/{}", entry.namespace, entry.name))
                .or_insert_with(Vec::new)
                .push(entry.clone());
        }
        TierLookup { by_full, by_repo }
    }
}

impl TierLookup {
    /// Look up the tier for an explicit (forge, instance, namespace, name)
    /// tuple. Returns `None` when the repository isn't in the inventory.
    pub fn tier(
        &self,
        forge: ProviderKind,
        instance: &str,
        namespace: &str,
        name: &str,
    ) -> Option<&InventoryEntry> {
        self.by_full.get(&(
            forge.as_str().to_owned(),
            instance.to_owned(),
            namespace.to_owned(),
            name.to_owned(),
        ))
    }

    /// Look up the tier for a `namespace/name` key. Returns the first
    /// matching entry (across all forges + instances). Most callers
    /// should use the explicit lookup above; this is for the
    /// PathGuard-level checks where the forge isn't known yet.
    pub fn tier_by_repo(&self, namespace: &str, name: &str) -> Option<&InventoryEntry> {
        self.by_repo
            .get(&format!("{namespace}/{name}"))
            .and_then(|v| v.first())
    }

    /// The Tier-0 deny-list check. Walks the inventory; for every
    /// Tier-0 entry, reports which forge path would handle it.
    ///
    /// `forge_paths` is the list of (path, forge_kind, instance) the
    /// daemon is about to register. If a Tier-0 entry's
    /// (forge, instance) matches a registered forge, that forge path
    /// is on the refusal list.
    ///
    /// Returns `Refuse(...)` when any Tier-0 entry maps to a
    /// registered forge path that has credentials configured.
    pub fn tier0_deny_check(
        &self,
        forge_paths: &[(String, ProviderKind, String)],
        has_credentials: impl Fn(&str) -> bool,
    ) -> TierCheckOutcome {
        let mut refused: std::collections::BTreeMap<String, RefusedForge> = std::collections::BTreeMap::new();

        for entry in self.by_full.values() {
            if entry.tier != "tier-0" {
                continue;
            }
            for (path, forge_kind, instance) in forge_paths {
                if forge_kind.as_str() != entry.forge {
                    continue;
                }
                if !entry.instance.is_empty() && entry.instance != *instance {
                    continue;
                }
                if !has_credentials(path) {
                    // Forge path registered but no credentials —
                    // that's fine (it'll be a no-op for that forge).
                    continue;
                }
                refused
                    .entry(path.clone())
                    .or_insert_with(|| RefusedForge {
                        forge_path: path.clone(),
                        forge: entry.forge.clone(),
                        instance: instance.clone(),
                        tier_repositories: Vec::new(),
                    })
                    .tier_repositories
                    .push(format!("{}/{}", entry.namespace, entry.name));
            }
        }

        if refused.is_empty() {
            TierCheckOutcome::Allow
        } else {
            TierCheckOutcome::Refuse(refused.into_values().collect())
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InventoryConfigError {
    #[error("inventory file: {0}")]
    Io(String),

    #[error("inventory parse: {0}")]
    Parse(String),
}

/// Helper: classify a `(forge, instance, namespace, name)` tuple as
/// Tier-0/1/2/3 by walking the lookup. Returns `None` for "not in
/// inventory".
pub fn criticality_of(
    lookup: &TierLookup,
    forge: ProviderKind,
    instance: &str,
    namespace: &str,
    name: &str,
) -> Option<Criticality> {
    let entry = lookup.tier(forge, instance, namespace, name)?;
    tier_to_criticality(&entry.tier)
}

fn tier_to_criticality(tier: &str) -> Option<Criticality> {
    match tier {
        "tier-0" => Some(Criticality::Tier0),
        "tier-1" => Some(Criticality::Tier1),
        "tier-2" => Some(Criticality::Tier2),
        "tier-3" => Some(Criticality::Tier3),
        _ => None,
    }
}

/// Convenience constructor: a placeholder inventory entry, used by
/// tests + Phase-1 tooling that hasn't yet wired the inventory file.
pub fn dummy_entry(forge: &str, instance: &str, namespace: &str, name: &str, tier: &str) -> InventoryEntry {
    InventoryEntry {
        forge: forge.to_owned(),
        instance: instance.to_owned(),
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        tier: tier.to_owned(),
        human_review_required: None,
        tenant_id: None,
    }
}

// Re-export so callers don't need a separate use
pub use crate::InventoryError as LoadInventoryError;

// Helper for the (forge, instance) join key used by the deny-check.
#[allow(dead_code)]
fn forge_key(forge: ProviderKind, instance: &str) -> (String, String) {
    (forge.as_str().to_owned(), instance.to_owned())
}

#[allow(dead_code)]
fn _touch_tenant_id_and_repo_id_types() {
    let _: TenantId = TenantId::generate();
    let _: RepositoryId = RepositoryId::generate();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> InventoryConfig {
        InventoryConfig {
            repositories: vec![
                dummy_entry(
                    "github",
                    "github.com",
                    "webfold-ai",
                    "stripe-webhook-handler",
                    "tier-0",
                ),
                dummy_entry("github", "github.com", "webfold-ai", "monitoring", "tier-1"),
                dummy_entry(
                    "gitlab",
                    "gitlab.example.com",
                    "example-org",
                    "platform",
                    "tier-0",
                ),
                dummy_entry("gitea", "", "webfold-ai", "internal-tool", "tier-2"),
            ],
        }
    }

    #[test]
    fn parse_round_trip() {
        let s =
            r#"{"repositories":[{"forge":"github","namespace":"webfold-ai","name":"x","tier":"tier-0"}]}"#;
        let cfg: InventoryConfig = serde_json::from_str(s).unwrap();
        assert_eq!(cfg.repositories.len(), 1);
        assert_eq!(cfg.repositories[0].tier, "tier-0");
    }

    #[test]
    fn lookup_by_full_tuple() {
        let l = sample().lookup();
        let e = l.tier(
            ProviderKind::Github,
            "github.com",
            "webfold-ai",
            "stripe-webhook-handler",
        );
        assert_eq!(e.unwrap().tier, "tier-0");
    }

    #[test]
    fn lookup_by_repo_returns_first_match() {
        let l = sample().lookup();
        let e = l.tier_by_repo("webfold-ai", "stripe-webhook-handler");
        assert_eq!(e.unwrap().tier, "tier-0");
    }

    #[test]
    fn tier0_deny_finds_tier0_forge() {
        let l = sample().lookup();
        let out = l.tier0_deny_check(
            &[(
                "github-prod".to_owned(),
                ProviderKind::Github,
                "github.com".to_owned(),
            )],
            |_| true,
        );
        match out {
            TierCheckOutcome::Refuse(refused) => {
                assert_eq!(refused.len(), 1);
                assert_eq!(refused[0].forge_path, "github-prod");
                assert_eq!(refused[0].tier_repositories.len(), 1);
                assert!(refused[0].tier_repositories[0].contains("stripe-webhook-handler"));
            }
            _ => panic!("expected refuse"),
        }
    }

    #[test]
    fn tier0_deny_ignores_unconfigured_forge() {
        // A forge path registered with no credentials (has_credentials
        // returns false) is OK — it's a no-op for Tier-0 traffic.
        let l = sample().lookup();
        let out = l.tier0_deny_check(
            &[(
                "github-prod".to_owned(),
                ProviderKind::Github,
                "github.com".to_owned(),
            )],
            |_| false,
        );
        assert_eq!(out, TierCheckOutcome::Allow);
    }

    #[test]
    fn tier0_deny_ignores_non_matching_forge() {
        // The Tier-0 entry is on GitHub but the registered forge
        // is GitLab — no conflict.
        let l = sample().lookup();
        let out = l.tier0_deny_check(
            &[(
                "gitlab-prod".to_owned(),
                ProviderKind::Gitlab,
                "gitlab.example.com".to_owned(),
            )],
            |path| path == "gitlab-prod",
        );
        match out {
            TierCheckOutcome::Refuse(refused) => {
                // The Tier-0 gitlab entry is on gitlab.example.com;
                // the registered forge is on that instance with
                // credentials — that's a refusal.
                assert_eq!(refused.len(), 1);
                assert_eq!(refused[0].forge_path, "gitlab-prod");
            }
            _ => panic!("expected refuse"),
        }
    }

    #[test]
    fn tier0_deny_empty_inventory_allows_everything() {
        let l = InventoryConfig::default().lookup();
        let out = l.tier0_deny_check(
            &[("x".to_owned(), ProviderKind::Github, "github.com".to_owned())],
            |_| true,
        );
        assert_eq!(out, TierCheckOutcome::Allow);
    }

    #[test]
    fn criticality_mapping() {
        let l = sample().lookup();
        assert_eq!(
            criticality_of(
                &l,
                ProviderKind::Github,
                "github.com",
                "webfold-ai",
                "stripe-webhook-handler"
            ),
            Some(Criticality::Tier0)
        );
        assert_eq!(
            criticality_of(&l, ProviderKind::Github, "github.com", "webfold-ai", "monitoring"),
            Some(Criticality::Tier1)
        );
        assert_eq!(
            criticality_of(
                &l,
                ProviderKind::Github,
                "github.com",
                "webfold-ai",
                "not-in-inventory"
            ),
            None
        );
    }

    #[test]
    fn dummy_entry_round_trip() {
        let e = dummy_entry("github", "github.com", "ns", "name", "tier-0");
        assert_eq!(e.forge, "github");
        assert_eq!(e.tier, "tier-0");
    }
}
