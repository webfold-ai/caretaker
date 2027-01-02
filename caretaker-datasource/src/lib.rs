//! Datasource adapters.
//!
//! Each adapter answers: "which versions/releases of this dependency
//! can we upgrade to?" The trait is shaped so that the planner can hold a
//! heterogeneous `Vec<Box<dyn Datasource>>` and fan out queries.
//!
//! Phase 1 implements:
//!
//! - `CratesIoDatasource` (real, JSON API).
//! - `OsvDatasource` (skeleton — pulls real data in Phase 2).
//! - `PrivateCargoDatasource` (skeleton — feature-gated).
//! - `GitRefDatasource` (real: `git ls-remote`; see [`pins`] for keeping `git` dependency pins current).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use caretaker_domain::{identifier::RepositoryId, TenantId};

pub mod advisory;
pub mod cratesio;
pub mod gitref;
pub mod pins;
pub mod private;
pub mod rustsec;
pub mod toolchain;
pub mod vex;
pub mod vulnrichment;

pub use advisory::OsvDatasource;
pub use cratesio::CratesIoDatasource;
pub use gitref::GitRefDatasource;
pub use private::PrivateCargoDatasource;
pub use rustsec::RustSecDatasource;
pub use vex::{Purl, VexDocument, VexFeed, VexStatement, VexStatus, VexStore, VexTrust};
pub use vulnrichment::{
    CveId, KevEntry, SsvcDecision, SsvcExploitation, Vulnrichment, VulnrichmentBatch, VulnrichmentIndex,
};

#[derive(Debug, Error)]
pub enum DatasourceError {
    #[error("not found: {0}")]
    NotFound(String),

    #[error("rate limited; retry after {seconds}s")]
    RateLimited { seconds: u32 },

    #[error("malformed response: {0}")]
    Malformed(String),

    #[error("provider error {status}: {body}")]
    Provider { status: u16, body: String },

    #[error("unsupported by this datasource")]
    Unsupported,

    #[error(transparent)]
    Transport(#[from] reqwest::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type DatasourceResult<T> = std::result::Result<T, DatasourceError>;

/// The caller hands a `LookupKey` describing *which* dependency they
/// need versions for. The adapter resolves it and returns a `VersionSet`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LookupKey {
    /// A crates.io crate. `tenant_id` + `name` is enough.
    CratesIoCrate { tenant_id: TenantId, name: String },
    /// A private Cargo registry crate.
    PrivateCargoCrate {
        tenant_id: TenantId,
        registry: String,
        name: String,
    },
    /// A Git tag/branch on a specific repository URL.
    GitTag {
        tenant_id: TenantId,
        clone_url: String,
        pattern: String,
    },
    /// An OCI image at a registry path.
    OciImage {
        tenant_id: TenantId,
        repository: String,
        tag_pattern: Option<String>,
    },
    /// An advisory lookup — returns matching advisory ids and the
    /// affected/patched versions for a dependency.
    Advisory {
        tenant_id: TenantId,
        ecosystem: AdvisoryEcosystem,
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryEcosystem {
    CratesIo,
    Oci,
    GithubActions,
    GitlabCi,
    Osv,
    RustSec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionSet {
    pub name: String,
    pub versions: Vec<VersionEntry>,
    pub advisories: Vec<AdvisoryRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionEntry {
    pub version: String,
    pub yanked: bool,
    pub release_date: Option<DateTime<Utc>>,
    /// Pre-release flag — `1.2.0-rc.1` should not auto-bump into a
    /// release tag without policy say-so.
    pub pre_release: bool,
    /// For private Cargo / Git deps, the source ref / branch / digest.
    pub source_ref: Option<String>,
    /// `cargotoml` provenance — checksum when present.
    pub checksum: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryRef {
    pub id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub title: Option<String>,
    pub affected_version_range: String,
    pub patched_versions: Vec<String>,
    pub published_at: DateTime<Utc>,
    pub source: AdvisorySource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorySource {
    RustSec,
    Osv,
    GithubAdvisory,
}

/// Cache entry for one (datasource-kind, query-fingerprint) pair. The
/// planner's freshness rule decides when to refresh.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachedSet {
    pub fetched_at: DateTime<Utc>,
    pub ttl_seconds: u64,
    pub etag: Option<String>,
    pub set: VersionSet,
}

/// A small in-memory cache shared across adapters within a daemon
/// process.
#[derive(Debug, Default)]
pub struct InMemoryCache {
    inner: parking_lot::RwLock<BTreeMap<String, CachedSet>>,
}

impl Clone for InMemoryCache {
    fn clone(&self) -> Self {
        Self {
            inner: parking_lot::RwLock::new(self.inner.read().clone()),
        }
    }
}

/// The contract every datasource satisfies.
#[async_trait]
pub trait Datasource: Send + Sync {
    /// Stable identifier for logging + config selection.
    fn name(&self) -> &'static str;

    /// Look up a single dependency / advisory.
    async fn lookup(&self, key: &LookupKey) -> DatasourceResult<VersionSet>;

    /// ETag-conditional fetch. Caller passes `previous_etag` if any;
    /// `Ok(None)` is returned when the server responds `304 Not Modified`.
    async fn lookup_with_cache(
        &self,
        key: &LookupKey,
        previous_etag: Option<&str>,
    ) -> DatasourceResult<Option<CachedSet>> {
        let _ = previous_etag;
        let set = self.lookup(key).await?;
        Ok(Some(CachedSet {
            fetched_at: Utc::now(),
            ttl_seconds: 300,
            etag: None,
            set,
        }))
    }
}

impl InMemoryCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<CachedSet> {
        self.inner.read().get(key).cloned()
    }

    pub fn put(&self, key: String, value: CachedSet) {
        self.inner.write().insert(key, value);
    }

    pub fn invalidate(&self, key: &str) {
        self.inner.write().remove(key);
    }
}

impl AdvisoryRef {
    /// Phase-1 placeholder: matches non-empty ranges; Phase 2 ships a
    /// real SemVer range parser. Real matching is straightforward but
    /// must mirror Cargo's own `VersionReq` semantics to avoid
    /// divergence.
    pub fn affected_version_range_contains(&self, version: &str) -> bool {
        let _ = version;
        !self.affected_version_range.is_empty()
    }
}

/// Helper: build a cache key from `LookupKey`.
pub fn cache_key_for(key: &LookupKey) -> String {
    match key {
        LookupKey::CratesIoCrate { tenant_id, name } => format!("cratesio::{tenant_id}::{name}"),
        LookupKey::PrivateCargoCrate {
            tenant_id,
            registry,
            name,
        } => {
            format!("private::{tenant_id}::{registry}::{name}")
        }
        LookupKey::GitTag {
            tenant_id,
            clone_url,
            pattern,
        } => {
            format!(
                "git::{tenant_id}::{}::{pattern}",
                repository_id_from_url(clone_url)
                    .map(|id| id.0)
                    .unwrap_or_default()
            )
        }
        LookupKey::OciImage {
            tenant_id,
            repository,
            ..
        } => {
            format!("oci::{tenant_id}::{repository}")
        }
        LookupKey::Advisory {
            tenant_id,
            ecosystem,
            name,
        } => {
            format!("adv::{tenant_id}::{ecosystem:?}::{name}")
        }
    }
}

fn repository_id_from_url(url: &str) -> Option<RepositoryId> {
    use std::str::FromStr;
    let trimmed = url.trim_end_matches('/').trim_end_matches(".git");
    let last = trimmed.rsplit('/').next()?;
    if last.is_empty() {
        return None;
    }
    RepositoryId::from_str(&format!("repo_{last}")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_distinguishes_sources() {
        let k1 = LookupKey::CratesIoCrate {
            tenant_id: TenantId::generate(),
            name: "serde".to_owned(),
        };
        let k2 = LookupKey::CratesIoCrate {
            tenant_id: TenantId::generate(),
            name: "serde".to_owned(),
        };
        assert_ne!(cache_key_for(&k1), cache_key_for(&k2));
    }
}

/// Mandatory signing for managed maintenance writers.
pub mod fleet_commit;
