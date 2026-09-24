//! RustSec-specific datasource.
//!
//! RustSec publishes advisories as individual JSON files in
//! `https://github.com/rustsec/advisory-db/tree/main/crates/{name}`. The
//! canonical metadata is mirrored to OSV by `https://rustsec.org`, so
//! the recommended path is `OSV` for queries. We expose a
//! RustSec-specific adapter for direct ingestion of the source-of-truth
//! files when a tenant pins an explicit `source: rustsec` requirement
//! (regulators, supply-chain audits).
//!
//! Phase 2 implementation:
//!
//! - One `reqwest::Client` with optional GitHub token.
//! - HTTP fetch of `https://api.github.com/repos/rustsec/advisory-db/contents/crates/{name}/{file}.json`.
//! - Map into the canonical `AdvisoryRef` shape.

#![forbid(unsafe_code)]

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::Deserialize;
use tracing::{debug, instrument};

use crate::{
    AdvisoryEcosystem, AdvisoryRef, AdvisorySource, Datasource, DatasourceError, DatasourceResult, LookupKey,
    VersionEntry, VersionSet,
};

const RUSTSEC_RAW_BASE: &str = "https://raw.githubusercontent.com/rustsec/advisory-db/main/crates";

#[derive(Clone)]
pub struct RustSecDatasource {
    inner: Arc<Inner>,
}

#[derive(Clone)]
struct Inner {
    http: Client,
    #[allow(dead_code)]
    base_url: String,
    /// Optional GitHub token to lift rate limits. Empty = anonymous.
    /// Debug is implemented manually below to redact the token.
    github_token: Option<String>,
}

// Custom Debug that redacts the GitHub token — `derive(Debug)` on a
// struct containing a credential is the canonical way to leak it via
// `dbg!()` or any `tracing` field formatter that uses `Debug`.
impl std::fmt::Debug for RustSecDatasource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustSecDatasource")
            .field("base_url", &self.inner.base_url)
            .field(
                "github_token",
                &caretaker_domain::redact::redact_optional_token(&self.inner.github_token),
            )
            .finish_non_exhaustive()
    }
}

impl Default for RustSecDatasource {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RustSecDatasource {
    pub fn new(github_token: Option<String>) -> Self {
        Self {
            inner: Arc::new(Inner {
                http: Client::builder()
                    .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .expect("reqwest client"),
                base_url: RUSTSEC_RAW_BASE.to_owned(),
                github_token,
            }),
        }
    }
}

#[async_trait]
impl Datasource for RustSecDatasource {
    fn name(&self) -> &'static str {
        "rustsec"
    }

    #[instrument(skip(self))]
    async fn lookup(&self, key: &LookupKey) -> DatasourceResult<VersionSet> {
        let name = match key {
            LookupKey::Advisory {
                ecosystem: AdvisoryEcosystem::Osv,
                name,
                ..
            }
            | LookupKey::Advisory {
                ecosystem: AdvisoryEcosystem::CratesIo,
                name,
                ..
            } => name.clone(),
            LookupKey::Advisory {
                ecosystem: AdvisoryEcosystem::RustSec,
                name,
                ..
            } => name.clone(),
            _ => return Err(DatasourceError::Unsupported),
        };

        // Phase 2 uses the GitHub API listing endpoint to enumerate the
        // crate's directory. This works without an API token at low
        // rates; with a token we lift to 5000 req/h.
        let list_url = format!("https://api.github.com/repos/rustsec/advisory-db/contents/crates/{name}",);
        let mut req = self
            .inner
            .http
            .get(&list_url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json");
        if let Some(tok) = &self.inner.github_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let listing: Vec<GitHubContentEntry> = resp.json().await?;
                let mut advisories = Vec::new();
                for entry in listing {
                    if entry.kind != "file" || !entry.name.ends_with(".json") {
                        continue;
                    }
                    match self.fetch_advisory(&entry.download_url).await {
                        Ok(adv) => advisories.push(adv),
                        Err(DatasourceError::NotFound(_)) => continue,
                        Err(e) => return Err(e),
                    }
                }
                debug!(count = advisories.len(), crate = %name, "rustsec advisories fetched");
                Ok(VersionSet {
                    name,
                    versions: Vec::<VersionEntry>::new(),
                    advisories,
                })
            }
            404 => Err(DatasourceError::NotFound(name)),
            403 => Err(DatasourceError::RateLimited { seconds: 60 }),
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(DatasourceError::Provider { status: s, body })
            }
        }
    }
}

impl RustSecDatasource {
    async fn fetch_advisory(&self, download_url: &str) -> DatasourceResult<AdvisoryRef> {
        let mut req = self.inner.http.get(download_url);
        if let Some(tok) = &self.inner.github_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let raw: RustSecAdvisoryRaw = resp.json().await?;
                Ok(map_rustsec_to_advisory_ref(raw))
            }
            404 => Err(DatasourceError::NotFound(download_url.to_owned())),
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(DatasourceError::Provider { status: s, body })
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct GitHubContentEntry {
    name: String,
    kind: String,
    download_url: String,
}

#[derive(Debug, Deserialize)]
struct RustSecAdvisoryRaw {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    /// `affected_versions` (semver range string, e.g. ">= 0.1.0, < 0.2.0")
    #[serde(default)]
    affected_versions: Option<String>,
    /// `patched_versions` (e.g. ">= 0.2.0")
    #[serde(default)]
    patched_versions: Option<String>,
    #[serde(default)]
    published_at: Option<DateTime<Utc>>,
}

fn map_rustsec_to_advisory_ref(raw: RustSecAdvisoryRaw) -> AdvisoryRef {
    let title = raw.summary.or(raw.title);
    let patched_versions = raw
        .patched_versions
        .map(|s| {
            s.split(',')
                .map(|s| s.trim().trim_start_matches(">= ").to_owned())
                .collect()
        })
        .unwrap_or_default();
    AdvisoryRef {
        id: raw.id.clone(),
        aliases: raw.aliases,
        severity: raw.severity,
        title,
        affected_version_range: raw.affected_versions.unwrap_or_default(),
        patched_versions,
        published_at: raw.published_at.unwrap_or_else(Utc::now),
        source: AdvisorySource::RustSec,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustsec_raw_maps_to_canonical() {
        let raw = RustSecAdvisoryRaw {
            id: "RUSTSEC-2026-0001".to_owned(),
            aliases: vec!["CVE-2026-12345".to_owned()],
            summary: Some("Example advisory".to_owned()),
            details: None,
            title: None,
            severity: Some("HIGH".to_owned()),
            affected_versions: Some(">= 0.1.0, < 0.2.0".to_owned()),
            patched_versions: Some(">= 0.2.0".to_owned()),
            published_at: None,
        };
        let a = map_rustsec_to_advisory_ref(raw);
        assert_eq!(a.id, "RUSTSEC-2026-0001");
        assert_eq!(a.severity.as_deref(), Some("HIGH"));
        assert!(a.patched_versions.contains(&"0.2.0".to_owned()));
        assert!(a.is_rustsec());
        assert!(matches!(a.source, AdvisorySource::RustSec));
    }
}
