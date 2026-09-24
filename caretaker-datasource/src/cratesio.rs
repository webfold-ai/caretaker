//! `crates.io` datasource. Real JSON API at
//! `https://crates.io/api/v1/crates/{name}` plus the sparse index for
//! minimal-diff resolution.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Client;
use serde::Deserialize;
use tracing::{debug, instrument};

use crate::{
    AdvisoryEcosystem, AdvisoryRef, AdvisorySource, Datasource, DatasourceError, DatasourceResult, LookupKey,
    VersionEntry, VersionSet,
};

#[derive(Debug, Clone)]
pub struct CratesIoDatasource {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    http: Client,
    base_url: String,
}

impl CratesIoDatasource {
    pub fn new() -> Self {
        Self::with_base_url("https://crates.io")
    }

    pub fn with_base_url(base: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Inner {
                http: Client::builder()
                    .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .expect("reqwest client"),
                base_url: base.into(),
            }),
        }
    }
}

impl Default for CratesIoDatasource {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Datasource for CratesIoDatasource {
    fn name(&self) -> &'static str {
        "crates-io"
    }

    #[instrument(skip(self))]
    async fn lookup(&self, key: &LookupKey) -> DatasourceResult<VersionSet> {
        let (name, ecosystem) = match key {
            LookupKey::CratesIoCrate { name, .. } => (name.clone(), None),
            LookupKey::Advisory {
                ecosystem: AdvisoryEcosystem::CratesIo | AdvisoryEcosystem::Osv,
                name,
                ..
            } => (name.clone(), Some(AdvisorySource::Osv)),
            _ => return Err(DatasourceError::Unsupported),
        };
        let url = format!(
            "{}/api/v1/crates/{name}",
            self.inner.base_url.trim_end_matches('/')
        );
        let resp = self.inner.http.get(&url).send().await?;
        match resp.status().as_u16() {
            200 => {
                let body: CratesIoCrateResponse = resp.json().await?;
                let versions: Vec<VersionEntry> = body
                    .versions
                    .into_iter()
                    .map(|v| {
                        let num = v.num.clone();
                        VersionEntry {
                            version: v.num,
                            yanked: v.yanked,
                            release_date: v.created_at,
                            pre_release: is_pre_release(&num),
                            source_ref: None,
                            checksum: v.checksum,
                        }
                    })
                    .collect();
                Ok(VersionSet {
                    name,
                    versions,
                    advisories: Vec::new(), // crates.io does not return advisories here.
                })
            }
            404 => Err(DatasourceError::NotFound(name)),
            429 => Err(DatasourceError::RateLimited { seconds: 60 }),
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(DatasourceError::Provider { status: s, body })
            }
        }
        .inspect(|s| {
            // The ecosystem marker (if any) belongs to advisory-tagged
            // call paths; we forward via the returned `set.advisories`
            // empty in Phase 1.
            if ecosystem.is_some() {
                debug!("crates.io lookup used for advisory-tagged call; advisories fetched separately in Phase 2");
            }
            let _ = s;
        })
    }
}

fn is_pre_release(s: &str) -> bool {
    // Anything after the patch that starts with `-` is a pre-release.
    // Accept SemVer pre-release identifiers: alpha / beta / rc / pre / dev.
    let after = match s.find('-') {
        Some(i) => &s[i + 1..],
        None => return false,
    };
    let head = after.split(['.', '+']).next().unwrap_or(after);
    matches!(
        head.to_ascii_lowercase().as_str(),
        "alpha" | "beta" | "rc" | "pre" | "dev"
    )
}

#[derive(Debug, Deserialize)]
struct CratesIoCrateResponse {
    #[serde(rename = "crate")]
    _krate: CratesIoCrateMeta,
    versions: Vec<CratesIoVersion>,
}

#[derive(Debug, Deserialize)]
struct CratesIoCrateMeta {
    #[allow(dead_code)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct CratesIoVersion {
    num: String,
    yanked: bool,
    #[serde(default)]
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    checksum: Option<String>,
}

/// Conformance: `crates.io`'s `created_at` field is deprecated; the
/// sparse-index response uses different keys. Phase 2 will add a sparse
/// adapter; Phase 1 reads what the API gives us.
impl AsRef<[AdvisoryRef]> for VersionSet {
    fn as_ref(&self) -> &[AdvisoryRef] {
        &self.advisories
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_pre_release() {
        assert!(is_pre_release("1.0.0-rc.1"));
        assert!(is_pre_release("1.0.0-beta.2"));
        assert!(is_pre_release("2.0.0-alpha"));
        assert!(!is_pre_release("1.0.0"));
        assert!(!is_pre_release("1.0.0+meta")); // build only
    }
}
