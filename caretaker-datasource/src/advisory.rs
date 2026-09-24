//! OSV.dev datasource — Phase 2 real implementation.
//!
//! OSV (https://osv.dev) is Google's vulnerability database. It mirrors
//! RustSec, crates.io, npm, Maven, Go, PyPI, Linux distributions, and
//! GitHub Advisories. The query API is `POST /v1/query` with a JSON body.
//!
//! For Phase 2, we wire the real client and a small in-memory cache. The
//! pinned `OsvDatasource::lookup` already returns the canonical
//! `VersionSet { advisories, .. }` shape that the planner and the
//! remediation engine consume.

#![forbid(unsafe_code)]

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::{debug, instrument};

use crate::{
    AdvisoryEcosystem, AdvisoryRef, AdvisorySource, Datasource, DatasourceError, DatasourceResult, LookupKey,
    VersionEntry, VersionSet,
};

const OSV_API_BASE: &str = "https://api.osv.dev/v1";

#[derive(Clone)]
pub struct OsvDatasource {
    inner: Arc<Inner>,
}

#[derive(Clone)]
struct Inner {
    http: Client,
    base_url: String,
    /// Optional GitHub token to lift rate limits. Empty = anonymous.
    /// Debug is implemented manually below to redact the token.
    github_token: Option<String>,
}

// Custom Debug that redacts the GitHub token — `derive(Debug)` on a
// struct containing a credential is the canonical way to leak it via
// `dbg!()` or any `tracing` field formatter that uses `Debug`.
impl std::fmt::Debug for OsvDatasource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsvDatasource")
            .field("base_url", &self.inner.base_url)
            .field(
                "github_token",
                &caretaker_domain::redact::redact_optional_token(&self.inner.github_token),
            )
            .finish_non_exhaustive()
    }
}

impl Default for OsvDatasource {
    fn default() -> Self {
        Self::new(None)
    }
}

impl OsvDatasource {
    pub fn new(github_token: Option<String>) -> Self {
        Self {
            inner: Arc::new(Inner {
                http: Client::builder()
                    .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .expect("reqwest client"),
                base_url: OSV_API_BASE.to_owned(),
                github_token,
            }),
        }
    }

    pub fn with_base_url(mut self, base: impl Into<String>) -> Self {
        // Clone-on-write: only allocates when the Arc is uniquely owned.
        // Safe to call before sharing the datasource across threads.
        Arc::make_mut(&mut self.inner).base_url = base.into();
        self
    }
}

#[async_trait]
impl Datasource for OsvDatasource {
    fn name(&self) -> &'static str {
        "osv"
    }

    #[instrument(skip(self))]
    async fn lookup(&self, key: &LookupKey) -> DatasourceResult<VersionSet> {
        let (name, ecosystem) = match key {
            LookupKey::Advisory {
                ecosystem: AdvisoryEcosystem::Osv,
                name,
                ..
            }
            | LookupKey::Advisory {
                ecosystem: AdvisoryEcosystem::CratesIo,
                name,
                ..
            } => (name.clone(), "crates.io"),
            LookupKey::Advisory {
                ecosystem: _,
                name: _,
                ..
            } => {
                return Err(DatasourceError::Unsupported);
            }
            _ => return Err(DatasourceError::Unsupported),
        };

        let body = OsvQuery {
            package: OsvPackage {
                name: name.clone(),
                ecosystem: ecosystem.to_owned(),
            },
        };

        let url = format!("{}/query", self.inner.base_url);
        let mut req = self.inner.http.post(&url).json(&body);
        if let Some(tok) = &self.inner.github_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        match resp.status().as_u16() {
            200 => {
                let body: OsvQueryResponse = resp.json().await?;
                let advisories = body.vulns.into_iter().map(map_vuln_to_advisory_ref).collect();
                Ok(VersionSet {
                    name,
                    versions: Vec::<VersionEntry>::new(),
                    advisories,
                })
            }
            429 => Err(DatasourceError::RateLimited { seconds: 60 }),
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(DatasourceError::Provider { status: s, body })
            }
        }
        .inspect(|s| {
            debug!(advisory_count = s.advisories.len(), "osv query ok");
            let _ = s;
        })
    }
}

fn map_vuln_to_advisory_ref(v: OsvVulnerability) -> AdvisoryRef {
    let aliases = v.aliases.unwrap_or_default();
    let primary_id = v.id.clone();
    let severity = v
        .severity
        .as_ref()
        .and_then(|s| s.first())
        .map(|s| s.score.clone())
        .or_else(|| {
            v.database_specific
                .as_ref()
                .and_then(|d| d.get("severity"))
                .and_then(|val| val.as_str().map(|s| s.to_owned()))
        });

    // OSV's affected ranges look like:
    //   { "type": "SEMVER", "events": [{ "introduced": "0.1.0" }, { "fixed": "0.2.0" }] }
    //
    // We collapse that into a single string for the planner's matcher.
    let range_str = v
        .affected
        .as_ref()
        .and_then(|a| a.first())
        .map(|a| {
            a.ranges
                .as_ref()
                .map(|rs| {
                    rs.iter()
                        .map(|r| {
                            let mut s = String::new();
                            s.push_str(&format!("[{}]", r.range_type));
                            for ev in &r.events {
                                if let Some(intro) = &ev.introduced {
                                    s.push_str(&format!(" ≥{intro}"));
                                }
                                if let Some(fixed) = &ev.fixed {
                                    s.push_str(&format!(", <{fixed}"));
                                }
                            }
                            s
                        })
                        .collect::<Vec<_>>()
                        .join(" ∨ ")
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();

    let patched_versions = v
        .affected
        .as_ref()
        .and_then(|a| a.first())
        .map(|a| {
            a.ranges
                .as_ref()
                .map(|rs| {
                    rs.iter()
                        .flat_map(|r| r.events.iter())
                        .filter_map(|e| e.fixed.clone())
                        .collect()
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();

    AdvisoryRef {
        id: primary_id,
        aliases,
        severity,
        title: v.summary,
        affected_version_range: range_str,
        patched_versions,
        published_at: v.published.unwrap_or_else(Utc::now),
        source: AdvisorySource::Osv,
    }
}

impl crate::AdvisoryRef {
    /// Public predicate — was this advisory authored against a RustSec
    /// `RUSTSEC-…` id, or against an OSV-specific id? Pure metadata, no
    /// external call.
    pub fn is_rustsec(&self) -> bool {
        self.id.starts_with("RUSTSEC-") || self.aliases.iter().any(|a| a.starts_with("RUSTSEC-"))
    }
}

#[derive(Debug, Serialize)]
struct OsvQuery {
    package: OsvPackage,
}

#[derive(Debug, Serialize, Deserialize)]
struct OsvPackage {
    name: String,
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvQueryResponse {
    #[serde(default)]
    vulns: Vec<OsvVulnerability>,
}

#[derive(Debug, Deserialize)]
struct OsvVulnerability {
    id: String,
    #[serde(default)]
    summary: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    aliases: Option<Vec<String>>,
    #[serde(default)]
    severity: Option<Vec<OsvSeverity>>,
    #[serde(default)]
    affected: Option<Vec<OsvAffected>>,
    #[serde(default)]
    published: Option<DateTime<Utc>>,
    #[allow(dead_code)]
    #[serde(default)]
    modified: Option<DateTime<Utc>>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    #[allow(dead_code)]
    #[serde(rename = "type")]
    severity_type: String,
    score: String,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    #[allow(dead_code)]
    package: Option<OsvPackage>,
    ranges: Option<Vec<OsvRange>>,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    range_type: String,
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvEvent {
    introduced: Option<String>,
    fixed: Option<String>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn rustsec_detection() {
        let mut a = crate::AdvisoryRef {
            id: "RUSTSEC-2026-0001".to_owned(),
            aliases: Vec::new(),
            severity: Some("high".to_owned()),
            title: None,
            affected_version_range: String::new(),
            patched_versions: vec!["1.2.4".to_owned()],
            published_at: chrono::Utc::now(),
            source: crate::AdvisorySource::Osv,
        };
        assert!(a.is_rustsec());
        a.id = "GHSA-xxxx-yyyy".to_owned();
        a.aliases = vec!["RUSTSEC-2026-0001".to_owned()];
        assert!(a.is_rustsec());
        a.id = "GHSA-xxxx-yyyy".to_owned();
        a.aliases.clear();
        assert!(!a.is_rustsec());
    }
}
