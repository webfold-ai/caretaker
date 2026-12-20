//! The dependency-advisory gate, cleared only by a trusted VEX statement.
//!
//! An advisory says a dependency at a version may be vulnerable. A VEX statement is the
//! supplier's (or a feed's) claim about *this* product: `not_affected`, `affected`, `fixed` or
//! `under_investigation`. This gate reads an advisory report and a local VEX store and emits
//! one [`Evidence`] row per advisory:
//!
//! - `not_affected` or `fixed` for the **exact** product PURL, from a **trusted** origin,
//!   clears it: `Passed`.
//! - `affected` or `under_investigation` does not: `Failed`, with the status recorded.
//! - a statement from an origin the configured allow-list does not name does not clear it:
//!   `Failed`, with the statement recorded as untrusted.
//! - no statement at all: `Failed` - the advisory stands. There is no waiver.
//!
//! The trust anchor is the origin allow-list (`feeds` in the profile command). Nothing is
//! verified cryptographically: no CSAF signature is checked, and OpenVEX has none. A statement
//! is trusted because it came from a pinned origin over HTTPS.
//!
//! A gate with nothing to judge is `Skipped`, never `Passed`: an empty advisory report
//! establishes nothing. With advisories and no configured feed origin every advisory is
//! `Failed` (none can be cleared), never skipped into a pass.
//!
//! The row carries the statement's feed (`source_url`, scheme-less because the evidence seam
//! redacts a full URL), document id, status, trust and digest in its labels, so a cleared
//! advisory can be audited back to the document that cleared it. A VEX statement for another
//! version of the same crate is not this crate's VEX: the whole product PURL must match.
//!
//! The advisory input is a JSON report (`{"advisories": [...]}`, or a bare array) with one
//! object per finding: `package`, `version`, `advisory`, and optional `aliases`, `purl`,
//! `severity`, `title`. A finding's `purl`, when present, is the product identity - it wins
//! over `package`/`version`, because it is the more specific statement and the one a VEX
//! document names; `package`/`version` are only used to build a `pkg:cargo/...` PURL when it
//! is absent. The VEX store is a directory of OpenVEX/CSAF JSON documents.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use caretaker_cargo::runner::CargoRunner;
use caretaker_datasource::vex::{Purl, VexResolution, VexStatement, VexStatus, VexStore, VexTrust};
use caretaker_domain::{
    digest::Digest,
    evaluation::EvaluationSubject,
    evidence::{ArtifactRef, Conclusion, Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity},
    identifier::EvidenceId,
    ProfileId,
};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{failed, gate_evidence};
use crate::{Driver, VerificationResult};

/// Where the advisory report is read from, relative to the checkout.
pub const ADVISORIES_INPUT: &str = ".caretaker/advisories.json";
/// Where the VEX documents are read from, relative to the checkout.
pub const VEXHUB_DIR: &str = ".vex";
/// The producer name recorded on every row.
pub const PRODUCER: &str = "caretaker-vex-advisory";

/// One advisory about one dependency at one version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdvisoryFinding {
    /// The crate (or package) name.
    pub package: String,
    /// The version the advisory was raised for.
    pub version: String,
    /// The advisory id, e.g. `RUSTSEC-2024-0001` or `GHSA-…`.
    pub advisory: String,
    /// Other ids the same advisory is known by (a VEX often names the CVE alias).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// The product PURL, when the report states one; otherwise `pkg:cargo/<package>@<version>`.
    #[serde(default)]
    pub purl: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

impl AdvisoryFinding {
    /// The product identity this advisory is about. A stated PURL wins over the package/version
    /// fields: it is the identity a VEX document names, and the more specific claim.
    ///
    /// # Errors
    /// A `purl` that does not parse.
    pub fn product(&self) -> Result<Purl, String> {
        match &self.purl {
            Some(purl) => Purl::parse(purl).map_err(|e| e.to_string()),
            None => Ok(Purl::cargo(&self.package, &self.version)),
        }
    }

    /// Every id the advisory may appear under in a VEX document.
    #[must_use]
    pub fn vulnerability_ids(&self) -> Vec<&str> {
        let mut ids = vec![self.advisory.as_str()];
        ids.extend(self.aliases.iter().map(String::as_str));
        ids
    }
}

/// The advisory report file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdvisoryReport {
    #[serde(default)]
    pub advisories: Vec<AdvisoryFinding>,
}

impl AdvisoryReport {
    /// Parse `{"advisories": [...]}` or a bare `[...]`.
    ///
    /// # Errors
    /// A human-readable reason when the text is not JSON or not an advisory report.
    pub fn parse(text: &str) -> Result<Self, String> {
        let value: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        if value.is_array() {
            let advisories: Vec<AdvisoryFinding> =
                serde_json::from_value(value).map_err(|e| format!("not an advisory array: {e}"))?;
            return Ok(Self { advisories });
        }
        if value.get("advisories").is_some() {
            return serde_json::from_value(value).map_err(|e| format!("not an advisory report: {e}"));
        }
        Err("expected {\"advisories\": [...]} or a bare advisory array".to_owned())
    }
}

/// One advisory's row, before it becomes `Evidence`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexVerdict {
    pub status: EvidenceStatus,
    pub summary: String,
    pub statement: Option<VexStatement>,
    /// Whether the statement's origin was trusted, when there is a statement.
    pub trusted: Option<bool>,
}

/// A feed or document id as an Evidence row can keep it. The evidence seam runs every string
/// through the one redaction function, which turns a full URL into `[URL]`; the scheme is
/// dropped here so the host and path stay readable and the statement is still traceable. A
/// non-URL id (a CSAF tracking id) is unchanged.
fn recordable(id: &str) -> &str {
    id.strip_prefix("https://").unwrap_or(id)
}

/// Is the statement's origin one the trust anchor names?
fn statement_trusted(statement: &VexStatement, trust: &VexTrust) -> bool {
    url::Url::parse(&statement.source_url).is_ok_and(|url| trust.allows(&url))
}

/// Decide one advisory against the store and the trust anchor. Pure: the oracle in the tests
/// calls it directly.
#[must_use]
pub fn decide(finding: &AdvisoryFinding, product: &Purl, store: &VexStore, trust: &VexTrust) -> VexVerdict {
    let resolution = store.resolve(product, &finding.vulnerability_ids());
    let where_ = format!(
        "{} {}@{}",
        finding.advisory,
        product.name,
        product.version_or_empty()
    );
    match resolution {
        VexResolution::Cleared(statement) => {
            let trusted = statement_trusted(statement, trust);
            if trusted {
                VexVerdict {
                    status: EvidenceStatus::Passed,
                    summary: format!(
                        "{where_}: cleared by VEX {} from {} ({})",
                        statement.status,
                        recordable(&statement.source_url),
                        recordable(&statement.document_id)
                    ),
                    statement: Some(statement.clone()),
                    trusted: Some(true),
                }
            } else {
                VexVerdict {
                    status: EvidenceStatus::Failed,
                    summary: format!(
                        "{where_}: VEX {} from untrusted origin {} ignored ({}); the advisory stands",
                        statement.status,
                        recordable(&statement.source_url),
                        recordable(&statement.document_id)
                    ),
                    statement: Some(statement.clone()),
                    trusted: Some(false),
                }
            }
        }
        VexResolution::NotCleared(statement) => VexVerdict {
            status: EvidenceStatus::Failed,
            summary: format!(
                "{where_}: VEX {} does not clear the advisory ({}); it stands",
                statement.status,
                recordable(&statement.document_id)
            ),
            trusted: Some(statement_trusted(statement, trust)),
            statement: Some(statement.clone()),
        },
        VexResolution::None => VexVerdict {
            status: EvidenceStatus::Failed,
            summary: format!("{where_}: no VEX statement; the advisory stands"),
            statement: None,
            trusted: None,
        },
    }
}

/// The row for one advisory.
#[must_use]
pub fn advisory_evidence(
    subject: &EvaluationSubject,
    finding: &AdvisoryFinding,
    product: &Purl,
    verdict: &VexVerdict,
    started_at: DateTime<Utc>,
) -> Evidence {
    let mut ev = gate_evidence(
        subject,
        EvidenceKind::DependencyScan,
        PRODUCER,
        verdict.status,
        verdict.summary.clone(),
        started_at,
    );
    ev.labels.insert("package".to_owned(), finding.package.clone());
    ev.labels.insert("version".to_owned(), finding.version.clone());
    ev.labels.insert("advisory".to_owned(), finding.advisory.clone());
    ev.labels.insert("purl".to_owned(), product.to_string());
    if let Some(severity) = &finding.severity {
        ev.labels.insert("severity".to_owned(), severity.clone());
    }
    match &verdict.statement {
        Some(statement) => {
            ev.labels
                .insert("vex_status".to_owned(), statement.status.as_str().to_owned());
            ev.labels
                .insert("vex_digest".to_owned(), statement.document_digest.clone());
            ev.labels.insert(
                "vex_document".to_owned(),
                recordable(&statement.document_id).to_owned(),
            );
            ev.labels.insert(
                "vex_source".to_owned(),
                recordable(&statement.source_url).to_owned(),
            );
            ev.labels.insert(
                "vex_trusted".to_owned(),
                verdict.trusted.unwrap_or(false).to_string(),
            );
            ev.artifacts.push(ArtifactRef {
                kind: "vex-document".to_owned(),
                digest: Digest::sha256_hex(&statement.document_digest),
                storage_uri: None,
                content_type: Some("application/json".to_owned()),
            });
        }
        None => {
            ev.labels.insert("vex_status".to_owned(), "none".to_owned());
        }
    }
    ev
}

/// A row for a gate that did not judge anything: `Skipped`, with the reason. A skip is never a
/// pass (`EvidenceStatus::counts_as_passed` is false for it).
fn skipped(subject: &EvaluationSubject, reason: String, started_at: DateTime<Utc>) -> Evidence {
    let mut ev = gate_evidence(
        subject,
        EvidenceKind::DependencyScan,
        PRODUCER,
        EvidenceStatus::Skipped,
        format!("vex-advisory: SKIPPED - {reason}"),
        started_at,
    );
    ev.conclusion = Some(Conclusion::Neutral);
    ev
}

/// Fold per-advisory rows into the one row [`Driver::execute`] returns.
fn fold_rows(subject: &EvaluationSubject, rows: &[Evidence], now: DateTime<Utc>) -> Evidence {
    let cleared = rows
        .iter()
        .filter(|row| row.status == EvidenceStatus::Passed)
        .count();
    let standing = rows
        .iter()
        .filter(|row| row.status == EvidenceStatus::Failed)
        .count();
    let status = if standing > 0 {
        EvidenceStatus::Failed
    } else if cleared > 0 {
        EvidenceStatus::Passed
    } else {
        EvidenceStatus::Skipped
    };
    let conclusion = match status {
        EvidenceStatus::Passed => Conclusion::Success,
        EvidenceStatus::Skipped => Conclusion::Neutral,
        _ => Conclusion::Failure,
    };
    Evidence {
        id: EvidenceId::generate(),
        subject: subject.clone(),
        producer: ProducerIdentity {
            name: PRODUCER.to_owned(),
            version: None,
            config_digest: None,
        },
        profile_id: ProfileId::new("caretaker-default".to_owned()),
        kind: EvidenceKind::DependencyScan,
        status,
        conclusion: Some(conclusion),
        started_at: now,
        completed_at: Some(Utc::now()),
        artifacts: Vec::new(),
        summary: format!(
            "vex-advisory: {cleared} cleared, {standing} standing of {} advisories",
            rows.len()
        ),
        details_url: None,
        attestation: None,
        labels: BTreeMap::new(),
    }
}

/// The `DependencyAdvisories` driver.
#[derive(Debug, Clone)]
pub struct DependencyAdvisoryDriver {
    advisories: Option<String>,
    vexhub: Option<String>,
    feeds: Vec<String>,
}

impl DependencyAdvisoryDriver {
    #[must_use]
    pub fn new(advisories: Option<String>, vexhub: Option<String>, feeds: Vec<String>) -> Self {
        Self {
            advisories,
            vexhub,
            feeds,
        }
    }

    fn path(&self, configured: &Option<String>, default: &str, workdir: &Path) -> PathBuf {
        let path = PathBuf::from(configured.as_deref().unwrap_or(default));
        if path.is_absolute() {
            path
        } else {
            workdir.join(path)
        }
    }

    fn trust(&self) -> Result<VexTrust, String> {
        let origins: Vec<&str> = self.feeds.iter().map(String::as_str).collect();
        VexTrust::new(&origins).map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Driver for DependencyAdvisoryDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::DependencyScan
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let now = Utc::now();
        let rows = self.execute_all(subject, runner, workdir).await?;
        Ok(fold_rows(subject, &rows, now))
    }

    async fn execute_all(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Vec<Evidence>> {
        let started = Utc::now();
        let advisories_path = self.path(&self.advisories, ADVISORIES_INPUT, workdir);
        let vexhub_path = self.path(&self.vexhub, VEXHUB_DIR, workdir);
        let text = match std::fs::read_to_string(&advisories_path) {
            Ok(text) => text,
            Err(e) => {
                return Ok(vec![failed(
                    subject,
                    EvidenceKind::DependencyScan,
                    PRODUCER,
                    format!(
                        "vex-advisory: cannot read the advisory report {}: {e}; an unreadable gate input is not a pass",
                        advisories_path.display()
                    ),
                    started,
                )])
            }
        };
        let report = match AdvisoryReport::parse(&text) {
            Ok(report) => report,
            Err(e) => {
                return Ok(vec![failed(
                    subject,
                    EvidenceKind::DependencyScan,
                    PRODUCER,
                    format!("vex-advisory: {}: {e}", advisories_path.display()),
                    started,
                )])
            }
        };
        let trust = match self.trust() {
            Ok(trust) => trust,
            Err(e) => {
                return Ok(vec![failed(
                    subject,
                    EvidenceKind::DependencyScan,
                    PRODUCER,
                    format!("vex-advisory: the configured feed origins are invalid: {e}"),
                    started,
                )])
            }
        };
        // Nothing to judge is a skip, never a pass by absence.
        if report.advisories.is_empty() {
            return Ok(vec![skipped(
                subject,
                format!(
                    "no advisory findings to judge ({} configured feed origin(s)); no VEX statement was consulted",
                    trust.origins().len()
                ),
                started,
            )]);
        }
        // No pinned origin means no statement can be trusted. The advisories still stand - a
        // skip here would hide a finding behind a configuration omission.
        if trust.is_empty() {
            return Ok(report
                .advisories
                .iter()
                .map(|finding| match finding.product() {
                    Ok(product) => {
                        let verdict = VexVerdict {
                            status: EvidenceStatus::Failed,
                            summary: format!(
                                "{} {}@{}: no VEX feed origin configured; no statement can clear the advisory; it stands",
                                finding.advisory, product.name, product.version_or_empty()
                            ),
                            statement: None,
                            trusted: None,
                        };
                        advisory_evidence(subject, finding, &product, &verdict, started)
                    }
                    Err(e) => failed(
                        subject,
                        EvidenceKind::DependencyScan,
                        PRODUCER,
                        format!(
                            "vex-advisory: {} {}@{}: invalid product purl: {e}",
                            finding.advisory, finding.package, finding.version
                        ),
                        started,
                    ),
                })
                .collect());
        }
        let store = match VexStore::load_dir(&vexhub_path, &trust) {
            Ok(store) => store,
            Err(e) => {
                return Ok(vec![failed(
                    subject,
                    EvidenceKind::DependencyScan,
                    PRODUCER,
                    format!(
                        "vex-advisory: cannot load the VEX store {}: {e}; an unreadable or untrusted statement could have cleared an advisory",
                        vexhub_path.display()
                    ),
                    started,
                )])
            }
        };
        Ok(report
            .advisories
            .iter()
            .map(|finding| match finding.product() {
                Ok(product) => {
                    let verdict = decide(finding, &product, &store, &trust);
                    advisory_evidence(subject, finding, &product, &verdict, started)
                }
                Err(e) => failed(
                    subject,
                    EvidenceKind::DependencyScan,
                    PRODUCER,
                    format!(
                        "vex-advisory: {} {}@{}: invalid product purl: {e}",
                        finding.advisory, finding.package, finding.version
                    ),
                    started,
                ),
            })
            .collect())
    }
}

/// The status a VEX statement assigns, for callers that only hold the row labels.
#[must_use]
pub fn recorded_status(evidence: &Evidence) -> Option<VexStatus> {
    evidence
        .labels
        .get("vex_status")
        .and_then(|s| VexStatus::parse(s).ok())
}
