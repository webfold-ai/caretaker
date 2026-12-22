//! CISA Vulnrichment reader (item 781 F2).
//!
//! Vulnrichment is CISA's enrichment of public CVE records through its ADP
//! (Authorized Data Publisher) container: SSVC decision points, KEV membership,
//! and CWE/CVSS data where CISA could assert it. This module reads those
//! `CVE_RECORD` (CVE JSON 5.x) documents offline; it makes no network call.
//!
//! # Source, licence and snapshot
//!
//! - Source: <https://github.com/cisagov/vulnrichment>, CC0-1.0 (public domain;
//!   no attribution is required, and this note is a courtesy).
//! - Snapshot: 2026-12-22 at upstream commit
//!   `068417f26b6d3d582bf94bfdeb23b355c88002f2` (branch `develop`). The test
//!   fixtures under `tests/fixtures/vulnrichment/` are frozen real records from
//!   that snapshot; see the `NOTICE` beside them.
//! - Shape: the CISA ADP container titled "CISA ADP Vulnrichment"
//!   (`providerMetadata.shortName = "CISA-ADP"`). SSVC is a
//!   `metrics[].other` block of `type: "ssvc"` whose `content.options` is an
//!   array of single-key objects (`Exploitation`, `Automatable`,
//!   `Technical Impact`). KEV is an `other` block of `type: "kev"`
//!   (`assets/kev_metrics_schema-1.0.json` in this workspace is the schema).
//!   The upstream repository stores one JSON file per CVE; this reader consumes
//!   either one record ([`parse_record`]) or the JSONL form of the feed
//!   ([`parse_jsonl`] / [`read_jsonl`]), one record per line.
//!
//! # Lenient-reader law
//!
//! A malformed line is skipped with a `tracing::warn!` and recorded in
//! [`VulnrichmentBatch::skipped`]; it never aborts the batch
//! ([`read_jsonl`]). [`parse_record`] is the strict single-record entry
//! point and returns the error instead. Blank lines are ignored and are not
//! counted as skipped records.
//!
//! # Planner-facing query face and the seam for the next slice
//!
//! [`VulnrichmentIndex`] answers "what is the enrichment for this CVE" for one
//! id or a batch. It deliberately does not order or prioritise anything: the
//! planner-priority wiring is the next slice. `caretaker-planner` is expected
//! to read [`Vulnrichment::kev`] (KEV membership) and
//! [`Vulnrichment::exploitation`] (`active` / `poc` outrank `none`) when it
//! ranks updates; both are plain typed accessors on the returned entry, so the
//! seam is a call, not a new format.
//!
//! # What is not read
//!
//! The CNA container is not interpreted beyond the record's own metadata: this
//! reader extracts the CISA ADP enrichment only. EPSS is not part of the CISA
//! ADP today; if a producer adds an `other` block of `type: "epss"` carrying
//! `score`/`percentile`, it is read, and otherwise it stays `None`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::BufRead;
use std::str::FromStr;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// The short name the CISA ADP container carries in `providerMetadata`.
pub const CISA_ADP_SHORT_NAME: &str = "CISA-ADP";

/// The title the CISA ADP container carries in older records (no short name).
pub const CISA_ADP_TITLE: &str = "CISA ADP Vulnrichment";

#[derive(Debug, Error)]
pub enum VulnrichmentError {
    #[error("malformed CVE record: {0}")]
    Malformed(String),

    #[error("invalid CVE id: {0}")]
    InvalidCveId(String),

    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// A CVE identifier (`CVE-YYYY-NNNN…`), validated once at the boundary.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CveId(String);

impl CveId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CveId {
    type Err = VulnrichmentError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let mut parts = raw.split('-');
        let prefix = parts.next();
        let year = parts.next();
        let serial = parts.next();
        let valid = prefix == Some("CVE")
            && year.is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
            && serial.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            && parts.next().is_none();
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(VulnrichmentError::InvalidCveId(raw.to_owned()))
        }
    }
}

impl Serialize for CveId {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CveId {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// The record's publication state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CveState {
    #[serde(rename = "PUBLISHED")]
    Published,
    #[serde(rename = "REJECTED")]
    Rejected,
    #[serde(rename = "RESERVED")]
    Reserved,
    Unknown,
}

impl CveState {
    /// Map a wire spelling; an unknown one becomes [`CveState::Unknown`].
    pub fn from_wire(raw: &str) -> Self {
        match raw {
            "PUBLISHED" => Self::Published,
            "REJECTED" => Self::Rejected,
            "RESERVED" => Self::Reserved,
            _ => Self::Unknown,
        }
    }
}

impl<'de> Deserialize<'de> for CveState {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        Ok(Self::from_wire(&raw))
    }
}

/// Define an SSVC decision-point value: a known set plus the raw text of any
/// value a newer SSVC version introduces.
macro_rules! ssvc_value {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum $name {
            $($variant,)+
            /// A value from a newer SSVC version, kept as its raw text.
            Unknown(String),
        }

        impl $name {
            /// The wire spelling of this value.
            pub fn as_wire(&self) -> &str {
                match self {
                    $(Self::$variant => $wire,)+
                    Self::Unknown(raw) => raw,
                }
            }

            /// Map a wire spelling; an unknown one keeps its raw text.
            pub fn from_wire(raw: &str) -> Self {
                match raw {
                    $($wire => Self::$variant,)+
                    other => Self::Unknown(other.to_owned()),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
                ser.serialize_str(self.as_wire())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(de)?;
                Ok(Self::from_wire(&raw))
            }
        }
    };
}

ssvc_value!(
    /// SSVC `Exploitation` decision point.
    SsvcExploitation { None => "none", Poc => "poc", Active => "active" }
);

ssvc_value!(
    /// SSVC `Automatable` decision point.
    SsvcAutomatable { Yes => "yes", No => "no" }
);

ssvc_value!(
    /// SSVC `Technical Impact` decision point.
    SsvcTechnicalImpact { Partial => "partial", Total => "total" }
);

/// The SSVC decision CISA recorded for one CVE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsvcDecision {
    pub exploitation: Option<SsvcExploitation>,
    pub automatable: Option<SsvcAutomatable>,
    pub technical_impact: Option<SsvcTechnicalImpact>,
    pub role: Option<String>,
    pub version: Option<String>,
    pub timestamp: Option<DateTime<Utc>>,
}

/// KEV membership, from the CISA ADP `kev` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevEntry {
    pub date_added: Option<NaiveDate>,
    pub reference: Option<String>,
}

/// One CVSS score the CISA ADP asserts (`cvssV3_1`, `cvssV4_0`, …).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CvssScore {
    /// The metric key it came from, e.g. `cvssV3_1`.
    pub kind: String,
    pub version: Option<String>,
    pub vector: Option<String>,
    pub base_score: Option<f64>,
    pub base_severity: Option<String>,
}

/// An EPSS score, when a producer carries one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpssScore {
    pub score: Option<f64>,
    pub percentile: Option<f64>,
}

/// The typed enrichment of one CVE record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vulnrichment {
    pub cve_id: CveId,
    pub state: Option<CveState>,
    pub ssvc: Option<SsvcDecision>,
    pub kev: Option<KevEntry>,
    pub cwes: Vec<String>,
    pub cvss: Vec<CvssScore>,
    pub epss: Option<EpssScore>,
}

impl Vulnrichment {
    /// True when CISA lists this CVE in the KEV catalog.
    pub fn is_kev(&self) -> bool {
        self.kev.is_some()
    }

    /// The SSVC `Exploitation` value, if CISA recorded one.
    pub fn exploitation(&self) -> Option<SsvcExploitation> {
        self.ssvc.as_ref().and_then(|s| s.exploitation.clone())
    }

    /// True when SSVC says exploitation is active or a proof of concept exists.
    /// The planner-priority seam (next slice) reads this together with
    /// [`Self::is_kev`].
    pub fn is_exploited(&self) -> bool {
        matches!(
            self.exploitation(),
            Some(SsvcExploitation::Active | SsvcExploitation::Poc)
        )
    }
}

/// One skipped line and why, so a caller can report it without re-parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedLine {
    /// 1-based line number in the input.
    pub line: usize,
    pub reason: String,
}

/// The result of a lenient batch read.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct VulnrichmentBatch {
    pub records: Vec<Vulnrichment>,
    pub skipped: Vec<SkippedLine>,
    /// Lines read, blank lines included.
    pub lines: usize,
}

impl VulnrichmentBatch {
    /// Index the parsed records. A later record with the same CVE id replaces
    /// an earlier one (the feed is append-only, so the later line is newer).
    pub fn into_index(self) -> VulnrichmentIndex {
        let mut index = VulnrichmentIndex::new();
        for record in self.records {
            index.insert(record);
        }
        index
    }
}

/// The planner-facing lookup table, keyed by CVE id.
#[derive(Debug, Default, Clone)]
pub struct VulnrichmentIndex {
    by_id: BTreeMap<CveId, Vulnrichment>,
}

impl VulnrichmentIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, record: Vulnrichment) -> Option<Vulnrichment> {
        self.by_id.insert(record.cve_id.clone(), record)
    }

    /// One CVE's enrichment.
    pub fn query(&self, cve_id: &CveId) -> Option<&Vulnrichment> {
        self.by_id.get(cve_id)
    }

    /// A batch of CVE ids: one entry per id, `None` when the feed has no
    /// record for it. Order follows the input.
    pub fn query_batch<'a>(&'a self, cve_ids: &[CveId]) -> Vec<Option<&'a Vulnrichment>> {
        cve_ids.iter().map(|id| self.by_id.get(id)).collect()
    }

    /// Every entry CISA put on the KEV list.
    pub fn kev_entries(&self) -> impl Iterator<Item = &Vulnrichment> {
        self.by_id.values().filter(|v| v.is_kev())
    }

    /// Every entry whose SSVC exploitation is `active` or `poc`.
    pub fn exploited_entries(&self) -> impl Iterator<Item = &Vulnrichment> {
        self.by_id.values().filter(|v| v.is_exploited())
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// Parse one CVE record strictly.
#[tracing::instrument(err, skip(input))]
pub fn parse_record(input: &str) -> Result<Vulnrichment, VulnrichmentError> {
    let raw: RawRecord = serde_json::from_str(input)?;
    extract(raw)
}

/// Parse a JSONL feed leniently: a bad line is skipped with a warning, never
/// aborting the batch. Blank lines are ignored.
pub fn parse_jsonl(input: &str) -> VulnrichmentBatch {
    read_jsonl(input.as_bytes())
}

/// Read a JSONL feed leniently from any [`BufRead`]. See [`parse_jsonl`].
pub fn read_jsonl<R: BufRead>(reader: R) -> VulnrichmentBatch {
    let mut batch = VulnrichmentBatch::default();
    for (index, line) in reader.lines().enumerate() {
        batch.lines += 1;
        let line_number = index + 1;
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                batch.skipped.push(SkippedLine {
                    line: line_number,
                    reason: error.to_string(),
                });
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        match parse_record(&line) {
            Ok(record) => batch.records.push(record),
            Err(error) => {
                tracing::warn!(
                    line = line_number,
                    error = %error,
                    "skipping malformed vulnrichment record"
                );
                batch.skipped.push(SkippedLine {
                    line: line_number,
                    reason: error.to_string(),
                });
            }
        }
    }
    batch
}

fn extract(raw: RawRecord) -> Result<Vulnrichment, VulnrichmentError> {
    let cve_id: CveId = raw
        .cve_metadata
        .cve_id
        .parse()
        .map_err(|_| VulnrichmentError::InvalidCveId(raw.cve_metadata.cve_id.clone()))?;
    let state = raw.cve_metadata.state.as_deref().map(CveState::from_wire);

    let mut ssvc = None;
    let mut kev = None;
    let mut cwes: Vec<String> = Vec::new();
    let mut cvss = Vec::new();
    let mut epss = None;

    for adp in raw.containers.adp {
        if !is_cisa_adp(&adp) {
            continue;
        }
        for metric in adp.metrics {
            if let Some(other) = metric.other {
                match other.kind.as_str() {
                    "ssvc" => ssvc = Some(parse_ssvc(other.content)?),
                    "kev" => kev = Some(parse_kev(other.content)?),
                    "epss" => epss = parse_epss(other.content),
                    _ => {}
                }
                continue;
            }
            if let Some(score) = metric.cvss_v3_1 {
                cvss.push(score.into_score("cvssV3_1"));
            }
            if let Some(score) = metric.cvss_v4_0 {
                cvss.push(score.into_score("cvssV4_0"));
            }
            if let Some(score) = metric.cvss_v3_0 {
                cvss.push(score.into_score("cvssV3_0"));
            }
            if let Some(score) = metric.cvss_v2_0 {
                cvss.push(score.into_score("cvssV2_0"));
            }
        }
        for problem in adp.problem_types {
            for description in problem.descriptions {
                if description.kind.as_deref() == Some("CWE") {
                    if let Some(cwe) = description.cwe_id {
                        if !cwes.contains(&cwe) {
                            cwes.push(cwe);
                        }
                    }
                }
            }
        }
    }

    Ok(Vulnrichment {
        cve_id,
        state,
        ssvc,
        kev,
        cwes,
        cvss,
        epss,
    })
}

fn is_cisa_adp(adp: &RawAdp) -> bool {
    adp.provider_metadata
        .as_ref()
        .and_then(|p| p.short_name.as_deref())
        == Some(CISA_ADP_SHORT_NAME)
        || adp.title.as_deref() == Some(CISA_ADP_TITLE)
}

fn parse_ssvc(content: serde_json::Value) -> Result<SsvcDecision, VulnrichmentError> {
    let raw: RawSsvcContent = serde_json::from_value(content)?;
    let mut exploitation = None;
    let mut automatable = None;
    let mut technical_impact = None;
    for option in raw.options {
        for (key, value) in option {
            match key.as_str() {
                "Exploitation" => exploitation = Some(SsvcExploitation::from_wire(&value)),
                "Automatable" => automatable = Some(SsvcAutomatable::from_wire(&value)),
                "Technical Impact" => technical_impact = Some(SsvcTechnicalImpact::from_wire(&value)),
                _ => {}
            }
        }
    }
    Ok(SsvcDecision {
        exploitation,
        automatable,
        technical_impact,
        role: raw.role,
        version: raw.version,
        timestamp: raw.timestamp,
    })
}

fn parse_kev(content: serde_json::Value) -> Result<KevEntry, VulnrichmentError> {
    let raw: RawKev = serde_json::from_value(content)?;
    Ok(KevEntry {
        date_added: raw.date_added,
        reference: raw.reference,
    })
}

fn parse_epss(content: serde_json::Value) -> Option<EpssScore> {
    // EPSS is not part of the CISA ADP today; a producer's block is read when
    // it fits, and ignored (never fatal) when it does not.
    let raw: RawEpss = serde_json::from_value(content).ok()?;
    Some(EpssScore {
        score: raw.score,
        percentile: raw.percentile,
    })
}

#[derive(Debug, Deserialize)]
struct RawRecord {
    #[serde(rename = "cveMetadata")]
    cve_metadata: RawMetadata,
    #[serde(default)]
    containers: RawContainers,
}

#[derive(Debug, Deserialize)]
struct RawMetadata {
    #[serde(rename = "cveId")]
    cve_id: String,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawContainers {
    #[serde(default)]
    adp: Vec<RawAdp>,
}

#[derive(Debug, Deserialize)]
struct RawAdp {
    #[serde(default)]
    title: Option<String>,
    #[serde(default, rename = "providerMetadata")]
    provider_metadata: Option<RawProvider>,
    #[serde(default)]
    metrics: Vec<RawMetric>,
    #[serde(default, rename = "problemTypes")]
    problem_types: Vec<RawProblemType>,
}

#[derive(Debug, Deserialize)]
struct RawProvider {
    #[serde(default, rename = "shortName")]
    short_name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawMetric {
    #[serde(default)]
    other: Option<RawOther>,
    #[serde(default, rename = "cvssV2_0")]
    cvss_v2_0: Option<RawCvss>,
    #[serde(default, rename = "cvssV3_0")]
    cvss_v3_0: Option<RawCvss>,
    #[serde(default, rename = "cvssV3_1")]
    cvss_v3_1: Option<RawCvss>,
    #[serde(default, rename = "cvssV4_0")]
    cvss_v4_0: Option<RawCvss>,
}

#[derive(Debug, Deserialize)]
struct RawOther {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    content: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct RawCvss {
    #[serde(default)]
    version: Option<String>,
    #[serde(default, rename = "vectorString")]
    vector_string: Option<String>,
    #[serde(default, rename = "baseScore", deserialize_with = "de_opt_f64")]
    base_score: Option<f64>,
    #[serde(default, rename = "baseSeverity")]
    base_severity: Option<String>,
}

impl RawCvss {
    fn into_score(self, kind: &str) -> CvssScore {
        CvssScore {
            kind: kind.to_owned(),
            version: self.version,
            vector: self.vector_string,
            base_score: self.base_score,
            base_severity: self.base_severity,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawProblemType {
    #[serde(default)]
    descriptions: Vec<RawProblemDescription>,
}

#[derive(Debug, Deserialize)]
struct RawProblemDescription {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default, rename = "cweId")]
    cwe_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawSsvcContent {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    timestamp: Option<DateTime<Utc>>,
    #[serde(default)]
    options: Vec<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct RawKev {
    #[serde(default, rename = "dateAdded")]
    date_added: Option<NaiveDate>,
    #[serde(default)]
    reference: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawEpss {
    #[serde(default, alias = "epss", deserialize_with = "de_opt_f64")]
    score: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    percentile: Option<f64>,
}

/// Accept a float as a JSON number or a numeric string; `null` is `None`.
fn de_opt_f64<'de, D: Deserializer<'de>>(de: D) -> Result<Option<f64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Floatish {
        Float(f64),
        Text(String),
        Null(()),
    }
    match Floatish::deserialize(de)? {
        Floatish::Float(value) => Ok(Some(value)),
        Floatish::Text(text) => text.parse().map(Some).map_err(serde::de::Error::custom),
        Floatish::Null(()) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSVC_RECORD: &str = r#"{
        "cveMetadata": {"cveId": "CVE-2026-106004", "state": "PUBLISHED"},
        "containers": {"adp": [{
            "title": "CISA ADP Vulnrichment",
            "providerMetadata": {"shortName": "CISA-ADP"},
            "metrics": [{"other": {"type": "ssvc", "content": {
                "role": "CISA Coordinator", "version": "2.0.3",
                "timestamp": "2026-11-04T14:06:14.921Z",
                "options": [{"Exploitation": "active"}, {"Automatable": "no"}, {"Technical Impact": "total"}]
            }}}],
            "problemTypes": [{"descriptions": [{"lang": "en", "type": "CWE", "cweId": "CWE-284"}]}]
        }]}
    }"#;

    const KEV_RECORD: &str = r#"{
        "cveMetadata": {"cveId": "CVE-2024-4947", "state": "PUBLISHED"},
        "containers": {"adp": [{
            "providerMetadata": {"shortName": "CISA-ADP"},
            "metrics": [
                {"cvssV3_1": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": 9.6, "baseSeverity": "CRITICAL"}},
                {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}},
                {"other": {"type": "kev", "content": {"dateAdded": "2024-05-20", "reference": "https://example.test/kev"}}}
            ]
        }]}
    }"#;

    const NEITHER_RECORD: &str = r#"{
        "cveMetadata": {"cveId": "CVE-2024-7999", "state": "REJECTED"},
        "containers": {"adp": []}
    }"#;

    #[test]
    fn reads_ssvc_and_cwe() {
        let entry = parse_record(SSVC_RECORD).unwrap();
        assert_eq!(entry.cve_id.as_str(), "CVE-2026-106004");
        assert_eq!(entry.exploitation(), Some(SsvcExploitation::Active));
        assert!(entry.is_exploited());
        assert!(!entry.is_kev());
        assert_eq!(entry.cwes, vec!["CWE-284".to_owned()]);
        let ssvc = entry.ssvc.unwrap();
        assert_eq!(ssvc.automatable, Some(SsvcAutomatable::No));
        assert_eq!(ssvc.technical_impact, Some(SsvcTechnicalImpact::Total));
        assert_eq!(ssvc.version.as_deref(), Some("2.0.3"));
        assert!(ssvc.timestamp.is_some());
    }

    #[test]
    fn reads_kev_and_cvss() {
        let entry = parse_record(KEV_RECORD).unwrap();
        assert!(entry.is_kev());
        assert_eq!(
            entry.kev.unwrap().date_added,
            NaiveDate::from_ymd_opt(2024, 5, 20)
        );
        assert_eq!(entry.cvss.len(), 1);
        assert_eq!(entry.cvss[0].kind, "cvssV3_1");
        assert_eq!(entry.cvss[0].base_score, Some(9.6));
    }

    #[test]
    fn reads_neither() {
        let entry = parse_record(NEITHER_RECORD).unwrap();
        assert_eq!(entry.state, Some(CveState::Rejected));
        assert!(entry.ssvc.is_none());
        assert!(entry.kev.is_none());
        assert!(!entry.is_exploited());
        assert!(entry.cwes.is_empty());
        assert!(entry.cvss.is_empty());
        assert!(entry.epss.is_none());
    }

    #[test]
    fn rejects_an_invalid_cve_id() {
        let error = parse_record(r#"{"cveMetadata": {"cveId": "CVE-BAD-1"}}"#).unwrap_err();
        assert!(matches!(error, VulnrichmentError::InvalidCveId(_)));
    }

    /// A pretty-printed test record as one JSONL line.
    fn one_line(record: &str) -> String {
        let value: serde_json::Value = serde_json::from_str(record).unwrap();
        serde_json::to_string(&value).unwrap()
    }

    #[test]
    fn a_bad_line_never_aborts_the_batch() {
        let feed = format!(
            "{}\nnot json\n{}\n{{\"cveMetadata\":{{}}}}\n",
            one_line(SSVC_RECORD),
            one_line(NEITHER_RECORD)
        );
        let batch = parse_jsonl(&feed);
        assert_eq!(batch.records.len(), 2);
        assert_eq!(batch.skipped.len(), 2);
        assert_eq!(batch.skipped[0].line, 2);
        assert_eq!(batch.skipped[1].line, 4);
    }

    #[test]
    fn blank_lines_are_ignored() {
        let batch = parse_jsonl("\n  \n");
        assert!(batch.records.is_empty());
        assert!(batch.skipped.is_empty());
        assert_eq!(batch.lines, 2);
    }

    #[test]
    fn an_unknown_ssvc_value_is_kept_as_unknown() {
        let feed = r#"{"cveMetadata": {"cveId": "CVE-2020-1002"}, "containers": {"adp": [{
            "providerMetadata": {"shortName": "CISA-ADP"},
            "metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "future-value"}]}}}]
        }]}}"#;
        let entry = parse_record(feed).unwrap();
        assert_eq!(
            entry.exploitation(),
            Some(SsvcExploitation::Unknown("future-value".to_owned()))
        );
        assert!(!entry.is_exploited());
    }

    #[test]
    fn index_queries_one_and_a_batch() {
        let feed = format!("{}\n{}\n", one_line(SSVC_RECORD), one_line(KEV_RECORD));
        let index = parse_jsonl(&feed).into_index();
        let ssvc_id: CveId = "CVE-2026-106004".parse().unwrap();
        let kev_id: CveId = "CVE-2024-4947".parse().unwrap();
        let missing: CveId = "CVE-1999-0001".parse().unwrap();
        assert_eq!(index.len(), 2);
        assert!(index.query(&ssvc_id).is_some());
        assert!(index.query(&missing).is_none());
        let batch = index.query_batch(&[missing.clone(), kev_id, ssvc_id]);
        assert!(batch[0].is_none());
        assert!(batch[1].is_some());
        assert!(batch[2].is_some());
        assert_eq!(index.kev_entries().count(), 1);
        assert_eq!(index.exploited_entries().count(), 2);
    }
}
