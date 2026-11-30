//! Report ingestion: turn a producer's versioned JSON output into the
//! normalised [`QaRunReport`].
//!
//! Supported inputs (all read as data, never executed):
//!
//! | [`ReportFormat`]   | Producer output                                         |
//! |--------------------|---------------------------------------------------------|
//! | `CaretakerQa`      | the native envelope (`"schema": "caretaker.qa-report"`) |
//! | `WebfoldQa`        | `webfold-qa visual run` `report.json` (`"version": 1`)  |
//! | `SangsecJson`      | `sangsec-scan --web --format json` (`sangsec.web.report/1`) |
//! | `Sarif`            | any SARIF 2.1.0 file (sangsec `--format sarif`)         |
//! | `WebfoldA11yLines` | webfold `A11yFinding::summary_line` lines               |
//!
//! Every parser tolerates unknown fields (producers add fields in minor
//! versions) and rejects an unknown schema **major** version with
//! [`QaSchemaError::UnsupportedMajor`]. Anything that cannot be mapped
//! faithfully (an unparseable hash, an unknown severity) is a typed error
//! rather than a silent default, with one documented exception: an unknown
//! per-target visual status is mapped to `error`, so it fails closed.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use tracing::instrument;

use caretaker_domain::qa::{QaFileRef, QaRunReport, MAX_REGIONS_PER_RESULT};
use caretaker_domain::Blake3Hash;
use caretaker_domain::{
    A11yConfidence, A11yFinding, A11yLevel, A11ySeverity, BranchName, ChangedRegionSummary, ImageSize,
    QaSchemaError, RegionBox, RuleId, SchemaVersion, SecurityFinding, SecuritySeverity, SuccessCriterion,
    TargetKey, TargetName, ViewportSpec, VisualCheckResult, VisualStatus,
};

/// Hard cap on the size of a report accepted for ingestion.
pub const MAX_REPORT_BYTES: usize = 32 * 1024 * 1024;

/// The schema id of the native envelope.
pub const NATIVE_SCHEMA_ID: &str = "caretaker.qa-report";

/// Errors from ingesting a report.
#[derive(Debug, Error)]
pub enum IngestError {
    #[error("report is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Schema(#[from] QaSchemaError),

    #[error("cannot recognise the report format (pass an explicit format)")]
    UnknownFormat,

    #[error("{producer} report is malformed: {detail}")]
    Malformed { producer: &'static str, detail: String },

    #[error("report is {size} bytes, over the {limit} byte limit")]
    TooLarge { size: usize, limit: usize },

    #[error("report is not valid UTF-8")]
    NotUtf8,
}

/// Which parser to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    /// Detect from the content (JSON formats only).
    #[default]
    Auto,
    CaretakerQa,
    WebfoldQa,
    SangsecJson,
    Sarif,
    WebfoldA11yLines,
}

/// Caller-supplied context for fields a producer does not write.
#[derive(Debug, Clone, Default)]
pub struct IngestOptions {
    /// `webfold-qa` does not record its own version in `report.json`; the
    /// caller may supply it (for example from `webfold-qa --version`).
    pub producer_version: Option<String>,
    /// Branch override (CI knows it better than the producer).
    pub branch: Option<BranchName>,
    /// Link to the human-readable report.
    pub report_url: Option<String>,
    /// BLAKE3 hashes of the files in the producer's evidence bundle.
    pub manifest: Option<ManifestIndex>,
}

/// `path -> blake3` index built from a `webfold-qa` `manifest.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestIndex {
    pub root_blake3: Option<String>,
    entries: BTreeMap<String, Blake3Hash>,
}

impl ManifestIndex {
    /// Parse `manifest.json` (`{"version":1,"root_blake3":..,"entries":[{"path","bytes","blake3"}]}`).
    #[instrument(skip(bytes), err)]
    pub fn parse(bytes: &[u8]) -> Result<Self, IngestError> {
        #[derive(Deserialize)]
        struct M {
            version: Value,
            #[serde(default)]
            root_blake3: Option<String>,
            #[serde(default)]
            entries: Vec<E>,
        }
        #[derive(Deserialize)]
        struct E {
            path: String,
            blake3: String,
        }
        let m: M = serde_json::from_slice(bytes)?;
        SchemaVersion::from_json(&m.version)?.ensure_supported()?;
        let mut entries = BTreeMap::new();
        for e in m.entries {
            let hash = Blake3Hash::parse(&e.blake3).map_err(|err| IngestError::Malformed {
                producer: "webfold-qa manifest",
                detail: err.to_string(),
            })?;
            entries.insert(e.path, hash);
        }
        Ok(Self {
            root_blake3: m.root_blake3,
            entries,
        })
    }

    pub fn hash_of(&self, path: &str) -> Option<&Blake3Hash> {
        self.entries.get(path)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Parse `bytes` into a normalised, validated [`QaRunReport`].
#[instrument(skip(bytes, opts), fields(len = bytes.len()), err)]
pub fn parse_report(
    bytes: &[u8],
    format: ReportFormat,
    opts: &IngestOptions,
) -> Result<QaRunReport, IngestError> {
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(IngestError::TooLarge {
            size: bytes.len(),
            limit: MAX_REPORT_BYTES,
        });
    }
    let mut report = match format {
        ReportFormat::WebfoldA11yLines => parse_webfold_lines(bytes, opts)?,
        _ => {
            let value: Value = serde_json::from_slice(bytes)?;
            let format = match format {
                ReportFormat::Auto => detect(&value)?,
                other => other,
            };
            match format {
                ReportFormat::CaretakerQa => parse_native(value)?,
                ReportFormat::WebfoldQa => parse_webfold_qa(value, opts)?,
                ReportFormat::SangsecJson => parse_sangsec_json(value, opts)?,
                ReportFormat::Sarif => parse_sarif(value, opts)?,
                ReportFormat::Auto | ReportFormat::WebfoldA11yLines => {
                    return Err(IngestError::UnknownFormat)
                }
            }
        }
    };
    if let Some(branch) = &opts.branch {
        report.branch = Some(branch.clone());
    }
    if opts.report_url.is_some() {
        report.report_url = opts.report_url.clone();
    }
    report.validate()?;
    Ok(report)
}

/// Guess the format of a JSON document.
#[instrument(skip(value), err)]
pub fn detect(value: &Value) -> Result<ReportFormat, IngestError> {
    let obj = value.as_object().ok_or(IngestError::UnknownFormat)?;
    if obj.get("schema").and_then(Value::as_str) == Some(NATIVE_SCHEMA_ID) {
        return Ok(ReportFormat::CaretakerQa);
    }
    if obj
        .get("schema")
        .and_then(Value::as_str)
        .is_some_and(|s| s.starts_with("sangsec.web.report/"))
    {
        return Ok(ReportFormat::SangsecJson);
    }
    if obj.get("runs").is_some_and(Value::is_array)
        && obj.get("version").and_then(Value::as_str) == Some("2.1.0")
    {
        return Ok(ReportFormat::Sarif);
    }
    if obj.contains_key("items") && obj.contains_key("version") && obj.contains_key("summary") {
        return Ok(ReportFormat::WebfoldQa);
    }
    if obj.contains_key("schema_version") && obj.contains_key("producer") {
        return Ok(ReportFormat::CaretakerQa);
    }
    Err(IngestError::UnknownFormat)
}

fn malformed(producer: &'static str, detail: impl Into<String>) -> IngestError {
    IngestError::Malformed {
        producer,
        detail: detail.into(),
    }
}

// ---------------------------------------------------------------------------
// Native envelope
// ---------------------------------------------------------------------------

fn parse_native(value: Value) -> Result<QaRunReport, IngestError> {
    // Check the version before the full parse so an unknown major is
    // reported as such, not as whatever field changed shape in v2.
    if let Some(v) = value.get("schema_version") {
        SchemaVersion::from_json(v)?.ensure_supported()?;
    } else {
        return Err(malformed(NATIVE_SCHEMA_ID, "missing `schema_version`"));
    }
    Ok(serde_json::from_value(value)?)
}

// ---------------------------------------------------------------------------
// webfold-qa report.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PqReport {
    version: Value,
    #[serde(default)]
    started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    items: Vec<PqItem>,
}

#[derive(Deserialize)]
struct PqViewport {
    #[serde(default)]
    name: String,
    width: u32,
    height: u32,
}

#[derive(Deserialize, Default)]
struct PqFiles {
    #[serde(default)]
    baseline: Option<String>,
    #[serde(default)]
    current: Option<String>,
    #[serde(default)]
    diff: Option<String>,
}

#[derive(Deserialize)]
struct PqRegion {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    #[serde(default)]
    pixels: u64,
}

#[derive(Deserialize)]
struct PqDiff {
    #[serde(default)]
    diff_pixels: u64,
    #[serde(default)]
    diff_percentage: f32,
    #[serde(default)]
    baseline_blake3: Option<String>,
    #[serde(default)]
    current_blake3: Option<String>,
    #[serde(default)]
    regions: Vec<PqRegion>,
    #[serde(default)]
    current_size: Option<(u32, u32)>,
}

#[derive(Deserialize)]
struct PqViolation {
    rule: String,
    severity: String,
    description: String,
    #[serde(default)]
    snippet: Option<String>,
    #[serde(default)]
    selector: Option<String>,
}

#[derive(Deserialize, Default)]
struct PqAudit {
    #[serde(default)]
    violations: Vec<PqViolation>,
}

#[derive(Deserialize)]
struct PqItem {
    name: String,
    viewport: PqViewport,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    status: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    diff: Option<PqDiff>,
    #[serde(default)]
    baseline_blake3: Option<String>,
    #[serde(default)]
    current_blake3: Option<String>,
    #[serde(default)]
    baseline_branch: Option<String>,
    #[serde(default)]
    files: PqFiles,
    #[serde(default)]
    a11y: Option<PqAudit>,
    #[serde(default)]
    warnings: Vec<String>,
}

const PQ: &str = "webfold-qa";

/// `webfold-qa` calls a changed screenshot `failed`.
fn pq_status(s: &str) -> Option<VisualStatus> {
    match s {
        "passed" => Some(VisualStatus::Passed),
        "failed" => Some(VisualStatus::Changed),
        "new" => Some(VisualStatus::New),
        "accepted" => Some(VisualStatus::Accepted),
        "error" => Some(VisualStatus::Error),
        _ => None,
    }
}

fn opt_hash(s: Option<&str>) -> Result<Option<Blake3Hash>, IngestError> {
    s.map(|h| Blake3Hash::parse(h).map_err(|e| malformed(PQ, e.to_string())))
        .transpose()
}

fn file_ref(path: &Option<String>, manifest: Option<&ManifestIndex>) -> Option<QaFileRef> {
    path.as_ref().map(|p| QaFileRef {
        path: p.clone(),
        blake3: manifest.and_then(|m| m.hash_of(p)).cloned(),
    })
}

fn parse_webfold_qa(value: Value, opts: &IngestOptions) -> Result<QaRunReport, IngestError> {
    let report: PqReport = serde_json::from_value(value)?;
    SchemaVersion::from_json(&report.version)?.ensure_supported()?;

    let mut out = QaRunReport {
        schema_version: SchemaVersion::CURRENT,
        producer: PQ.to_owned(),
        producer_version: opts
            .producer_version
            .clone()
            .unwrap_or_else(|| "unknown".to_owned()),
        generated_at: report.started_at,
        branch: report
            .branch
            .as_deref()
            .map(|b| b.parse::<BranchName>())
            .transpose()
            .map_err(|e| malformed(PQ, e.to_string()))?,
        targets: Vec::new(),
        visual: Vec::new(),
        a11y: Vec::new(),
        security: Vec::new(),
        report_url: None,
        warnings: Vec::new(),
    };
    let mut skipped_rules = 0usize;

    for item in report.items {
        let name = TargetName::parse(&item.name).map_err(|e| malformed(PQ, e.to_string()))?;
        let target = TargetKey {
            name: name.clone(),
            viewport: ViewportSpec {
                name: item.viewport.name,
                width: item.viewport.width,
                height: item.viewport.height,
            },
            theme: item.theme.unwrap_or_else(|| "light".to_owned()),
            locale: item.locale.unwrap_or_else(|| "en-US".to_owned()),
        };
        target.validate()?;

        let (status, status_warning) = match pq_status(&item.status) {
            Some(s) => (s, None),
            None => (
                VisualStatus::Error,
                Some(format!(
                    "{}: unknown item status `{}`, treated as error",
                    target.label(),
                    item.status
                )),
            ),
        };
        if let Some(w) = status_warning {
            out.warnings.push(w);
        }

        let baseline_blake3 = opt_hash(
            item.baseline_blake3
                .as_deref()
                .or_else(|| item.diff.as_ref().and_then(|d| d.baseline_blake3.as_deref())),
        )?;
        let current_blake3 = opt_hash(
            item.current_blake3
                .as_deref()
                .or_else(|| item.diff.as_ref().and_then(|d| d.current_blake3.as_deref())),
        )?;
        let changed = item.diff.as_ref().map(|d| {
            let mut regions: Vec<(RegionBox, u64)> = d
                .regions
                .iter()
                .map(|r| {
                    (
                        RegionBox {
                            x: r.x,
                            y: r.y,
                            w: r.w,
                            h: r.h,
                        },
                        r.pixels,
                    )
                })
                .collect();
            let largest = regions.iter().max_by_key(|(_, p)| *p).map(|(b, _)| *b);
            let region_count = u32::try_from(regions.len()).unwrap_or(u32::MAX);
            regions.truncate(MAX_REGIONS_PER_RESULT);
            ChangedRegionSummary {
                region_count,
                changed_pixels: d.diff_pixels,
                changed_percentage: d.diff_percentage,
                largest,
                regions: regions.into_iter().map(|(b, _)| b).collect(),
            }
        });

        out.warnings
            .extend(item.warnings.iter().map(|w| format!("{}: {w}", target.label())));

        if let Some(audit) = &item.a11y {
            for v in &audit.violations {
                match map_pq_violation(v, &name)? {
                    PqMapped::A11y(f) => out.a11y.push(*f),
                    PqMapped::Security(f) => out.security.push(*f),
                    PqMapped::Skipped => skipped_rules += 1,
                }
            }
        }

        out.visual.push(VisualCheckResult {
            target: target.clone(),
            status,
            baseline_blake3,
            current_blake3,
            baseline_branch: item
                .baseline_branch
                .as_deref()
                .map(|b| b.parse::<BranchName>())
                .transpose()
                .map_err(|e| malformed(PQ, e.to_string()))?,
            current_size: item
                .diff
                .as_ref()
                .and_then(|d| d.current_size)
                .map(|(width, height)| ImageSize { width, height }),
            changed,
            baseline_image: file_ref(&item.files.baseline, opts.manifest.as_ref()),
            current_image: file_ref(&item.files.current, opts.manifest.as_ref()),
            diff_image: file_ref(&item.files.diff, opts.manifest.as_ref()),
            error: item.error,
        });
        out.targets.push(target);
    }
    if skipped_rules > 0 {
        out.warnings.push(format!(
            "{skipped_rules} webfold-qa invariant violation(s) with rule ids that are neither WCAG-* nor SEC-* were not mapped"
        ));
    }
    Ok(out)
}

enum PqMapped {
    A11y(Box<A11yFinding>),
    Security(Box<SecurityFinding>),
    Skipped,
}

fn map_pq_violation(v: &PqViolation, target: &TargetName) -> Result<PqMapped, IngestError> {
    let rule = RuleId::parse(&v.rule).map_err(|e| malformed(PQ, e.to_string()))?;
    if let Some(rest) = v.rule.strip_prefix("WCAG-") {
        let sc_text: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let sc_text = sc_text.trim_end_matches('.');
        let sc = SuccessCriterion::parse(sc_text).map_err(|e| malformed(PQ, e.to_string()))?;
        let severity = match v.severity.as_str() {
            "Critical" => A11ySeverity::Critical,
            "Warning" => A11ySeverity::Moderate,
            "Info" => A11ySeverity::Minor,
            other => return Err(malformed(PQ, format!("unknown violation severity `{other}`"))),
        };
        // Rules webfold-qa labels as heuristics are advisory (they need a human).
        let confidence = if v.rule.ends_with("-MISMATCH") || severity == A11ySeverity::Minor {
            A11yConfidence::Advisory
        } else {
            A11yConfidence::Deterministic
        };
        Ok(PqMapped::A11y(Box::new(A11yFinding {
            rule,
            level: wcag_level(sc.as_str()).unwrap_or(A11yLevel::A),
            sc,
            severity,
            confidence,
            selector: v.selector.clone(),
            message: v.description.clone(),
            evidence: v.snippet.clone(),
            target: Some(target.clone()),
            suppression: None,
        })))
    } else if v.rule.starts_with("SEC-") {
        let severity = match v.severity.as_str() {
            "Critical" => SecuritySeverity::High,
            "Warning" => SecuritySeverity::Medium,
            "Info" => SecuritySeverity::Info,
            other => return Err(malformed(PQ, format!("unknown violation severity `{other}`"))),
        };
        Ok(PqMapped::Security(Box::new(SecurityFinding {
            rule,
            severity: Some(severity),
            advisory: false,
            title: Some(v.description.clone()),
            location: v
                .selector
                .clone()
                .map_or_else(|| target.to_string(), |s| format!("{target} {s}")),
            source: Some("html".to_owned()),
            evidence: v.snippet.clone(),
            cwe: None,
            reference: None,
            suppression: None,
        })))
    } else {
        Ok(PqMapped::Skipped)
    }
}

/// WCAG 2.2 conformance level of a success criterion, `None` for an SC that
/// does not exist in 2.2.
pub fn wcag_level(sc: &str) -> Option<A11yLevel> {
    const A: &[&str] = &[
        "1.1.1", "1.2.1", "1.2.2", "1.2.3", "1.3.1", "1.3.2", "1.3.3", "1.4.1", "1.4.2", "2.1.1", "2.1.2",
        "2.1.4", "2.2.1", "2.2.2", "2.3.1", "2.4.1", "2.4.2", "2.4.3", "2.4.4", "2.5.1", "2.5.2", "2.5.3",
        "2.5.4", "3.1.1", "3.2.1", "3.2.2", "3.2.6", "3.3.1", "3.3.2", "3.3.7", "4.1.1", "4.1.2",
    ];
    const AA: &[&str] = &[
        "1.2.4", "1.2.5", "1.3.4", "1.3.5", "1.4.3", "1.4.4", "1.4.5", "1.4.10", "1.4.11", "1.4.12",
        "1.4.13", "2.4.5", "2.4.6", "2.4.7", "2.4.11", "2.5.7", "2.5.8", "3.1.2", "3.2.3", "3.2.4", "3.3.3",
        "3.3.4", "3.3.8", "4.1.3",
    ];
    const AAA: &[&str] = &[
        "1.2.6", "1.2.7", "1.2.8", "1.2.9", "1.3.6", "1.4.6", "1.4.7", "1.4.8", "1.4.9", "2.1.3", "2.2.3",
        "2.2.4", "2.2.5", "2.2.6", "2.3.2", "2.3.3", "2.4.8", "2.4.9", "2.4.10", "2.4.12", "2.4.13", "2.5.5",
        "2.5.6", "3.1.3", "3.1.4", "3.1.5", "3.1.6", "3.2.5", "3.3.5", "3.3.6", "3.3.9",
    ];
    if A.contains(&sc) {
        Some(A11yLevel::A)
    } else if AA.contains(&sc) {
        Some(A11yLevel::AA)
    } else if AAA.contains(&sc) {
        Some(A11yLevel::AAA)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// sangsec-scan --web (JSON)
// ---------------------------------------------------------------------------

const SS: &str = "sangsec-scan";

#[derive(Deserialize)]
struct SsReport {
    schema: String,
    #[serde(default)]
    tool: Option<SsTool>,
    #[serde(default)]
    findings: Vec<SsFinding>,
    #[serde(default)]
    suppressed: Vec<Value>,
    #[serde(default)]
    warnings: Vec<String>,
}

#[derive(Deserialize)]
struct SsTool {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct SsFinding {
    rule: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    advisory: bool,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    evidence: Option<String>,
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    cwe: Option<String>,
}

fn parse_security_severity(s: &str) -> Result<SecuritySeverity, IngestError> {
    SecuritySeverity::parse(s).ok_or_else(|| malformed(SS, format!("unknown severity `{s}`")))
}

fn parse_sangsec_json(value: Value, opts: &IngestOptions) -> Result<QaRunReport, IngestError> {
    let report: SsReport = serde_json::from_value(value)?;
    let major = report
        .schema
        .strip_prefix("sangsec.web.report/")
        .ok_or_else(|| malformed(SS, format!("unexpected schema id `{}`", report.schema)))?;
    SchemaVersion::from_json(&Value::String(major.to_owned()))?.ensure_supported()?;

    let tool = report.tool.unwrap_or(SsTool {
        name: None,
        version: None,
    });
    let mut out = QaRunReport {
        schema_version: SchemaVersion::CURRENT,
        producer: tool.name.unwrap_or_else(|| SS.to_owned()),
        producer_version: tool
            .version
            .or_else(|| opts.producer_version.clone())
            .unwrap_or_else(|| "unknown".to_owned()),
        generated_at: None,
        branch: None,
        targets: Vec::new(),
        visual: Vec::new(),
        a11y: Vec::new(),
        security: Vec::new(),
        report_url: None,
        warnings: report.warnings,
    };
    for f in report.findings {
        let severity = f.severity.as_deref().map(parse_security_severity).transpose()?;
        out.security.push(SecurityFinding {
            rule: RuleId::parse(&f.rule).map_err(|e| malformed(SS, e.to_string()))?,
            severity,
            advisory: f.advisory,
            title: f.title,
            location: f.url.or(f.file).unwrap_or_else(|| "unknown".to_owned()),
            source: f.source,
            evidence: f.evidence,
            cwe: f.cwe,
            reference: f.reference,
            suppression: None,
        });
    }
    if !report.suppressed.is_empty() {
        out.warnings.push(format!(
            "{} finding(s) were suppressed by the producer's own baseline file and are not evaluated here",
            report.suppressed.len()
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0
// ---------------------------------------------------------------------------

const SARIF: &str = "sarif";

fn parse_sarif(value: Value, opts: &IngestOptions) -> Result<QaRunReport, IngestError> {
    match value.get("version").and_then(Value::as_str) {
        Some("2.1.0") => {}
        Some(other) => {
            let major = other
                .split('.')
                .next()
                .and_then(|m| m.parse::<u32>().ok())
                .unwrap_or(0);
            return Err(QaSchemaError::UnsupportedMajor {
                found: major,
                supported: 2,
            }
            .into());
        }
        None => return Err(malformed(SARIF, "missing `version`")),
    }
    let runs = value
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed(SARIF, "missing `runs`"))?;
    let mut out = QaRunReport {
        schema_version: SchemaVersion::CURRENT,
        producer: SARIF.to_owned(),
        producer_version: opts
            .producer_version
            .clone()
            .unwrap_or_else(|| "unknown".to_owned()),
        generated_at: None,
        branch: None,
        targets: Vec::new(),
        visual: Vec::new(),
        a11y: Vec::new(),
        security: Vec::new(),
        report_url: None,
        warnings: Vec::new(),
    };
    let mut suppressed = 0usize;
    for (run_idx, run) in runs.iter().enumerate() {
        let driver = run.pointer("/tool/driver");
        if run_idx == 0 {
            if let Some(name) = driver.and_then(|d| d.get("name")).and_then(Value::as_str) {
                out.producer = name.to_owned();
            }
            if let Some(ver) = driver.and_then(|d| d.get("version")).and_then(Value::as_str) {
                out.producer_version = ver.to_owned();
            }
        }
        let rules = driver
            .and_then(|d| d.get("rules"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let results = run
            .get("results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for r in results {
            if r.get("suppressions")
                .and_then(Value::as_array)
                .is_some_and(|s| !s.is_empty())
            {
                suppressed += 1;
                continue;
            }
            let rule_id = r
                .get("ruleId")
                .and_then(Value::as_str)
                .ok_or_else(|| malformed(SARIF, "result without `ruleId`"))?;
            let rule_def = r
                .get("ruleIndex")
                .and_then(Value::as_u64)
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| rules.get(i))
                .filter(|d| d.get("id").and_then(Value::as_str) == Some(rule_id))
                .or_else(|| {
                    rules
                        .iter()
                        .find(|d| d.get("id").and_then(Value::as_str) == Some(rule_id))
                });
            let props = r.get("properties");
            let prop_str = |k: &str| {
                props
                    .and_then(|p| p.get(k))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            };
            let severity = match prop_str("severity").as_deref() {
                Some("unrated") => None,
                Some(s) => Some(parse_security_severity(s)?),
                None => Some(
                    match r.get("level").and_then(Value::as_str).unwrap_or("warning") {
                        "error" => SecuritySeverity::High,
                        "warning" => SecuritySeverity::Medium,
                        "note" => SecuritySeverity::Low,
                        "none" => SecuritySeverity::Info,
                        other => return Err(malformed(SARIF, format!("unknown level `{other}`"))),
                    },
                ),
            };
            let location = prop_str("url")
                .or_else(|| {
                    r.pointer("/locations/0/logicalLocations/0/name")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .or_else(|| {
                    r.pointer("/locations/0/physicalLocation/artifactLocation/uri")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "unknown".to_owned());
            out.security.push(SecurityFinding {
                rule: RuleId::parse(rule_id).map_err(|e| malformed(SARIF, e.to_string()))?,
                severity,
                advisory: props
                    .and_then(|p| p.get("advisory"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                title: rule_def
                    .and_then(|d| d.pointer("/shortDescription/text"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                location,
                source: prop_str("source"),
                evidence: prop_str("evidence").or_else(|| {
                    r.pointer("/message/text")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                }),
                cwe: None,
                reference: rule_def
                    .and_then(|d| d.get("helpUri"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                suppression: None,
            });
        }
    }
    if suppressed > 0 {
        out.warnings.push(format!(
            "{suppressed} SARIF result(s) carry producer-side suppressions and are not evaluated here"
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// webfold A11yFinding::summary_line
// ---------------------------------------------------------------------------

const WF: &str = "webfold-a11y";

fn parse_webfold_lines(bytes: &[u8], opts: &IngestOptions) -> Result<QaRunReport, IngestError> {
    let text = std::str::from_utf8(bytes).map_err(|_| IngestError::NotUtf8)?;
    let mut out = QaRunReport {
        schema_version: SchemaVersion::CURRENT,
        producer: "webfold".to_owned(),
        producer_version: opts
            .producer_version
            .clone()
            .unwrap_or_else(|| "unknown".to_owned()),
        generated_at: None,
        branch: None,
        targets: Vec::new(),
        visual: Vec::new(),
        a11y: Vec::new(),
        security: Vec::new(),
        report_url: None,
        warnings: Vec::new(),
    };
    for (n, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        // sc|rule|level|severity|confidence|selector|message  (message may contain '|')
        let parts: Vec<&str> = line.splitn(7, '|').collect();
        let [sc, rule, level, severity, confidence, selector, message] = parts[..] else {
            return Err(malformed(
                WF,
                format!("line {}: expected 7 `|`-separated fields", n + 1),
            ));
        };
        let sc = SuccessCriterion::parse(sc).map_err(|e| malformed(WF, format!("line {}: {e}", n + 1)))?;
        out.a11y.push(A11yFinding {
            rule: RuleId::parse(rule).map_err(|e| malformed(WF, format!("line {}: {e}", n + 1)))?,
            sc,
            level: A11yLevel::parse(level)
                .ok_or_else(|| malformed(WF, format!("line {}: unknown level `{level}`", n + 1)))?,
            severity: A11ySeverity::parse(severity)
                .ok_or_else(|| malformed(WF, format!("line {}: unknown severity `{severity}`", n + 1)))?,
            confidence: match confidence {
                "deterministic" => A11yConfidence::Deterministic,
                "advisory" => A11yConfidence::Advisory,
                other => {
                    return Err(malformed(
                        WF,
                        format!("line {}: unknown confidence `{other}`", n + 1),
                    ))
                }
            },
            selector: (!selector.is_empty()).then(|| selector.to_owned()),
            message: message.to_owned(),
            evidence: None,
            target: None,
            suppression: None,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn h(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn pq_report() -> Value {
        json!({
            "version": 1,
            "started_at": "2026-10-09T10:00:00Z",
            "duration_ms": 1234,
            "branch": "feat/redesign",
            "backend": "webfold",
            "on_missing_baseline": "fail",
            "summary": {"total": 3, "passed": 1, "failed": 1, "new": 1, "accepted": 0, "errors": 0},
            "unknown_future_field": [1, 2, 3],
            "items": [
                {
                    "id": "aaaa", "name": "home",
                    "viewport": {"name": "desktop", "width": 1280, "height": 720},
                    "theme": "dark", "locale": "en-US", "url": "http://127.0.0.1/",
                    "status": "failed", "error": null,
                    "diff": {
                        "total_pixels": 921600, "diff_pixels": 1500, "diff_percentage": 0.16,
                        "antialiasing_pixels_ignored": 0, "passed": false, "duration_micros": 5,
                        "baseline_blake3": h('a'), "current_blake3": h('b'),
                        "regions": [
                            {"x": 1, "y": 2, "w": 10, "h": 10, "pixels": 100},
                            {"x": 50, "y": 60, "w": 40, "h": 30, "pixels": 1400}
                        ],
                        "baseline_size": [1280, 720], "current_size": [1280, 720], "canvas_size": [1280, 720]
                    },
                    "baseline_blake3": h('a'), "current_blake3": h('b'),
                    "baseline_branch": "main",
                    "files": {"baseline": "shots/home.base.png", "current": "shots/home.png", "diff": "shots/home.diff.png"},
                    "steps": [], "console": [], "network": [], "warnings": ["slow font load"],
                    "backend": "webfold", "capture_ms": 12,
                    "a11y": {"total_checks": 8, "passed_checks": 5, "duration_micros": 3, "score": 0.5,
                        "violations": [
                            {"rule": "WCAG-1.1.1", "severity": "Critical", "description": "Image missing 'alt' text attribute", "snippet": "<img src=x>", "selector": "img"},
                            {"rule": "WCAG-2.4.6", "severity": "Warning", "description": "Empty heading", "snippet": null, "selector": "h2"},
                            {"rule": "SEC-REVERSE-TABNABBING", "severity": "Warning", "description": "target=_blank without rel", "snippet": "<a>", "selector": "a"},
                            {"rule": "API-CONTRACT-1", "severity": "Info", "description": "other", "snippet": null, "selector": null}
                        ]}
                },
                {
                    "id": "bbbb", "name": "pricing",
                    "viewport": {"name": "mobile", "width": 390, "height": 844},
                    "theme": "light", "locale": "en-US", "url": "u",
                    "status": "new", "error": null, "diff": null,
                    "baseline_blake3": null, "current_blake3": h('c'), "baseline_branch": null,
                    "files": {"baseline": null, "current": "shots/pricing.png", "diff": null},
                    "a11y": null, "warnings": []
                },
                {
                    "id": "cccc", "name": "about",
                    "viewport": {"name": "mobile", "width": 390, "height": 844},
                    "theme": "light", "locale": "en-US", "url": "u",
                    "status": "passed", "error": null, "diff": null,
                    "baseline_blake3": h('d'), "current_blake3": h('d'),
                    "baseline_branch": "main", "files": {}, "a11y": null
                }
            ]
        })
    }

    #[test]
    fn webfold_qa_report_is_normalised() {
        let bytes = serde_json::to_vec(&pq_report()).unwrap();
        let report = parse_report(&bytes, ReportFormat::Auto, &IngestOptions::default()).unwrap();
        assert_eq!(report.producer, "webfold-qa");
        assert_eq!(report.producer_version, "unknown");
        assert_eq!(report.branch.as_ref().unwrap().as_str(), "feat/redesign");
        assert_eq!(report.visual.len(), 3);
        assert_eq!(report.targets.len(), 3);

        let home = &report.visual[0];
        assert_eq!(home.status, VisualStatus::Changed);
        assert_eq!(home.target.theme, "dark");
        assert_eq!(home.baseline_blake3.as_ref().unwrap().as_str(), h('a'));
        let c = home.changed.as_ref().unwrap();
        assert_eq!(c.region_count, 2);
        assert_eq!(c.changed_pixels, 1500);
        assert_eq!(
            c.largest,
            Some(RegionBox {
                x: 50,
                y: 60,
                w: 40,
                h: 30
            })
        );
        assert_eq!(home.diff_image.as_ref().unwrap().path, "shots/home.diff.png");
        assert_eq!(
            home.current_size,
            Some(ImageSize {
                width: 1280,
                height: 720
            })
        );

        assert_eq!(report.visual[1].status, VisualStatus::New);
        assert!(report.visual[1].baseline_blake3.is_none());

        // a11y: two WCAG violations mapped, SEC mapped to security, API-* skipped with a warning.
        assert_eq!(report.a11y.len(), 2);
        let alt = &report.a11y[0];
        assert_eq!(alt.sc.as_str(), "1.1.1");
        assert_eq!(alt.level, A11yLevel::A);
        assert_eq!(alt.severity, A11ySeverity::Critical);
        assert_eq!(alt.target.as_ref().unwrap().as_str(), "home");
        assert_eq!(report.a11y[1].sc.as_str(), "2.4.6");
        assert_eq!(report.a11y[1].level, A11yLevel::AA);
        assert_eq!(report.a11y[1].severity, A11ySeverity::Moderate);
        assert_eq!(report.security.len(), 1);
        assert_eq!(report.security[0].severity, Some(SecuritySeverity::Medium));
        assert!(report.warnings.iter().any(|w| w.contains("not mapped")));
        assert!(report.warnings.iter().any(|w| w.contains("slow font load")));
    }

    #[test]
    fn webfold_qa_suffix_rules_resolve_to_the_base_success_criterion() {
        let mut r = pq_report();
        r["items"][0]["a11y"]["violations"] = json!([
            {"rule": "WCAG-4.1.2-ACC-NAME", "severity": "Critical", "description": "d", "snippet": null, "selector": "button"},
            {"rule": "WCAG-1.4.3-LARGE", "severity": "Critical", "description": "d", "snippet": null, "selector": "h1"},
            {"rule": "WCAG-3.1.1-MISMATCH", "severity": "Warning", "description": "d", "snippet": null, "selector": "html"}
        ]);
        let report = parse_report(
            &serde_json::to_vec(&r).unwrap(),
            ReportFormat::WebfoldQa,
            &IngestOptions::default(),
        )
        .unwrap();
        let scs: Vec<&str> = report.a11y.iter().map(|f| f.sc.as_str()).collect();
        assert_eq!(scs, ["4.1.2", "1.4.3", "3.1.1"]);
        assert_eq!(report.a11y[2].confidence, A11yConfidence::Advisory);
        assert_eq!(report.a11y[0].confidence, A11yConfidence::Deterministic);
    }

    #[test]
    fn webfold_qa_unknown_major_is_rejected() {
        let mut r = pq_report();
        r["version"] = json!(2);
        let err = parse_report(
            &serde_json::to_vec(&r).unwrap(),
            ReportFormat::Auto,
            &IngestOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            IngestError::Schema(QaSchemaError::UnsupportedMajor { found: 2, .. })
        ));
    }

    #[test]
    fn webfold_qa_unknown_status_fails_closed_to_error() {
        let mut r = pq_report();
        r["items"][2]["status"] = json!("quantum");
        let report = parse_report(
            &serde_json::to_vec(&r).unwrap(),
            ReportFormat::Auto,
            &IngestOptions::default(),
        )
        .unwrap();
        assert_eq!(report.visual[2].status, VisualStatus::Error);
        assert!(report.warnings.iter().any(|w| w.contains("quantum")));
    }

    #[test]
    fn webfold_qa_bad_hash_is_a_typed_error() {
        let mut r = pq_report();
        r["items"][1]["current_blake3"] = json!("not-a-hash");
        let err = parse_report(
            &serde_json::to_vec(&r).unwrap(),
            ReportFormat::Auto,
            &IngestOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, IngestError::Malformed { .. }));
    }

    #[test]
    fn manifest_hashes_are_attached_to_file_refs() {
        let manifest = json!({
            "version": 1, "root_blake3": h('9'),
            "entries": [
                {"path": "shots/home.diff.png", "bytes": 10, "blake3": h('e')},
                {"path": "report.json", "bytes": 10, "blake3": h('f')}
            ]
        });
        let index = ManifestIndex::parse(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert_eq!(index.len(), 2);
        let opts = IngestOptions {
            manifest: Some(index),
            producer_version: Some("0.4.1".into()),
            branch: Some(BranchName::new("override")),
            report_url: Some("https://ci.example/run/1/report.html".into()),
        };
        let report = parse_report(
            &serde_json::to_vec(&pq_report()).unwrap(),
            ReportFormat::Auto,
            &opts,
        )
        .unwrap();
        assert_eq!(report.producer_version, "0.4.1");
        assert_eq!(report.branch.as_ref().unwrap().as_str(), "override");
        assert_eq!(
            report.report_url.as_deref(),
            Some("https://ci.example/run/1/report.html")
        );
        let diff = report.visual[0].diff_image.as_ref().unwrap();
        assert_eq!(diff.blake3.as_ref().unwrap().as_str(), h('e'));
        assert!(report.visual[0].current_image.as_ref().unwrap().blake3.is_none());
    }

    #[test]
    fn manifest_unknown_major_is_rejected() {
        let m = json!({"version": 9, "entries": []});
        assert!(matches!(
            ManifestIndex::parse(&serde_json::to_vec(&m).unwrap()),
            Err(IngestError::Schema(QaSchemaError::UnsupportedMajor {
                found: 9,
                ..
            }))
        ));
    }

    fn sangsec_json() -> Value {
        json!({
            "schema": "sangsec.web.report/1",
            "tool": {"name": "sangsec-scan", "version": "0.3.0"},
            "summary": {"inputs": 1, "records": 4, "skipped": 0, "truncated_bodies": 0, "findings": 3,
                        "suppressed": 1, "gating": 2, "fail_on": "high", "by_severity": {}},
            "findings": [
                {"rule": "SS-WEB-HDR-001", "severity": "high", "advisory": false, "title": "Missing CSP",
                 "url": "https://app.example.test/", "source": "response-header", "file": "site.har",
                 "evidence": "no content-security-policy", "reference": "https://owasp.org/x", "cwe": "CWE-693"},
                {"rule": "SS-WEB-CK-003", "severity": "low", "advisory": true, "title": "Cookie without SameSite",
                 "url": "https://app.example.test/login", "source": "set-cookie", "file": "site.har",
                 "evidence": "sid", "reference": null, "cwe": null},
                {"rule": "CUSTOM-1", "severity": null, "advisory": false, "title": null,
                 "url": "https://app.example.test/x", "source": "body", "file": "site.har",
                 "evidence": "needle", "reference": null, "cwe": null}
            ],
            "suppressed": [{"rule": "SS-WEB-HDR-012", "suppression": {"reason": "r", "expires": "2027-03-31"}}],
            "warnings": ["1 body truncated"]
        })
    }

    #[test]
    fn sangsec_json_is_normalised() {
        let report = parse_report(
            &serde_json::to_vec(&sangsec_json()).unwrap(),
            ReportFormat::Auto,
            &IngestOptions::default(),
        )
        .unwrap();
        assert_eq!(report.producer, "sangsec-scan");
        assert_eq!(report.producer_version, "0.3.0");
        assert_eq!(report.security.len(), 3);
        let csp = &report.security[0];
        assert_eq!(csp.severity, Some(SecuritySeverity::High));
        assert_eq!(csp.location, "https://app.example.test/");
        assert_eq!(csp.cwe.as_deref(), Some("CWE-693"));
        assert!(report.security[1].advisory);
        assert_eq!(report.security[2].severity, None);
        assert!(report.warnings.iter().any(|w| w.contains("1 body truncated")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("suppressed by the producer")));
    }

    #[test]
    fn sangsec_unknown_major_and_bad_severity() {
        let mut r = sangsec_json();
        r["schema"] = json!("sangsec.web.report/2");
        assert!(matches!(
            parse_report(
                &serde_json::to_vec(&r).unwrap(),
                ReportFormat::Auto,
                &IngestOptions::default()
            ),
            Err(IngestError::Schema(QaSchemaError::UnsupportedMajor {
                found: 2,
                ..
            }))
        ));
        let mut r = sangsec_json();
        r["findings"][0]["severity"] = json!("apocalyptic");
        assert!(matches!(
            parse_report(
                &serde_json::to_vec(&r).unwrap(),
                ReportFormat::Auto,
                &IngestOptions::default()
            ),
            Err(IngestError::Malformed { .. })
        ));
    }

    fn sarif() -> Value {
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "sangsec-scan", "version": "0.3.0", "rules": [
                    {"id": "SS-WEB-HDR-001", "shortDescription": {"text": "Missing CSP"}, "helpUri": "https://owasp.org/x"}
                ]}},
                "results": [
                    {"ruleId": "SS-WEB-HDR-001", "ruleIndex": 0, "level": "error",
                     "message": {"text": "Missing CSP: no content-security-policy"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "site.har"}, "region": {"startLine": 1}},
                                    "logicalLocations": [{"name": "https://app.example.test/", "kind": "resource"}]}],
                     "properties": {"url": "https://app.example.test/", "source": "response-header",
                                    "evidence": "no content-security-policy", "severity": "high", "advisory": false}},
                    {"ruleId": "GEN-1", "level": "note", "message": {"text": "generic"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.js"}}}]},
                    {"ruleId": "SS-WEB-HDR-012", "level": "warning", "message": {"text": "x"},
                     "suppressions": [{"kind": "external", "status": "accepted"}]}
                ]
            }]
        })
    }

    #[test]
    fn sarif_is_normalised_and_producer_suppressions_are_dropped() {
        let report = parse_report(
            &serde_json::to_vec(&sarif()).unwrap(),
            ReportFormat::Auto,
            &IngestOptions::default(),
        )
        .unwrap();
        assert_eq!(report.producer, "sangsec-scan");
        assert_eq!(report.security.len(), 2);
        assert_eq!(report.security[0].severity, Some(SecuritySeverity::High));
        assert_eq!(report.security[0].title.as_deref(), Some("Missing CSP"));
        assert_eq!(report.security[0].location, "https://app.example.test/");
        assert_eq!(report.security[1].severity, Some(SecuritySeverity::Low));
        assert_eq!(report.security[1].location, "src/a.js");
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("producer-side suppressions")));
    }

    #[test]
    fn sarif_other_major_is_rejected() {
        let mut s = sarif();
        s["version"] = json!("3.0.0");
        assert!(matches!(
            parse_report(
                &serde_json::to_vec(&s).unwrap(),
                ReportFormat::Sarif,
                &IngestOptions::default()
            ),
            Err(IngestError::Schema(QaSchemaError::UnsupportedMajor {
                found: 3,
                supported: 2
            }))
        ));
    }

    #[test]
    fn webfold_summary_lines_are_parsed() {
        let text = "# audit of home\n1.4.3|contrast-minimum|AA|serious|deterministic|html > body > p.lead|ratio 2.1 < 4.5 | measured\n\
                    2.4.7|focus-visible|AA|moderate|advisory||no focus style\n";
        let report = parse_report(
            text.as_bytes(),
            ReportFormat::WebfoldA11yLines,
            &IngestOptions::default(),
        )
        .unwrap();
        assert_eq!(report.a11y.len(), 2);
        assert_eq!(report.a11y[0].selector.as_deref(), Some("html > body > p.lead"));
        assert_eq!(report.a11y[0].message, "ratio 2.1 < 4.5 | measured");
        assert_eq!(report.a11y[1].confidence, A11yConfidence::Advisory);
        assert!(report.a11y[1].selector.is_none());
        assert!(parse_report(
            b"1.4.3|only|three",
            ReportFormat::WebfoldA11yLines,
            &IngestOptions::default()
        )
        .is_err());
    }

    #[test]
    fn native_envelope_round_trip_with_unknown_fields() {
        let doc = json!({
            "schema": "caretaker.qa-report", "schema_version": "1.7", "producer": "ci-wrapper",
            "producer_version": "2", "future": {"a": 1},
            "a11y": [{"rule": "r1", "sc": "1.4.3", "level": "AA", "severity": "serious",
                      "selector": "p", "message": "m", "extra_key": 1}]
        });
        let report = parse_report(
            &serde_json::to_vec(&doc).unwrap(),
            ReportFormat::Auto,
            &IngestOptions::default(),
        )
        .unwrap();
        assert_eq!(report.schema_version, SchemaVersion::new(1, 7));
        assert_eq!(report.a11y[0].confidence, A11yConfidence::Deterministic);
        let mut v2 = doc;
        v2["schema_version"] = json!("2.0");
        assert!(matches!(
            parse_report(
                &serde_json::to_vec(&v2).unwrap(),
                ReportFormat::Auto,
                &IngestOptions::default()
            ),
            Err(IngestError::Schema(QaSchemaError::UnsupportedMajor {
                found: 2,
                ..
            }))
        ));
    }

    #[test]
    fn garbage_and_oversize_are_rejected() {
        assert!(matches!(
            parse_report(b"{not json", ReportFormat::Auto, &IngestOptions::default()),
            Err(IngestError::Json(_))
        ));
        assert!(matches!(
            parse_report(b"{\"hello\": 1}", ReportFormat::Auto, &IngestOptions::default()),
            Err(IngestError::UnknownFormat)
        ));
        let big = vec![b' '; MAX_REPORT_BYTES + 1];
        assert!(matches!(
            parse_report(&big, ReportFormat::Auto, &IngestOptions::default()),
            Err(IngestError::TooLarge { .. })
        ));
    }

    #[test]
    fn wcag_level_table_matches_wcag_22() {
        assert_eq!(wcag_level("1.1.1"), Some(A11yLevel::A));
        assert_eq!(wcag_level("1.4.3"), Some(A11yLevel::AA));
        assert_eq!(wcag_level("2.4.13"), Some(A11yLevel::AAA));
        assert_eq!(wcag_level("2.5.8"), Some(A11yLevel::AA));
        assert_eq!(wcag_level("9.9.9"), None);
        // 32 A + 24 AA + 31 AAA = 87 success criteria in WCAG 2.2 (incl. obsolete 4.1.1).
        let all: usize = [A11yLevel::A, A11yLevel::AA, A11yLevel::AAA]
            .iter()
            .map(|lvl| {
                (1..=4u32)
                    .flat_map(|p| {
                        (1..=13u32).flat_map(move |g| (1..=13u32).map(move |s| format!("{p}.{g}.{s}")))
                    })
                    .filter(|sc| wcag_level(sc) == Some(*lvl))
                    .count()
            })
            .sum();
        assert_eq!(all, 87);
    }
}
