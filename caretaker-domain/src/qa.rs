//! QA check shapes: visual regression, accessibility (WCAG) audits and
//! passive web-security scans.
//!
//! `caretaker` does **not** link the tools that produce these results
//! (`webfold-qa`, `webfold`, `sangsec-scan --web`). It consumes their
//! versioned JSON output. This module declares, once and for every other
//! crate, the schema-versioned shapes that output is normalised into and the
//! shapes that are persisted (`migrations/20260101000002_qa_checks.sql`).
//!
//! Design rules:
//!
//! * Every identifier is typed (`QaRunId`, `BaselineId`, `SnapshotId`, ...).
//! * Baseline acceptance is **human-only**. `BaselineRecord::decided_by` is a
//!   [`HumanId`](crate::identifier::HumanId), never a service principal, so a
//!   non-human decision is unrepresentable. Agents can only *propose*
//!   (`BaselineStatus::Proposed`, recorded with the proposing principal).
//! * Parsing tolerates unknown fields (producers add fields in minor
//!   versions) but rejects an unknown schema **major** version with a typed
//!   error ([`QaSchemaError::UnsupportedMajor`]).
//! * Status enums map onto the forge `NativeStatus` publish path through
//!   [`QaVerdict::native_state`], which only returns states every adapter
//!   (GitHub, GitLab, Gitea/Forgejo) understands.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::authorize::Principal;
use crate::digest::Digest;
use crate::identifier::{
    BaselineId, BranchName, ChangeId, GitSha, HumanId, QaRunId, RepositoryId, SnapshotId,
};

/// The report schema major version this build understands.
pub const QA_REPORT_SCHEMA_MAJOR: u32 = 1;
/// The report schema minor version this build emits.
pub const QA_REPORT_SCHEMA_MINOR: u32 = 0;

/// Upper bounds applied when a report is normalised, so one hostile or buggy
/// producer cannot grow a run without limit.
pub const MAX_TARGETS_PER_REPORT: usize = 10_000;
pub const MAX_FINDINGS_PER_REPORT: usize = 50_000;
/// Number of changed regions kept per visual result (the count is exact).
pub const MAX_REGIONS_PER_RESULT: usize = 16;

/// Errors from validating QA shapes.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QaSchemaError {
    #[error("unsupported QA report schema major version {found} (this build understands {supported})")]
    UnsupportedMajor { found: u32, supported: u32 },

    #[error("invalid schema version `{0}` (expected `<major>.<minor>`)")]
    InvalidVersion(String),

    #[error("invalid {what}: {value}")]
    Invalid { what: &'static str, value: String },

    #[error("report exceeds the limit of {limit} {what}")]
    TooMany { what: &'static str, limit: usize },
}

// ---------------------------------------------------------------------------
// Schema version
// ---------------------------------------------------------------------------

/// `<major>.<minor>` schema version. Serialised as a string (`"1.0"`); a bare
/// integer (`1`, as `webfold-qa` writes in `report.json`) is read as `major.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaVersion {
    pub major: u32,
    pub minor: u32,
}

impl SchemaVersion {
    pub const CURRENT: SchemaVersion = SchemaVersion {
        major: QA_REPORT_SCHEMA_MAJOR,
        minor: QA_REPORT_SCHEMA_MINOR,
    };

    pub fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// Reject any major version other than [`QA_REPORT_SCHEMA_MAJOR`].
    pub fn ensure_supported(self) -> Result<(), QaSchemaError> {
        if self.major == QA_REPORT_SCHEMA_MAJOR {
            Ok(())
        } else {
            Err(QaSchemaError::UnsupportedMajor {
                found: self.major,
                supported: QA_REPORT_SCHEMA_MAJOR,
            })
        }
    }

    /// Read a version from a JSON value (`"1.2"`, `"1"` or `1`).
    pub fn from_json(value: &serde_json::Value) -> Result<Self, QaSchemaError> {
        match value {
            serde_json::Value::String(s) => s.parse(),
            serde_json::Value::Number(n) => n
                .as_u64()
                .and_then(|m| u32::try_from(m).ok())
                .map(|major| Self { major, minor: 0 })
                .ok_or_else(|| QaSchemaError::InvalidVersion(n.to_string())),
            other => Err(QaSchemaError::InvalidVersion(other.to_string())),
        }
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for SchemaVersion {
    type Err = QaSchemaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || QaSchemaError::InvalidVersion(s.to_owned());
        let (major, minor) = match s.split_once('.') {
            Some((a, b)) => (a, b),
            None => (s, "0"),
        };
        Ok(Self {
            major: major.parse().map_err(|_| bad())?,
            minor: minor.parse().map_err(|_| bad())?,
        })
    }
}

impl Serialize for SchemaVersion {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(de)?;
        Self::from_json(&value).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Small validated newtypes
// ---------------------------------------------------------------------------

/// A BLAKE3 content address: 64 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Blake3Hash(String);

impl Blake3Hash {
    pub fn parse(s: &str) -> Result<Self, QaSchemaError> {
        if s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(s.to_owned()))
        } else {
            Err(QaSchemaError::Invalid {
                what: "BLAKE3 hash",
                value: s.chars().take(80).collect(),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Blake3Hash {
    type Err = QaSchemaError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Blake3Hash {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Blake3Hash {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

macro_rules! label_newtype {
    ($(#[$meta:meta])* $name:ident, $what:literal, $max:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            pub fn parse(s: &str) -> Result<Self, QaSchemaError> {
                let ok = !s.trim().is_empty()
                    && s.chars().count() <= $max
                    && !s.chars().any(|c| c.is_control());
                if ok {
                    Ok(Self(s.to_owned()))
                } else {
                    Err(QaSchemaError::Invalid {
                        what: $what,
                        value: s.chars().take(80).collect(),
                    })
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = QaSchemaError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
                ser.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(de)?;
                Self::parse(&raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

label_newtype!(
    /// Name of a visual target (a page or component), unique within a report.
    TargetName,
    "target name",
    256
);
label_newtype!(
    /// A producer-defined rule identifier (`SS-WEB-HDR-012`, `WCAG-1.4.3`, ...).
    RuleId,
    "rule id",
    128
);

/// A WCAG success criterion number such as `1.4.3` or `2.5.8`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SuccessCriterion(String);

impl SuccessCriterion {
    pub fn parse(s: &str) -> Result<Self, QaSchemaError> {
        let parts: Vec<&str> = s.split('.').collect();
        let ok = (2..=3).contains(&parts.len())
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 2 && p.bytes().all(|b| b.is_ascii_digit()));
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(QaSchemaError::Invalid {
                what: "WCAG success criterion",
                value: s.chars().take(40).collect(),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SuccessCriterion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SuccessCriterion {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SuccessCriterion {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

/// A viewport in CSS pixels.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ViewportSpec {
    #[serde(default)]
    pub name: String,
    pub width: u32,
    pub height: u32,
}

/// The identity of one visual target: name + viewport + theme + locale.
/// This is the baseline key (same composition as `webfold-qa`'s store).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TargetKey {
    pub name: TargetName,
    pub viewport: ViewportSpec,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_locale")]
    pub locale: String,
}

fn default_theme() -> String {
    "light".to_owned()
}

fn default_locale() -> String {
    "en-US".to_owned()
}

impl TargetKey {
    /// Canonical, injective string form used as the persistence key. Fields
    /// are separated by the ASCII unit separator, which `TargetName` rejects
    /// (control characters are not allowed).
    pub fn canonical(&self) -> String {
        format!(
            "{}\u{1f}{}x{}\u{1f}{}\u{1f}{}",
            self.name, self.viewport.width, self.viewport.height, self.theme, self.locale
        )
    }

    /// Human-readable label, e.g. `home @1280x720 dark en-US`.
    pub fn label(&self) -> String {
        format!(
            "{} @{}x{} {} {}",
            self.name, self.viewport.width, self.viewport.height, self.theme, self.locale
        )
    }

    pub fn validate(&self) -> Result<(), QaSchemaError> {
        if self.viewport.width == 0 || self.viewport.height == 0 {
            return Err(QaSchemaError::Invalid {
                what: "viewport",
                value: format!("{}x{}", self.viewport.width, self.viewport.height),
            });
        }
        for (what, v) in [("theme", &self.theme), ("locale", &self.locale)] {
            if v.is_empty() || v.chars().any(|c| c.is_control()) {
                return Err(QaSchemaError::Invalid {
                    what,
                    value: v.chars().take(40).collect(),
                });
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Check kinds and verdicts
// ---------------------------------------------------------------------------

/// The three QA check kinds caretaker owns.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum QaKind {
    VisualRegression,
    AccessibilityAudit,
    WebSecurityScan,
}

impl QaKind {
    pub const ALL: [QaKind; 3] = [
        QaKind::VisualRegression,
        QaKind::AccessibilityAudit,
        QaKind::WebSecurityScan,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            QaKind::VisualRegression => "visual_regression",
            QaKind::AccessibilityAudit => "accessibility_audit",
            QaKind::WebSecurityScan => "web_security_scan",
        }
    }

    /// Forge check/status context (what branch protection requires).
    pub fn status_context(self) -> &'static str {
        match self {
            QaKind::VisualRegression => "caretaker/qa/visual-regression",
            QaKind::AccessibilityAudit => "caretaker/qa/accessibility",
            QaKind::WebSecurityScan => "caretaker/qa/web-security",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

impl fmt::Display for QaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of evaluating one QA run against policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QaVerdict {
    /// Everything within policy.
    Passed,
    /// Policy violated (regression, gating findings, rejected baseline).
    Failed,
    /// Visual changes exist that no human has decided yet. Published as a
    /// *pending* required check, so the change cannot merge until a human
    /// accepts or rejects.
    AwaitingReview,
    /// The producer or the pipeline failed; no verdict can be given. Fails
    /// closed (published as `error`).
    Errored,
}

impl QaVerdict {
    /// The `NativeStatus::state` string for the forge publish path. Only
    /// values understood by every adapter (`pending`, `success`, `failure`,
    /// `error`).
    pub fn native_state(self) -> &'static str {
        match self {
            QaVerdict::Passed => "success",
            QaVerdict::Failed => "failure",
            QaVerdict::AwaitingReview => "pending",
            QaVerdict::Errored => "error",
        }
    }

    pub fn is_passing(self) -> bool {
        matches!(self, QaVerdict::Passed)
    }

    /// Whether a change may merge while this verdict stands.
    pub fn blocks_merge(self) -> bool {
        !self.is_passing()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            QaVerdict::Passed => "passed",
            QaVerdict::Failed => "failed",
            QaVerdict::AwaitingReview => "awaiting_review",
            QaVerdict::Errored => "errored",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            QaVerdict::Passed,
            QaVerdict::Failed,
            QaVerdict::AwaitingReview,
            QaVerdict::Errored,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

// ---------------------------------------------------------------------------
// Visual regression
// ---------------------------------------------------------------------------

/// Per-target result of a visual comparison, as reported by the producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisualStatus {
    /// Matches the baseline within tolerance.
    Passed,
    /// Differs from the baseline beyond tolerance.
    Changed,
    /// No baseline exists; the screenshot is a candidate.
    New,
    /// The producer accepted the candidate during the run (`--update`).
    /// caretaker never trusts this as a human decision.
    Accepted,
    /// Capture or comparison failed.
    Error,
}

impl VisualStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            VisualStatus::Passed => "passed",
            VisualStatus::Changed => "changed",
            VisualStatus::New => "new",
            VisualStatus::Accepted => "accepted",
            VisualStatus::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            VisualStatus::Passed,
            VisualStatus::Changed,
            VisualStatus::New,
            VisualStatus::Accepted,
            VisualStatus::Error,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }

    /// Whether this status needs a human baseline decision.
    pub fn needs_decision(self) -> bool {
        matches!(
            self,
            VisualStatus::Changed | VisualStatus::New | VisualStatus::Accepted
        )
    }
}

/// Axis-aligned rectangle in canvas pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionBox {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// Concise summary of where and how much a screenshot changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangedRegionSummary {
    /// Exact number of changed regions the producer found.
    pub region_count: u32,
    /// Total differing pixels.
    pub changed_pixels: u64,
    /// Differing pixels as a percentage (0..=100) of compared pixels.
    pub changed_percentage: f32,
    /// The largest region, if any.
    #[serde(default)]
    pub largest: Option<RegionBox>,
    /// Up to [`MAX_REGIONS_PER_RESULT`] regions, in producer order.
    #[serde(default)]
    pub regions: Vec<RegionBox>,
}

/// A file referenced by a report (image, diff, report page), by path
/// relative to the report directory, optionally with its BLAKE3 hash from the
/// producer's manifest. caretaker stores references, never the bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QaFileRef {
    pub path: String,
    #[serde(default)]
    pub blake3: Option<Blake3Hash>,
}

/// Pixel dimensions of a captured image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSize {
    pub width: u32,
    pub height: u32,
}

/// One visual target's result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualCheckResult {
    pub target: TargetKey,
    pub status: VisualStatus,
    /// BLAKE3 of the baseline image that was compared against.
    #[serde(default)]
    pub baseline_blake3: Option<Blake3Hash>,
    /// BLAKE3 of the new screenshot.
    #[serde(default)]
    pub current_blake3: Option<Blake3Hash>,
    /// Branch the compared baseline came from (may be the fallback branch).
    #[serde(default)]
    pub baseline_branch: Option<BranchName>,
    /// Dimensions of the new screenshot (full-page captures can differ from
    /// the viewport).
    #[serde(default)]
    pub current_size: Option<ImageSize>,
    #[serde(default)]
    pub changed: Option<ChangedRegionSummary>,
    #[serde(default)]
    pub baseline_image: Option<QaFileRef>,
    #[serde(default)]
    pub current_image: Option<QaFileRef>,
    #[serde(default)]
    pub diff_image: Option<QaFileRef>,
    #[serde(default)]
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Suppressions
// ---------------------------------------------------------------------------

/// A matched suppression, recorded on the finding it silenced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    pub reason: String,
    /// Last day (UTC, inclusive) the suppression is honoured.
    pub expires: NaiveDate,
}

// ---------------------------------------------------------------------------
// Accessibility
// ---------------------------------------------------------------------------

/// WCAG conformance level of the success criterion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum A11yLevel {
    A,
    AA,
    AAA,
}

impl A11yLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            A11yLevel::A => "A",
            A11yLevel::AA => "AA",
            A11yLevel::AAA => "AAA",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "A" => Some(A11yLevel::A),
            "AA" => Some(A11yLevel::AA),
            "AAA" => Some(A11yLevel::AAA),
            _ => None,
        }
    }
}

/// Severity of an accessibility finding (ordered; `Critical` is highest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A11ySeverity {
    Minor,
    Moderate,
    Serious,
    Critical,
}

impl A11ySeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            A11ySeverity::Minor => "minor",
            A11ySeverity::Moderate => "moderate",
            A11ySeverity::Serious => "serious",
            A11ySeverity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "minor" => Some(A11ySeverity::Minor),
            "moderate" => Some(A11ySeverity::Moderate),
            "serious" => Some(A11ySeverity::Serious),
            "critical" => Some(A11ySeverity::Critical),
            _ => None,
        }
    }
}

/// Whether a finding follows deterministically from the DOM/CSS or is a
/// heuristic that needs human review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A11yConfidence {
    #[default]
    Deterministic,
    Advisory,
}

impl A11yConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            A11yConfidence::Deterministic => "deterministic",
            A11yConfidence::Advisory => "advisory",
        }
    }
}

/// One accessibility finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yFinding {
    pub rule: RuleId,
    /// WCAG success criterion number (`1.4.3`).
    pub sc: SuccessCriterion,
    pub level: A11yLevel,
    pub severity: A11ySeverity,
    #[serde(default)]
    pub confidence: A11yConfidence,
    /// CSS path of the offending element, when the finding is about one.
    #[serde(default)]
    pub selector: Option<String>,
    pub message: String,
    #[serde(default)]
    pub evidence: Option<String>,
    /// The visual target the audit ran on, when known.
    #[serde(default)]
    pub target: Option<TargetName>,
    /// Set by the gate when a non-expired suppression matched.
    #[serde(default)]
    pub suppression: Option<Suppression>,
}

impl A11yFinding {
    /// A stable fingerprint (rule, target, selector, SC) used for suppression
    /// matching and idempotent persistence.
    pub fn fingerprint(&self) -> String {
        stable_fingerprint(&[
            self.rule.as_str(),
            self.sc.as_str(),
            self.target.as_ref().map_or("", TargetName::as_str),
            self.selector.as_deref().unwrap_or(""),
            self.message.as_str(),
        ])
    }
}

// ---------------------------------------------------------------------------
// Web security
// ---------------------------------------------------------------------------

/// Severity of a security finding (ordered; `Critical` is highest). Same
/// scale as `sangsec-scan --fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SecuritySeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            SecuritySeverity::Info => "info",
            SecuritySeverity::Low => "low",
            SecuritySeverity::Medium => "medium",
            SecuritySeverity::High => "high",
            SecuritySeverity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(SecuritySeverity::Info),
            "low" => Some(SecuritySeverity::Low),
            "medium" => Some(SecuritySeverity::Medium),
            "high" => Some(SecuritySeverity::High),
            "critical" => Some(SecuritySeverity::Critical),
            _ => None,
        }
    }
}

/// One passive web-security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub rule: RuleId,
    /// `None` = unrated (a user-supplied rule with no severity). Unrated
    /// findings always gate: nothing is waved through by omission.
    #[serde(default)]
    pub severity: Option<SecuritySeverity>,
    /// Advisory findings are informational hardening hints.
    #[serde(default)]
    pub advisory: bool,
    #[serde(default)]
    pub title: Option<String>,
    /// The page URL (or input file) the finding is about.
    pub location: String,
    /// Where the evidence came from (`response-header`, `html`, ...).
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub evidence: Option<String>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub suppression: Option<Suppression>,
}

impl SecurityFinding {
    pub fn fingerprint(&self) -> String {
        stable_fingerprint(&[
            self.rule.as_str(),
            self.location.as_str(),
            self.source.as_deref().unwrap_or(""),
            self.evidence.as_deref().unwrap_or(""),
        ])
    }
}

fn stable_fingerprint(parts: &[&str]) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0x1f]);
    }
    hex::encode(&h.finalize()[..16])
}

// ---------------------------------------------------------------------------
// The normalised report
// ---------------------------------------------------------------------------

/// The schema-versioned envelope caretaker consumes. Producers' native
/// outputs (`webfold-qa` `report.json`, `sangsec-scan --web` JSON/SARIF) are
/// normalised into this by `caretaker-verification`; CI wrappers may also
/// emit it directly (`"schema": "caretaker.qa-report"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QaRunReport {
    pub schema_version: SchemaVersion,
    /// Producer name (`webfold-qa`, `sangsec-scan`, ...).
    pub producer: String,
    pub producer_version: String,
    #[serde(default)]
    pub generated_at: Option<DateTime<Utc>>,
    /// Branch the producer ran on.
    #[serde(default)]
    pub branch: Option<BranchName>,
    /// Every visual target examined (a superset of `visual`'s targets).
    #[serde(default)]
    pub targets: Vec<TargetKey>,
    #[serde(default)]
    pub visual: Vec<VisualCheckResult>,
    #[serde(default)]
    pub a11y: Vec<A11yFinding>,
    #[serde(default)]
    pub security: Vec<SecurityFinding>,
    /// Link to the producer's human-readable report (HTML), if published.
    #[serde(default)]
    pub report_url: Option<String>,
    /// Producer warnings, kept for the audit trail.
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl QaRunReport {
    /// Structural validation: supported major version, size limits, target
    /// keys.
    pub fn validate(&self) -> Result<(), QaSchemaError> {
        self.schema_version.ensure_supported()?;
        if self.producer.trim().is_empty() {
            return Err(QaSchemaError::Invalid {
                what: "producer",
                value: String::new(),
            });
        }
        if self.targets.len() > MAX_TARGETS_PER_REPORT || self.visual.len() > MAX_TARGETS_PER_REPORT {
            return Err(QaSchemaError::TooMany {
                what: "targets",
                limit: MAX_TARGETS_PER_REPORT,
            });
        }
        if self.a11y.len() + self.security.len() > MAX_FINDINGS_PER_REPORT {
            return Err(QaSchemaError::TooMany {
                what: "findings",
                limit: MAX_FINDINGS_PER_REPORT,
            });
        }
        for t in self.targets.iter().chain(self.visual.iter().map(|v| &v.target)) {
            t.validate()?;
        }
        Ok(())
    }

    /// Which check kinds this report carries data for.
    pub fn kinds_present(&self) -> Vec<QaKind> {
        let mut kinds = Vec::new();
        if !self.visual.is_empty() || !self.targets.is_empty() {
            kinds.push(QaKind::VisualRegression);
        }
        if !self.a11y.is_empty() {
            kinds.push(QaKind::AccessibilityAudit);
        }
        if !self.security.is_empty() {
            kinds.push(QaKind::WebSecurityScan);
        }
        kinds
    }
}

// ---------------------------------------------------------------------------
// Persisted run
// ---------------------------------------------------------------------------

/// Counters shown in the status description and the dashboard.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QaSummary {
    pub targets: u32,
    pub visual_changed: u32,
    pub visual_new: u32,
    pub visual_errors: u32,
    /// Changed/new targets with no human decision yet.
    pub awaiting_review: u32,
    /// Targets whose candidate a human rejected.
    pub rejected: u32,
    pub a11y_findings: u32,
    pub a11y_suppressed: u32,
    pub security_findings: u32,
    pub security_suppressed: u32,
    /// Findings at or above the configured gating severity.
    pub gating_findings: u32,
    /// Why the run errored (first reason, truncated). Only set for
    /// `QaVerdict::Errored`.
    #[serde(default)]
    pub headline: Option<String>,
}

/// Maximum length of a forge status description (the GitHub limit).
pub const MAX_STATUS_DESCRIPTION: usize = 140;

/// Concise, count-only description of a run for a forge status. Never
/// contains finding text, selectors, URLs or other producer-controlled
/// content except the (already truncated) error headline.
pub fn describe_run(kind: QaKind, verdict: QaVerdict, s: &QaSummary) -> String {
    let text = match (kind, verdict) {
        (_, QaVerdict::Errored) => format!(
            "QA check could not run: {}",
            s.headline.as_deref().unwrap_or("see report")
        ),
        (QaKind::VisualRegression, QaVerdict::Passed) => {
            format!("Visual regression: {} target(s) match their baselines", s.targets)
        }
        (QaKind::VisualRegression, QaVerdict::AwaitingReview) => {
            format!(
                "Visual regression: {} change(s) awaiting human review",
                s.awaiting_review
            )
        }
        (QaKind::VisualRegression, QaVerdict::Failed) => format!(
            "Visual regression: {} unreviewed, {} rejected, {} error(s) of {} target(s)",
            s.awaiting_review, s.rejected, s.visual_errors, s.targets
        ),
        (QaKind::AccessibilityAudit, QaVerdict::Passed) => format!(
            "Accessibility: no gating findings ({} total, {} suppressed)",
            s.a11y_findings, s.a11y_suppressed
        ),
        (QaKind::AccessibilityAudit, _) => format!(
            "Accessibility: {} gating finding(s) of {}",
            s.gating_findings, s.a11y_findings
        ),
        (QaKind::WebSecurityScan, QaVerdict::Passed) => format!(
            "Web security: no gating findings ({} total, {} suppressed)",
            s.security_findings, s.security_suppressed
        ),
        (QaKind::WebSecurityScan, _) => format!(
            "Web security: {} gating finding(s) of {}",
            s.gating_findings, s.security_findings
        ),
    };
    if text.chars().count() <= MAX_STATUS_DESCRIPTION {
        text
    } else {
        let mut out: String = text.chars().take(MAX_STATUS_DESCRIPTION - 1).collect();
        out.push('…');
        out
    }
}

impl QaRun {
    /// The forge status description for this run.
    pub fn status_description(&self) -> String {
        describe_run(self.kind, self.verdict, &self.summary)
    }
}

/// What caretaker last published to the forge for one (repository, head,
/// check kind). Reconciliation compares this with the latest run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QaPublication {
    pub repository_id: RepositoryId,
    pub head_sha: GitSha,
    pub kind: QaKind,
    pub run_id: QaRunId,
    pub verdict: QaVerdict,
    pub description: String,
    #[serde(default)]
    pub target_url: Option<String>,
    pub published_at: DateTime<Utc>,
    /// Consecutive publish attempts since the last success (0 = healthy).
    pub failed_attempts: u32,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// One persisted QA evaluation for a change at a specific head.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QaRun {
    pub id: QaRunId,
    pub repository_id: RepositoryId,
    #[serde(default)]
    pub change_id: Option<ChangeId>,
    pub kind: QaKind,
    pub branch: BranchName,
    pub head_sha: GitSha,
    /// Merge-base with the default branch: the revision baselines are
    /// resolved at.
    #[serde(default)]
    pub base_sha: Option<GitSha>,
    pub producer: String,
    pub producer_version: String,
    pub schema_version: SchemaVersion,
    /// SHA-256 of the raw report bytes the run was built from.
    pub report_digest: Digest,
    /// Where the full report lives (object store / CI artifact URL).
    #[serde(default)]
    pub report_url: Option<String>,
    /// Digest of the QA gate policy in force.
    pub policy_digest: Digest,
    pub verdict: QaVerdict,
    pub summary: QaSummary,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
}

impl QaRun {
    /// Idempotency key: re-evaluating the same report under the same policy
    /// for the same head yields the same id.
    pub fn stable_id(
        repository_id: &RepositoryId,
        head_sha: &GitSha,
        kind: QaKind,
        report_digest: &Digest,
        policy_digest: &Digest,
    ) -> QaRunId {
        QaRunId::from_stable_key(&format!(
            "{repository_id}|{head_sha}|{kind}|{report_digest}|{policy_digest}"
        ))
    }
}

/// A visual result persisted under a run, with the snapshot id the image is
/// known by.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QaVisualRecord {
    pub run_id: QaRunId,
    pub snapshot_id: SnapshotId,
    pub result: VisualCheckResult,
}

impl QaVisualRecord {
    pub fn snapshot_id_for(run_id: &QaRunId, target: &TargetKey) -> SnapshotId {
        SnapshotId::from_stable_key(&format!("{run_id}|{}", target.canonical()))
    }
}

// ---------------------------------------------------------------------------
// Baselines
// ---------------------------------------------------------------------------

/// Lifecycle of a baseline candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineStatus {
    /// A candidate screenshot awaiting a decision.
    Pending,
    /// An agent proposed acceptance; still requires a human decision.
    Proposed,
    /// A human accepted it.
    Accepted,
    /// A human rejected it.
    Rejected,
}

impl BaselineStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BaselineStatus::Pending => "pending",
            BaselineStatus::Proposed => "proposed",
            BaselineStatus::Accepted => "accepted",
            BaselineStatus::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            BaselineStatus::Pending,
            BaselineStatus::Proposed,
            BaselineStatus::Accepted,
            BaselineStatus::Rejected,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }

    pub fn is_decided(self) -> bool {
        matches!(self, BaselineStatus::Accepted | BaselineStatus::Rejected)
    }
}

/// A human decision on a baseline candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineDecision {
    Accept,
    Reject,
}

impl BaselineDecision {
    pub fn action(self) -> crate::authorize::Action {
        match self {
            BaselineDecision::Accept => crate::authorize::Action::AcceptBaseline,
            BaselineDecision::Reject => crate::authorize::Action::RejectBaseline,
        }
    }
}

/// Who is acting on a baseline. The authorization layer
/// (`caretaker-policy::baseline`) denies every `Service` actor for
/// accept/reject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum DecisionActor {
    Human(HumanId),
    Service(Principal),
}

impl DecisionActor {
    pub fn is_human(&self) -> bool {
        matches!(self, DecisionActor::Human(_))
    }

    pub fn as_human(&self) -> Option<&HumanId> {
        match self {
            DecisionActor::Human(h) => Some(h),
            DecisionActor::Service(_) => None,
        }
    }
}

impl fmt::Display for DecisionActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecisionActor::Human(h) => write!(f, "{h}"),
            DecisionActor::Service(p) => write!(f, "service://{}", p.as_str()),
        }
    }
}

/// Errors from baseline state transitions.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BaselineError {
    #[error("baseline {id} is already {status:?}; decisions are final, propose a new candidate instead")]
    AlreadyDecided { id: BaselineId, status: BaselineStatus },

    #[error("a reason is required to reject a baseline")]
    ReasonRequired,

    #[error("only an accepted baseline can be promoted (baseline {id} is {status:?})")]
    NotAccepted { id: BaselineId, status: BaselineStatus },
}

/// A baseline (or baseline candidate) for one target on one branch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineRecord {
    pub id: BaselineId,
    pub repository_id: RepositoryId,
    pub branch: BranchName,
    pub target: TargetKey,
    /// BLAKE3 content address of the PNG.
    pub content: Blake3Hash,
    pub width: u32,
    pub height: u32,
    pub snapshot_id: SnapshotId,
    pub status: BaselineStatus,
    /// Set when an agent/service proposed acceptance.
    #[serde(default)]
    pub proposed_by: Option<Principal>,
    #[serde(default)]
    pub proposed_at: Option<DateTime<Utc>>,
    /// The human who accepted or rejected. A `HumanId`: non-human decisions
    /// are unrepresentable.
    #[serde(default)]
    pub decided_by: Option<HumanId>,
    #[serde(default)]
    pub decided_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reason: Option<String>,
    /// Content hash of the baseline this candidate replaces.
    #[serde(default)]
    pub replaces: Option<Blake3Hash>,
    /// The run that produced the candidate.
    #[serde(default)]
    pub source_run: Option<QaRunId>,
    #[serde(default)]
    pub change_id: Option<ChangeId>,
    /// Set on a baseline created by promoting an accepted PR baseline to the
    /// default branch when the change merged.
    #[serde(default)]
    pub promoted_from: Option<BaselineId>,
    /// The default-branch commit (the merge commit) at which this baseline
    /// took effect. A pull request is compared against the newest accepted
    /// default-branch baseline whose `promoted_sha` is an ancestor of (or
    /// equal to) the PR's merge-base; `None` marks a seed baseline that
    /// predates commit tracking and is always eligible.
    #[serde(default)]
    pub promoted_sha: Option<GitSha>,
    pub created_at: DateTime<Utc>,
}

impl BaselineRecord {
    /// Idempotency key: the same candidate content for the same target on the
    /// same branch maps to the same record.
    pub fn stable_id(
        repository_id: &RepositoryId,
        branch: &BranchName,
        target: &TargetKey,
        content: &Blake3Hash,
    ) -> BaselineId {
        BaselineId::from_stable_key(&format!(
            "{repository_id}|{branch}|{}|{content}",
            target.canonical()
        ))
    }

    /// An agent or service proposes that this candidate be accepted. Records
    /// the proposer; the baseline stays undecided and still needs a human.
    pub fn propose(
        &mut self,
        by: Principal,
        at: DateTime<Utc>,
        reason: Option<String>,
    ) -> Result<(), BaselineError> {
        if self.status.is_decided() {
            return Err(BaselineError::AlreadyDecided {
                id: self.id.clone(),
                status: self.status,
            });
        }
        self.status = BaselineStatus::Proposed;
        self.proposed_by = Some(by);
        self.proposed_at = Some(at);
        if reason.is_some() {
            self.reason = reason;
        }
        Ok(())
    }

    /// Record a human decision. Taking a [`HumanId`] (not a `DecisionActor`)
    /// makes a non-human decision a compile error; authorization of the human
    /// is checked separately by `caretaker-policy` before this is called.
    pub fn decide(
        &mut self,
        decision: BaselineDecision,
        by: HumanId,
        at: DateTime<Utc>,
        reason: Option<String>,
    ) -> Result<(), BaselineError> {
        if self.status.is_decided() {
            return Err(BaselineError::AlreadyDecided {
                id: self.id.clone(),
                status: self.status,
            });
        }
        let reason = reason.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
        if decision == BaselineDecision::Reject && reason.is_none() {
            return Err(BaselineError::ReasonRequired);
        }
        self.status = match decision {
            BaselineDecision::Accept => BaselineStatus::Accepted,
            BaselineDecision::Reject => BaselineStatus::Rejected,
        };
        self.decided_by = Some(by);
        self.decided_at = Some(at);
        if reason.is_some() {
            self.reason = reason;
        }
        Ok(())
    }

    /// Promote an accepted PR-branch baseline to `default_branch` after the
    /// change merged. The promoted record keeps the human decision.
    pub fn promote_to(
        &self,
        default_branch: &BranchName,
        at: DateTime<Utc>,
        merge_sha: Option<GitSha>,
    ) -> Result<BaselineRecord, BaselineError> {
        if self.status != BaselineStatus::Accepted {
            return Err(BaselineError::NotAccepted {
                id: self.id.clone(),
                status: self.status,
            });
        }
        let mut promoted = self.clone();
        promoted.id = Self::stable_id(&self.repository_id, default_branch, &self.target, &self.content);
        promoted.branch = default_branch.clone();
        promoted.promoted_from = Some(self.id.clone());
        promoted.promoted_sha = merge_sha;
        promoted.created_at = at;
        Ok(promoted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(c: char) -> Blake3Hash {
        Blake3Hash::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn target() -> TargetKey {
        TargetKey {
            name: TargetName::parse("home").unwrap(),
            viewport: ViewportSpec {
                name: "desktop".into(),
                width: 1280,
                height: 720,
            },
            theme: "dark".into(),
            locale: "en-US".into(),
        }
    }

    fn candidate() -> BaselineRecord {
        let repo = RepositoryId::from_stable_key("github/acme/web");
        let branch = BranchName::new("feat/x");
        let t = target();
        let content = hash('a');
        BaselineRecord {
            id: BaselineRecord::stable_id(&repo, &branch, &t, &content),
            repository_id: repo,
            branch,
            target: t,
            content,
            width: 1280,
            height: 720,
            snapshot_id: SnapshotId::generate(),
            status: BaselineStatus::Pending,
            proposed_by: None,
            proposed_at: None,
            decided_by: None,
            decided_at: None,
            reason: None,
            replaces: Some(hash('b')),
            source_run: None,
            change_id: None,
            promoted_from: None,
            promoted_sha: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn schema_version_parses_string_and_integer_forms() {
        assert_eq!("1.2".parse::<SchemaVersion>().unwrap(), SchemaVersion::new(1, 2));
        assert_eq!("1".parse::<SchemaVersion>().unwrap(), SchemaVersion::new(1, 0));
        assert_eq!(
            serde_json::from_str::<SchemaVersion>("1").unwrap(),
            SchemaVersion::new(1, 0)
        );
        assert_eq!(
            serde_json::from_str::<SchemaVersion>("\"1.4\"").unwrap(),
            SchemaVersion::new(1, 4)
        );
        assert!("x.y".parse::<SchemaVersion>().is_err());
        assert!(serde_json::from_str::<SchemaVersion>("-1").is_err());
        assert_eq!(SchemaVersion::new(1, 4).to_string(), "1.4");
    }

    #[test]
    fn unknown_major_is_a_typed_error() {
        assert!(SchemaVersion::new(1, 9).ensure_supported().is_ok());
        assert_eq!(
            SchemaVersion::new(2, 0).ensure_supported().unwrap_err(),
            QaSchemaError::UnsupportedMajor {
                found: 2,
                supported: QA_REPORT_SCHEMA_MAJOR
            }
        );
    }

    #[test]
    fn blake3_hash_validation() {
        assert!(Blake3Hash::parse(&"a".repeat(64)).is_ok());
        assert!(Blake3Hash::parse(&"A".repeat(64)).is_err());
        assert!(Blake3Hash::parse("abc").is_err());
        assert!(Blake3Hash::parse(&"g".repeat(64)).is_err());
    }

    #[test]
    fn success_criterion_validation() {
        assert!(SuccessCriterion::parse("1.4.3").is_ok());
        assert!(SuccessCriterion::parse("2.5.8").is_ok());
        assert!(SuccessCriterion::parse("1.4.3.9").is_err());
        assert!(SuccessCriterion::parse("WCAG-1.4.3").is_err());
        assert!(SuccessCriterion::parse("").is_err());
    }

    #[test]
    fn target_key_canonical_is_injective_over_fields() {
        let a = target();
        let mut b = target();
        b.theme = "light".into();
        assert_ne!(a.canonical(), b.canonical());
        assert!(a.label().contains("1280x720"));
        // A name containing the separator is rejected at construction.
        assert!(TargetName::parse("a\u{1f}b").is_err());
    }

    #[test]
    fn verdict_maps_to_native_states_every_adapter_understands() {
        assert_eq!(QaVerdict::Passed.native_state(), "success");
        assert_eq!(QaVerdict::Failed.native_state(), "failure");
        assert_eq!(QaVerdict::AwaitingReview.native_state(), "pending");
        assert_eq!(QaVerdict::Errored.native_state(), "error");
        assert!(QaVerdict::AwaitingReview.blocks_merge());
        assert!(!QaVerdict::Passed.blocks_merge());
        for v in [
            QaVerdict::Passed,
            QaVerdict::Failed,
            QaVerdict::AwaitingReview,
            QaVerdict::Errored,
        ] {
            assert_eq!(QaVerdict::parse(v.as_str()), Some(v));
        }
    }

    #[test]
    fn severities_are_ordered() {
        assert!(A11ySeverity::Critical > A11ySeverity::Serious);
        assert!(A11ySeverity::Minor < A11ySeverity::Moderate);
        assert!(SecuritySeverity::High > SecuritySeverity::Medium);
        assert!(A11yLevel::AAA > A11yLevel::A);
    }

    #[test]
    fn report_round_trip_and_unknown_fields_are_tolerated() {
        let json = serde_json::json!({
            "schema_version": "1.3",
            "producer": "webfold-qa",
            "producer_version": "0.2.0",
            "a_future_field": {"x": 1},
            "targets": [{
                "name": "home",
                "viewport": {"name": "desktop", "width": 1280, "height": 720},
                "extra": true
            }],
            "visual": [],
        });
        let report: QaRunReport = serde_json::from_value(json).unwrap();
        report.validate().unwrap();
        assert_eq!(report.targets[0].theme, "light");
        assert_eq!(report.kinds_present(), vec![QaKind::VisualRegression]);
        let back = serde_json::to_string(&report).unwrap();
        let again: QaRunReport = serde_json::from_str(&back).unwrap();
        assert_eq!(report, again);
    }

    #[test]
    fn report_validate_rejects_unknown_major() {
        let report: QaRunReport = serde_json::from_value(serde_json::json!({
            "schema_version": "2.0", "producer": "p", "producer_version": "1"
        }))
        .unwrap();
        assert!(matches!(
            report.validate(),
            Err(QaSchemaError::UnsupportedMajor { found: 2, .. })
        ));
    }

    #[test]
    fn report_validate_rejects_zero_viewport() {
        let mut report: QaRunReport = serde_json::from_value(serde_json::json!({
            "schema_version": "1.0", "producer": "p", "producer_version": "1"
        }))
        .unwrap();
        let mut t = target();
        t.viewport.width = 0;
        report.targets.push(t);
        assert!(report.validate().is_err());
    }

    #[test]
    fn finding_fingerprints_are_stable_and_distinguish_selectors() {
        let f = |sel: &str| A11yFinding {
            rule: RuleId::parse("WCAG-1.1.1").unwrap(),
            sc: SuccessCriterion::parse("1.1.1").unwrap(),
            level: A11yLevel::A,
            severity: A11ySeverity::Critical,
            confidence: A11yConfidence::Deterministic,
            selector: Some(sel.into()),
            message: "Image missing alt".into(),
            evidence: None,
            target: None,
            suppression: None,
        };
        assert_eq!(f("img").fingerprint(), f("img").fingerprint());
        assert_ne!(f("img").fingerprint(), f("main > img").fingerprint());
    }

    #[test]
    fn human_decision_flow() {
        let mut b = candidate();
        let alice = HumanId::new("alice").unwrap();
        // Rejection needs a reason.
        assert_eq!(
            b.decide(BaselineDecision::Reject, alice.clone(), Utc::now(), None),
            Err(BaselineError::ReasonRequired)
        );
        b.decide(
            BaselineDecision::Accept,
            alice.clone(),
            Utc::now(),
            Some("intended redesign".into()),
        )
        .unwrap();
        assert_eq!(b.status, BaselineStatus::Accepted);
        assert_eq!(b.decided_by.as_ref(), Some(&alice));
        // Decisions are final.
        assert!(matches!(
            b.decide(BaselineDecision::Reject, alice, Utc::now(), Some("x".into())),
            Err(BaselineError::AlreadyDecided { .. })
        ));
    }

    #[test]
    fn agent_proposal_is_recorded_but_not_a_decision() {
        let mut b = candidate();
        b.propose(
            Principal::AgentProposer,
            Utc::now(),
            Some("looks intended".into()),
        )
        .unwrap();
        assert_eq!(b.status, BaselineStatus::Proposed);
        assert_eq!(b.proposed_by, Some(Principal::AgentProposer));
        assert!(b.decided_by.is_none());
        assert!(!b.status.is_decided());
        // A human can still decide a proposed baseline.
        b.decide(
            BaselineDecision::Accept,
            HumanId::new("bob").unwrap(),
            Utc::now(),
            None,
        )
        .unwrap();
        assert_eq!(b.status, BaselineStatus::Accepted);
        // A proposal cannot overwrite a decision.
        assert!(b.propose(Principal::AgentProposer, Utc::now(), None).is_err());
    }

    #[test]
    fn promotion_requires_acceptance_and_keeps_the_human_decision() {
        let mut b = candidate();
        let main = BranchName::new("main");
        assert!(matches!(
            b.promote_to(&main, Utc::now(), None),
            Err(BaselineError::NotAccepted { .. })
        ));
        b.decide(
            BaselineDecision::Accept,
            HumanId::new("alice").unwrap(),
            Utc::now(),
            None,
        )
        .unwrap();
        let promoted = b.promote_to(&main, Utc::now(), None).unwrap();
        assert_eq!(promoted.branch, main);
        assert_eq!(promoted.promoted_from.as_ref(), Some(&b.id));
        assert_eq!(promoted.decided_by, b.decided_by);
        assert_ne!(promoted.id, b.id);
        // Promotion is idempotent: same inputs, same id.
        assert_eq!(promoted.id, b.promote_to(&main, Utc::now(), None).unwrap().id);
    }

    #[test]
    fn decision_actor_serialises_with_kind() {
        let human = DecisionActor::Human(HumanId::new("alice").unwrap());
        let svc = DecisionActor::Service(Principal::AgentProposer);
        assert!(human.is_human());
        assert!(!svc.is_human());
        let j = serde_json::to_value(&svc).unwrap();
        assert_eq!(j["kind"], "service");
        assert_eq!(j["id"], "agent-proposer");
        let back: DecisionActor = serde_json::from_value(serde_json::to_value(&human).unwrap()).unwrap();
        assert_eq!(back, human);
        assert_eq!(svc.to_string(), "service://agent-proposer");
    }

    #[test]
    fn run_and_snapshot_ids_are_idempotent() {
        let repo = RepositoryId::from_stable_key("r");
        let sha = GitSha::new("abcdef0");
        let d1 = Digest::sha256_hex("r1");
        let d2 = Digest::sha256_hex("p1");
        let a = QaRun::stable_id(&repo, &sha, QaKind::VisualRegression, &d1, &d2);
        let b = QaRun::stable_id(&repo, &sha, QaKind::VisualRegression, &d1, &d2);
        let c = QaRun::stable_id(&repo, &sha, QaKind::WebSecurityScan, &d1, &d2);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(
            QaVisualRecord::snapshot_id_for(&a, &target()),
            QaVisualRecord::snapshot_id_for(&a, &target())
        );
    }

    #[test]
    fn visual_status_needs_decision() {
        assert!(VisualStatus::Changed.needs_decision());
        assert!(VisualStatus::New.needs_decision());
        // A producer-side "accepted" is not a human decision.
        assert!(VisualStatus::Accepted.needs_decision());
        assert!(!VisualStatus::Passed.needs_decision());
        assert!(!VisualStatus::Error.needs_decision());
    }
}
