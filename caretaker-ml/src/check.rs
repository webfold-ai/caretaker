//! The gate: profile each changed face at base and head, run iotadb's validation suite over
//! the pair, judge every metric at its tolerance, and emit caretaker findings.
//!
//! ## What is compared
//!
//! One [`FaceComparison`] per changed face (a group of changed paths of one kind):
//!
//! * **the suite**: an `ExpectationSet` holding `dataset_unchanged_from { digest = base
//!   manifest digest, max_distance = 0.25 }`, evaluated by [`iotadb::validation`] over the head
//!   rows with the base profile as the baseline. The run's status is carried in the comparison,
//!   so the evidence says the suite ran, not only that a distance was printed.
//! * **the drift report**: iotadb's `profile_diff_with_threshold` over the two profiles, one
//!   total-variation distance per column. A column over the pre-registered 0.25 is a REGRESSION.
//! * **the metrics**: row count, and per column the null fraction, the distinct count and the
//!   numeric mean. Each is judged at its tolerance from the [`ToleranceBook`] (2 % when the
//!   profile's history does not record one), and moving past it is a REGRESSION.
//! * **the evals**, when the caller supplies both runs' metrics: the declaration's evals,
//!   compared in their declared direction at their declared tolerance (the 376 lane's rule).
//!
//! A regression is a [`Finding`]: caretaker's `ReviewFinding` (the line-grounded shape the
//! review pipeline consumes) with the ML fields beside it, flattened into one JSON object.

use std::collections::{BTreeMap, BTreeSet};

use caretaker_domain::{
    FindingDisposition, FindingOrigin, FindingSeverity, ProducerIdentity, ReviewFinding, ReviewFindingId,
    ReviewPath,
};
use iotadb::validation::drift::profile_diff_with_threshold;
use iotadb::validation::{Dataset, Expectation, ExpectationSet, Expr, Row, TableProfile, Target};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::declaration::{Direction, MlGate, ToleranceBook};
use crate::faces::{rows_from_bytes, Face, FaceError};
use crate::source::{Side, SourceError, TreeSource};

/// The largest number of rows one face may hold before the gate refuses to profile it.
pub const MAX_FACE_ROWS: usize = 2_000_000;
/// The producer name on every finding.
pub const PRODUCER: &str = "caretaker-ml";

/// Why the gate did not run.
#[derive(Debug, thiserror::Error)]
pub enum GateError {
    /// The trees could not be read.
    #[error(transparent)]
    Source(#[from] SourceError),
    /// The declaration was missing or invalid.
    #[error("{0}")]
    Declaration(String),
    /// The history was invalid.
    #[error("{0}")]
    History(String),
    /// A metric file was missing or invalid.
    #[error("{0}")]
    Metrics(String),
}

/// One metric's move between base and head.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MetricComparison {
    /// `row_count`, or `column:<name>.<metric>`.
    pub metric: String,
    /// The base value.
    pub base: f64,
    /// The head value.
    pub head: f64,
    /// Relative change, `inf` when the base is 0 and the head is not.
    pub delta: f64,
    /// The tolerance it was judged at.
    pub tolerance: f64,
    /// Whether it moved past the tolerance.
    pub regression: bool,
}

/// One face's comparison.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FaceComparison {
    /// The face.
    pub face: Face,
    /// The changed paths that made it up.
    pub paths: Vec<String>,
    /// The base profile's manifest digest.
    pub base_digest: String,
    /// The head profile's manifest digest.
    pub head_digest: String,
    /// Rows profiled at base.
    pub base_rows: u64,
    /// Rows profiled at head.
    pub head_rows: u64,
    /// The pre-registered drift threshold.
    pub drift_threshold: f64,
    /// The largest column distance.
    pub max_distance: f64,
    /// Columns over the drift threshold.
    pub drifted_columns: Vec<String>,
    /// The `dataset_unchanged_from` outcome: `completed` or `failed`.
    pub suite_status: String,
    /// How many outcomes the suite produced.
    pub suite_outcomes: usize,
    /// How many of them failed at `fail` severity.
    pub suite_failed: usize,
    /// Every metric judged.
    pub metrics: Vec<MetricComparison>,
}

impl FaceComparison {
    /// Whether the face regressed by drift, by a metric, or by the suite.
    #[must_use]
    pub fn regressed(&self) -> bool {
        !self.drifted_columns.is_empty()
            || self.metrics.iter().any(|m| m.regression)
            || self.suite_status == "failed"
    }
}

/// One eval's comparison.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EvalComparison {
    /// The eval's name.
    pub eval: String,
    /// The metric.
    pub metric: String,
    /// Base value.
    pub base: Option<f64>,
    /// Head value.
    pub head: Option<f64>,
    /// Relative change, when both exist.
    pub delta: Option<f64>,
    /// The declared tolerance.
    pub tolerance: f64,
    /// Whether a regression blocks.
    pub gate: bool,
    /// `pass`, `improved`, `REGRESSION`, `no base`, `no head`.
    pub verdict: String,
}

/// One run's metrics plus the fingerprint it came from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MetricSet {
    /// The numbers, by name.
    pub values: BTreeMap<String, f64>,
    /// The Fingerprint key of the run, when known.
    pub fingerprint: Option<String>,
}

impl MetricSet {
    /// Parse `{ "values": { ... }, "fingerprint": "..." }` or a flat `{ ... }` map.
    ///
    /// # Errors
    /// Malformed JSON or a non-numeric value.
    pub fn parse(text: &str) -> Result<Self, String> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Shape {
            Nested {
                values: BTreeMap<String, f64>,
                fingerprint: Option<String>,
            },
            Flat(BTreeMap<String, f64>),
        }
        let shape: Shape = serde_json::from_str(text).map_err(|e| format!("metrics: json: {e}"))?;
        Ok(match shape {
            Shape::Nested { values, fingerprint } => MetricSet { values, fingerprint },
            Shape::Flat(values) => MetricSet {
                values,
                fingerprint: None,
            },
        })
    }
}

/// A changed face the gate could not profile.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Unprofiled {
    /// The path.
    pub path: String,
    /// The face it belongs to.
    pub face: Face,
    /// Why it was not profiled.
    pub reason: String,
    /// Whether it is inherently opaque (binary data the row profiler cannot read) rather than
    /// broken (a structured file that did not parse).
    pub opaque: bool,
}

/// A regression, in caretaker's finding shape plus the ML fields.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Finding {
    /// The caretaker review finding: id, fingerprint, path, lines, severity, category, title,
    /// explanation, origin, producer, disposition.
    #[serde(flatten)]
    pub review: ReviewFinding,
    /// Whether it blocks the PR.
    pub gate: bool,
    /// The face it came from.
    pub face: String,
    /// The metric (`column:<name>.drift`, `row_count`, the eval's metric, ...).
    pub metric: String,
    /// Base value, when there is one.
    pub base: Option<f64>,
    /// Head value, when there is one.
    pub head: Option<f64>,
    /// The delta, when computed.
    pub delta: Option<f64>,
    /// The tolerance it broke.
    pub tolerance: f64,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    fn regression(
        path: &str,
        face: &str,
        metric: &str,
        title: String,
        explanation: String,
        gate: bool,
        base: Option<f64>,
        head: Option<f64>,
        delta: Option<f64>,
        tolerance: f64,
    ) -> Result<Finding, GateError> {
        let review_path = ReviewPath::new(path)
            .map_err(|_| GateError::Declaration(format!("changed path {path:?} is not a review path")))?;
        let fingerprint = hex::encode(Sha256::digest(
            format!("{path}\0{face}\0{metric}\0{title}").as_bytes(),
        ));
        Ok(Finding {
            review: ReviewFinding {
                id: ReviewFindingId::generate(),
                fingerprint,
                path: review_path,
                start_line: 1,
                end_line: 1,
                severity: if gate {
                    FindingSeverity::High
                } else {
                    FindingSeverity::Medium
                },
                category: format!("webfold-ml:{face}"),
                title,
                explanation,
                origin: FindingOrigin::DeterministicRule,
                producer: ProducerIdentity {
                    name: PRODUCER.to_string(),
                    version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    config_digest: None,
                },
                disposition: FindingDisposition::Open,
            },
            gate,
            face: face.to_string(),
            metric: metric.to_string(),
            base,
            head,
            delta,
            tolerance,
        })
    }
}

/// The gate's whole result.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MlReport {
    /// The declaration's name.
    pub gate: String,
    /// The pre-registered drift threshold.
    pub drift_threshold: f64,
    /// The default metric tolerance.
    pub default_metric_tolerance: f64,
    /// How many tolerances the history recorded.
    pub recorded_tolerances: usize,
    /// One entry per changed face.
    pub faces: Vec<FaceComparison>,
    /// One entry per eval, when metrics were supplied.
    pub evals: Vec<EvalComparison>,
    /// Changed faces that were not profiled.
    pub unprofiled: Vec<Unprofiled>,
    /// Every regression and warning.
    pub findings: Vec<Finding>,
    /// 1 when a gated finding exists, else 0.
    pub exit_code: i32,
}

impl MlReport {
    /// Whether a blocking finding exists.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.findings.iter().any(|f| f.gate)
    }

    /// The text table for a terminal or a log.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "webfold-ml: {} (drift threshold {:.2}, metric default {:.2}%)\n",
            self.gate,
            self.drift_threshold,
            self.default_metric_tolerance * 100.0
        ));
        for face in &self.faces {
            out.push_str(&format!(
                "  {:<10} {} rows -> {} rows, max distance {:.4}, suite {} ({}/{} failed)\n",
                face.face.as_str(),
                face.base_rows,
                face.head_rows,
                face.max_distance,
                face.suite_status,
                face.suite_failed,
                face.suite_outcomes
            ));
            for metric in &face.metrics {
                out.push_str(&format!(
                    "    {:<44} {:>12.6} -> {:>12.6} ({:+.2}%, tolerance {:.2}%){}\n",
                    metric.metric,
                    metric.base,
                    metric.head,
                    metric.delta * 100.0,
                    metric.tolerance * 100.0,
                    if metric.regression { "  REGRESSION" } else { "" }
                ));
            }
        }
        for eval in &self.evals {
            out.push_str(&format!(
                "  eval {:<24} {:<20} {} -> {} ({})\n",
                eval.eval,
                eval.metric,
                eval.base.map_or_else(|| "-".into(), |v| format!("{v:.6}")),
                eval.head.map_or_else(|| "-".into(), |v| format!("{v:.6}")),
                eval.verdict
            ));
        }
        for u in &self.unprofiled {
            out.push_str(&format!(
                "  not profiled: {} ({}): {}\n",
                u.path,
                u.face.as_str(),
                u.reason
            ));
        }
        if self.findings.is_empty() {
            out.push_str("No regression.\n");
        } else {
            out.push_str(&format!("{} finding(s):\n", self.findings.len()));
            for f in &self.findings {
                out.push_str(&format!(
                    "  {} [{}] {}: {}\n",
                    if f.gate { "REGRESSION" } else { "warning" },
                    f.review.category,
                    f.review.path.as_str(),
                    f.review.title
                ));
                out.push_str(&format!("    {}\n", f.review.explanation));
            }
        }
        out
    }

    /// The PR comment, with a hidden marker so a re-run updates one comment.
    #[must_use]
    pub fn render_comment(&self) -> String {
        let mut out = String::new();
        out.push_str("<!-- webfold-ml -->\n");
        out.push_str(&format!("## webfold-ml: {}\n\n", self.gate));
        out.push_str("| face | base rows | head rows | max distance | suite | findings |\n");
        out.push_str("|---|---:|---:|---:|---|---:|\n");
        for face in &self.faces {
            let n = self
                .findings
                .iter()
                .filter(|f| f.face == face.face.as_str())
                .count();
            out.push_str(&format!(
                "| {} | {} | {} | {:.4} | {} | {} |\n",
                face.face.as_str(),
                face.base_rows,
                face.head_rows,
                face.max_distance,
                face.suite_status,
                n
            ));
        }
        if self.evals.is_empty() {
            out.push_str("\nNo eval metrics supplied.\n");
        } else {
            out.push_str("\n| eval | metric | base | head | verdict |\n|---|---|---:|---:|---|\n");
            for eval in &self.evals {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    eval.eval,
                    eval.metric,
                    eval.base.map_or_else(|| "-".into(), |v| format!("{v:.6}")),
                    eval.head.map_or_else(|| "-".into(), |v| format!("{v:.6}")),
                    eval.verdict
                ));
            }
        }
        if !self.findings.is_empty() {
            out.push_str("\n### Findings\n\n");
            for f in &self.findings {
                out.push_str(&format!(
                    "- {} **{}** `{}`: {}\n",
                    if f.gate { "gate" } else { "warning" },
                    f.face,
                    f.review.path.as_str(),
                    f.review.explanation
                ));
            }
        }
        if self.failed() {
            out.push_str("\nThe gate failed: a data face regressed beyond its tolerance.\n");
        }
        out
    }
}

fn digest(files: &[(String, Vec<u8>)]) -> String {
    let mut hasher = Sha256::new();
    for (path, bytes) in files {
        hasher.update(path.as_bytes());
        hasher.update([0u8]);
        hasher.update(Sha256::digest(bytes));
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn relative(base: f64, head: f64) -> f64 {
    if base == 0.0 {
        if head == 0.0 {
            0.0
        } else {
            f64::INFINITY
        }
    } else {
        (head - base) / base.abs()
    }
}

fn metrics(
    base: &TableProfile,
    head: &TableProfile,
    face: Face,
    book: &ToleranceBook,
) -> Vec<MetricComparison> {
    let mut out = Vec::new();
    let mut push = |metric: String, b: f64, h: f64| {
        let tolerance = book.tolerance_for(&format!("{}.{metric}", face.as_str()));
        let delta = relative(b, h);
        out.push(MetricComparison {
            metric,
            base: b,
            head: h,
            delta,
            tolerance,
            regression: delta.abs() > tolerance,
        });
    };
    push(
        "row_count".to_string(),
        base.row_count as f64,
        head.row_count as f64,
    );
    let names: BTreeSet<&String> = base.columns.keys().chain(head.columns.keys()).collect();
    for name in names {
        // A column only on one side is already a full drift distance; the metrics are taken
        // where both sides have a profile.
        let (Some(b), Some(h)) = (base.column(name), head.column(name)) else {
            continue;
        };
        push(
            format!("column:{name}.null_fraction"),
            1.0 - b.not_null_fraction(),
            1.0 - h.not_null_fraction(),
        );
        push(
            format!("column:{name}.distinct"),
            b.distinct.len() as f64,
            h.distinct.len() as f64,
        );
        if let (Some(bm), Some(hm)) = (b.moments.mean(), h.moments.mean()) {
            push(format!("column:{name}.mean"), bm, hm);
        }
    }
    out
}

/// The unix clock the suite's run record is stamped with.
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run the gate.
///
/// # Errors
/// A tree that cannot be read, an invalid declaration or history, or unreadable metrics.
pub fn check(
    source: &dyn TreeSource,
    gate: &MlGate,
    book: &ToleranceBook,
    base_metrics: Option<&MetricSet>,
    head_metrics: Option<&MetricSet>,
) -> Result<MlReport, GateError> {
    let changed = source.changed_paths()?;
    let mut by_face: BTreeMap<Face, BTreeSet<String>> = BTreeMap::new();
    for path in changed {
        if !gate.matches(&path) {
            continue;
        }
        if let Some(face) = Face::of_path(&path) {
            by_face.entry(face).or_default().insert(path);
        }
    }

    let mut faces = Vec::new();
    let mut unprofiled = Vec::new();
    let mut findings = Vec::new();
    let drift_threshold = book.drift_threshold();

    for (face, paths) in by_face {
        let paths: Vec<String> = paths.into_iter().collect();
        let mut base_rows: Vec<Row> = Vec::new();
        let mut head_rows: Vec<Row> = Vec::new();
        let mut base_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut head_files: Vec<(String, Vec<u8>)> = Vec::new();
        for path in &paths {
            let base = source.read(Side::Base, path)?;
            let head = source.read(Side::Head, path)?;
            for (side, bytes, rows, files) in [
                (Side::Base, base, &mut base_rows, &mut base_files),
                (Side::Head, head, &mut head_rows, &mut head_files),
            ] {
                let Some(bytes) = bytes else { continue };
                match rows_from_bytes(path, &bytes) {
                    Ok(mut read) => {
                        rows.append(&mut read);
                        files.push((path.clone(), bytes));
                    }
                    Err(e) => {
                        let opaque = matches!(e, FaceError::NotText);
                        unprofiled.push(Unprofiled {
                            path: path.clone(),
                            face,
                            reason: e.to_string(),
                            opaque,
                        });
                        if !opaque {
                            findings.push(Finding::regression(
                                path,
                                face.as_str(),
                                "parse",
                                format!("webfold-ml: {path} could not be profiled"),
                                format!("{} at {}", side.as_str(), e),
                                true,
                                None,
                                None,
                                None,
                                0.0,
                            )?);
                        }
                    }
                }
            }
        }
        if base_rows.len() + head_rows.len() > MAX_FACE_ROWS {
            findings.push(Finding::regression(
                paths.first().map(String::as_str).unwrap_or(face.as_str()),
                face.as_str(),
                "rows",
                "webfold-ml: the changed face is too large to profile".to_string(),
                format!(
                    "{} rows at base and {} at head exceed the {MAX_FACE_ROWS}-row profile limit; the face was not checked",
                    base_rows.len(),
                    head_rows.len()
                ),
                true,
                Some((base_rows.len()) as f64),
                Some(head_rows.len() as f64),
                None,
                0.0,
            )?);
            continue;
        }

        let base_digest = digest(&base_files);
        let head_digest = digest(&head_files);
        let base_profile = TableProfile::from_rows(face.as_str(), &base_rows, &base_digest);
        let head_profile = TableProfile::from_rows(face.as_str(), &head_rows, &head_digest);

        // The suite: iotadb's own evaluator decides whether the head is the base's distribution.
        let suite = ExpectationSet::new(
            "webfold-ml",
            vec![Expectation::new(
                Target::table(face.as_str()),
                Expr::DatasetUnchangedFrom {
                    digest: base_digest.clone(),
                    max_distance: drift_threshold,
                },
            )],
        );
        let dataset = Dataset::rows(face.as_str(), head_rows)
            .with_digest(head_digest.clone())
            .with_baseline(base_profile.clone());
        let run = suite.validate(&dataset, now_unix());

        let report = profile_diff_with_threshold(&base_profile, &head_profile, drift_threshold);
        let drifted_columns: Vec<String> = report.drifted().iter().map(|c| c.column.clone()).collect();
        for column in &report.drifted() {
            findings.push(Finding::regression(
                paths.first().map(String::as_str).unwrap_or(face.as_str()),
                face.as_str(),
                &format!("column:{}.drift", column.column),
                format!("webfold-ml: the {} face's `{}` column drifted", face.as_str(), column.column),
                format!(
                    "{} distance {:.4} over the pre-registered {:.2} threshold (not-null {:.4} -> {:.4}); the suite's max distance is {:.4}",
                    column.kind.as_str(),
                    column.distance,
                    drift_threshold,
                    column.old_not_null,
                    column.new_not_null,
                    report.max_distance()
                ),
                true,
                Some(column.old_not_null),
                Some(column.new_not_null),
                Some(column.distance),
                drift_threshold,
            )?);
        }

        let metrics = metrics(&base_profile, &head_profile, face, book);
        for metric in metrics.iter().filter(|m| m.regression) {
            findings.push(Finding::regression(
                paths.first().map(String::as_str).unwrap_or(face.as_str()),
                face.as_str(),
                &metric.metric,
                format!(
                    "webfold-ml: the {} face's `{}` moved",
                    face.as_str(),
                    metric.metric
                ),
                format!(
                    "{:.6} -> {:.6} ({:+.2}%) past the {:.2}% tolerance",
                    metric.base,
                    metric.head,
                    metric.delta * 100.0,
                    metric.tolerance * 100.0
                ),
                true,
                Some(metric.base),
                Some(metric.head),
                Some(metric.delta),
                metric.tolerance,
            )?);
        }

        faces.push(FaceComparison {
            face,
            paths,
            base_digest,
            head_digest,
            base_rows: base_profile.row_count,
            head_rows: head_profile.row_count,
            drift_threshold,
            max_distance: report.max_distance(),
            drifted_columns,
            suite_status: run.status().to_string(),
            suite_outcomes: run.outcomes.len(),
            suite_failed: run.failed(),
            metrics,
        });
    }

    let evals = match (base_metrics, head_metrics) {
        (Some(base), Some(head)) => {
            let evals = compare_evals(gate, base, head);
            for eval in evals.iter().filter(|e| e.verdict == "REGRESSION") {
                let path = crate::declaration::DECLARATION;
                findings.push(Finding::regression(
                    path,
                    "eval",
                    &eval.metric,
                    format!("webfold-ml: {} regressed", eval.eval),
                    format!(
                        "{} {} -> {} ({:+.2}%) beyond the {:.2}% tolerance",
                        eval.metric,
                        eval.base.map_or_else(|| "-".into(), |v| format!("{v:.6}")),
                        eval.head.map_or_else(|| "-".into(), |v| format!("{v:.6}")),
                        eval.delta.unwrap_or(0.0) * 100.0,
                        eval.tolerance * 100.0
                    ),
                    eval.gate,
                    eval.base,
                    eval.head,
                    eval.delta,
                    eval.tolerance,
                )?);
            }
            evals
        }
        _ => Vec::new(),
    };

    let exit_code = i32::from(findings.iter().any(|f| f.gate));
    Ok(MlReport {
        gate: gate.name.clone(),
        drift_threshold,
        default_metric_tolerance: crate::declaration::DEFAULT_METRIC_TOLERANCE,
        recorded_tolerances: book.recorded(),
        faces,
        evals,
        unprofiled,
        findings,
        exit_code,
    })
}

/// The declaration's evals, compared in their declared direction at their declared tolerance.
#[must_use]
pub fn compare_evals(gate: &MlGate, base: &MetricSet, head: &MetricSet) -> Vec<EvalComparison> {
    gate.evals
        .iter()
        .map(|eval| {
            let b = base.values.get(&eval.metric).copied();
            let h = head.values.get(&eval.metric).copied();
            let (delta, verdict) = match (b, h) {
                (None, _) => (None, "no base"),
                (_, None) => (None, "no head"),
                (Some(b), Some(h)) => {
                    let delta = relative(b, h);
                    let worse = match eval.direction {
                        Direction::Lower => delta > eval.tolerance,
                        Direction::Higher => delta < -eval.tolerance,
                    };
                    let better = match eval.direction {
                        Direction::Lower => delta < -eval.tolerance,
                        Direction::Higher => delta > eval.tolerance,
                    };
                    (
                        Some(delta),
                        if worse {
                            "REGRESSION"
                        } else if better {
                            "improved"
                        } else {
                            "pass"
                        },
                    )
                }
            };
            EvalComparison {
                eval: eval.name.clone(),
                metric: eval.metric.clone(),
                base: b,
                head: h,
                delta,
                tolerance: eval.tolerance,
                gate: eval.gate,
                verdict: verdict.to_string(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_metric_delta_is_relative_and_zero_base_is_infinite() {
        assert!((relative(10.0, 11.0) - 0.1).abs() < 1e-12);
        assert_eq!(relative(0.0, 1.0), f64::INFINITY);
        assert_eq!(relative(0.0, 0.0), 0.0);
    }

    #[test]
    fn the_eval_direction_decides_a_regression() {
        let gate = MlGate::parse(
            "name: g\nevals:\n  - {name: ppl, metric: ppl, direction: lower, tolerance: 0.02}\n  - {name: acc, metric: acc, direction: higher, tolerance: 0.01, gate: false}\n",
        )
        .unwrap();
        let base = MetricSet::parse(r#"{"ppl": 10.0, "acc": 0.5}"#).unwrap();
        let head = MetricSet::parse(r#"{"ppl": 10.5, "acc": 0.4}"#).unwrap();
        let rows = compare_evals(&gate, &base, &head);
        assert_eq!(rows[0].verdict, "REGRESSION");
        assert!(rows[0].gate);
        assert_eq!(rows[1].verdict, "REGRESSION");
        assert!(!rows[1].gate);
        let missing = compare_evals(&gate, &MetricSet::default(), &head);
        assert_eq!(missing[0].verdict, "no base", "a missing metric is never a pass");
    }
}
