//! `webfold-ml.yaml` and the tolerance history beside it, read strictly.
//!
//! The declaration is the file the 376 lane defined in `omnigenous-pipeline/src/mlgate.rs`:
//! a name, the pipeline that produces the metrics, the paths that wake the gate, and the evals
//! to compare. This reader keeps that shape exactly (`deny_unknown_fields`, so a typo is an
//! error and never silently changes what runs) and adds nothing to it.
//!
//! The tolerances are *not* in the declaration. They are:
//!
//! * the pre-registered drift threshold, [`DRIFT_THRESHOLD`] (0.25), which is iotadb's own
//!   constant, re-exported rather than copied;
//! * a per-metric tolerance from the profile's recorded history
//!   ([`HISTORY_PATH`], `{ "metrics": { "<key>": <tolerance> } }`) where the metric has one;
//! * [`DEFAULT_METRIC_TOLERANCE`] (0.02, the 2 % default the 376 lane used) otherwise.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

/// The declaration file's name at a repository root.
pub const DECLARATION: &str = "webfold-ml.yaml";
/// The recorded per-metric tolerances, relative to a repository root.
pub const HISTORY_PATH: &str = ".caretaker/webfold-ml-history.json";
/// The pre-registered total-variation threshold for a data face: iotadb's, not a second copy.
pub const DRIFT_THRESHOLD: f64 = iotadb::validation::DRIFT_THRESHOLD;
/// The tolerance a metric without recorded history is judged at (the 376 lane's 2 %).
pub const DEFAULT_METRIC_TOLERANCE: f64 = 0.02;

/// Which way a metric gets better.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Bigger is better (accuracy).
    Higher,
    /// Smaller is better (perplexity, loss, wall time).
    Lower,
}

/// One eval the repository declares.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Eval {
    /// The eval's name (unique in the file).
    pub name: String,
    /// The pipeline step that produces the metric, when the file names one.
    #[serde(default)]
    pub step: Option<String>,
    /// The metric name in the run's metric records.
    pub metric: String,
    /// Which way it gets better.
    pub direction: Direction,
    /// Relative tolerance (0.02 = 2 %). A change within it is noise, not a regression.
    #[serde(default)]
    pub tolerance: f64,
    /// Whether a regression blocks the PR (`true`) or is only reported.
    #[serde(default = "yes")]
    pub gate: bool,
}

fn yes() -> bool {
    true
}

/// What a PR must touch to wake the gate.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Triggers {
    /// Path prefixes: a changed path starting with one wakes the gate. Empty means every change.
    #[serde(default)]
    pub paths: Vec<String>,
}

/// The whole declaration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlGate {
    /// The gate's name.
    pub name: String,
    /// The pipeline that runs the evals, when named.
    #[serde(default)]
    pub pipeline: Option<String>,
    /// What wakes it.
    #[serde(default)]
    pub triggers: Triggers,
    /// The evals.
    pub evals: Vec<Eval>,
}

impl MlGate {
    /// Parse and validate.
    ///
    /// # Errors
    /// YAML shape errors, an empty file, a duplicate eval name, a tolerance outside `[0, 1)`.
    pub fn parse(text: &str) -> Result<MlGate, String> {
        let gate: MlGate = serde_norway::from_str(text).map_err(|e| format!("webfold-ml: yaml: {e}"))?;
        gate.validate()?;
        Ok(gate)
    }

    /// Read and validate a file.
    ///
    /// # Errors
    /// The read error, or a validation error.
    pub fn from_path(path: &Path) -> Result<MlGate, String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("webfold-ml: {}: {e}", path.display()))?;
        MlGate::parse(&text)
    }

    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("webfold-ml: name must not be empty".into());
        }
        if self.evals.is_empty() {
            return Err("webfold-ml: evals must not be empty".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.evals {
            if !seen.insert(e.name.clone()) {
                return Err(format!("webfold-ml: eval '{}' is declared twice", e.name));
            }
            if e.metric.trim().is_empty() {
                return Err(format!("webfold-ml: eval '{}': metric must not be empty", e.name));
            }
            if !(0.0..1.0).contains(&e.tolerance) {
                return Err(format!(
                    "webfold-ml: eval '{}': tolerance must be in [0, 1), got {}",
                    e.name, e.tolerance
                ));
            }
        }
        Ok(())
    }

    /// Whether a changed path wakes the gate. No trigger paths means every change does.
    #[must_use]
    pub fn matches(&self, changed_path: &str) -> bool {
        self.triggers.paths.is_empty()
            || self
                .triggers
                .paths
                .iter()
                .any(|p| changed_path.starts_with(p.as_str()))
    }
}

/// Per-metric tolerances from the profile's recorded history.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToleranceBook {
    metrics: BTreeMap<String, f64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HistoryShape {
    /// `{ "metrics": { "k": 0.05 } }`
    Nested { metrics: BTreeMap<String, f64> },
    /// `{ "k": 0.05 }`
    Flat(BTreeMap<String, f64>),
}

impl ToleranceBook {
    /// No recorded history: every metric is judged at the default.
    #[must_use]
    pub fn empty() -> Self {
        ToleranceBook::default()
    }

    /// Entries from pairs (tests, and a caller that has the record already).
    #[must_use]
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, f64)>) -> Self {
        ToleranceBook {
            metrics: pairs.into_iter().collect(),
        }
    }

    /// Parse a history document: `{ "metrics": { ... } }` or a flat `{ ... }` map.
    ///
    /// # Errors
    /// Malformed JSON or a tolerance outside `[0, 1)`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let shape: HistoryShape =
            serde_json::from_str(text).map_err(|e| format!("webfold-ml history: json: {e}"))?;
        let metrics = match shape {
            HistoryShape::Nested { metrics } | HistoryShape::Flat(metrics) => metrics,
        };
        for (key, tolerance) in &metrics {
            if !(0.0..1.0).contains(tolerance) {
                return Err(format!(
                    "webfold-ml history: '{key}' tolerance must be in [0, 1), got {tolerance}"
                ));
            }
        }
        Ok(ToleranceBook { metrics })
    }

    /// Read a history file.
    ///
    /// # Errors
    /// The read error, or a parse error.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("webfold-ml history: {}: {e}", path.display()))?;
        Self::parse(&text)
    }

    /// The drift threshold: always the pre-registered one, never overridable here.
    #[must_use]
    pub fn drift_threshold(&self) -> f64 {
        DRIFT_THRESHOLD
    }

    /// How many metrics carry recorded history.
    #[must_use]
    pub fn recorded(&self) -> usize {
        self.metrics.len()
    }

    /// The tolerance for `key`, looked up in this order and stopping at the first hit:
    /// the exact key, the key without its face prefix, the key's last segment, the default.
    ///
    /// So `corpus.column:price.null_fraction` finds an entry for it exactly, else for
    /// `column:price.null_fraction`, else for `null_fraction`, else 2 %.
    #[must_use]
    pub fn tolerance_for(&self, key: &str) -> f64 {
        if let Some(t) = self.metrics.get(key) {
            return *t;
        }
        if let Some((_, rest)) = key.split_once('.') {
            if let Some(t) = self.metrics.get(rest) {
                return *t;
            }
        }
        if let Some((_, last)) = key.rsplit_once('.') {
            if let Some(t) = self.metrics.get(last) {
                return *t;
            }
        }
        self.metrics
            .get(key.rsplit('.').next().unwrap_or(key))
            .copied()
            .unwrap_or(DEFAULT_METRIC_TOLERANCE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATE: &str = r#"
name: serving-quality
pipeline: pipelines/serving-eval.yaml
triggers:
  paths: [serving/, datasets/, pipelines/]
evals:
  - {name: perplexity, metric: perplexity, direction: lower, tolerance: 0.02}
  - {name: mmlu, metric: accuracy, direction: higher, tolerance: 0.005, gate: false}
"#;

    #[test]
    fn the_376_declaration_parses_unchanged() {
        let gate = MlGate::parse(GATE).unwrap();
        assert_eq!(gate.name, "serving-quality");
        assert_eq!(gate.evals.len(), 2);
        assert!(gate.evals[0].gate);
        assert!(!gate.evals[1].gate);
        assert!(gate.matches("serving/x.rs"));
        assert!(!gate.matches("docs/README.md"));
    }

    #[test]
    fn a_typo_is_refused() {
        assert!(MlGate::parse("name: x\nevals: []\n").is_err());
        assert!(MlGate::parse("name: x\nevalz: []\n").is_err());
        assert!(MlGate::parse(
            "name: x\nevals:\n - {name: a, metric: m, direction: lower, tolerance: 1.5}\n"
        )
        .is_err());
        assert!(MlGate::parse("name: x\nevals:\n - {name: a, metric: m, direction: lower}\n - {name: a, metric: n, direction: lower}\n").is_err());
    }

    #[test]
    fn the_tolerance_lookup_falls_back_in_the_documented_order() {
        let book = ToleranceBook::from_pairs([
            ("corpus.column:price.null_fraction".to_string(), 0.05),
            ("column:label.distinct".to_string(), 0.10),
            ("mean".to_string(), 0.01),
        ]);
        assert_eq!(book.tolerance_for("corpus.column:price.null_fraction"), 0.05);
        assert_eq!(book.tolerance_for("corpus.column:label.distinct"), 0.10);
        assert_eq!(book.tolerance_for("corpus.column:x.mean"), 0.01);
        assert_eq!(
            book.tolerance_for("corpus.column:x.other"),
            DEFAULT_METRIC_TOLERANCE
        );
        assert_eq!(book.drift_threshold(), DRIFT_THRESHOLD);
    }

    #[test]
    fn the_history_is_strict() {
        assert_eq!(
            ToleranceBook::parse(r#"{"metrics": {"mean": 0.05}}"#)
                .unwrap()
                .recorded(),
            1
        );
        assert_eq!(ToleranceBook::parse(r#"{"mean": 0.05}"#).unwrap().recorded(), 1);
        assert!(ToleranceBook::parse(r#"{"mean": 5}"#).is_err());
        assert!(ToleranceBook::parse("not json").is_err());
    }
}
