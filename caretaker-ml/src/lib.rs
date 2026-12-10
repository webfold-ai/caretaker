//! caretaker-ml: the `webfold-ml` gate.
//!
//! A PR declares what to evaluate in `webfold-ml.yaml` (the 376 lane's file). This gate turns a
//! PR's **base and head** into rows for every changed data face it touches, profiles each face
//! with [`iotadb::validation`]'s `TableProfile`, runs that crate's expectation suite over the
//! pair, and judges every metric at a pre-registered tolerance:
//!
//! * drift: iotadb's total-variation distance, pre-registered at 0.25 (`DRIFT_THRESHOLD`);
//! * per-metric: the profile's recorded history (`.caretaker/webfold-ml-history.json`), else
//!   the 2 % default the 376 lane used.
//!
//! The faces are `index`, `corpus`, `manifest` and `model-data` ([`faces::Face`]); a path that is
//! none of them is not a data face and is not checked. The result is a [`check::MlReport`]:
//! the comparisons, the unprofiled faces, and [`check::Finding`]s in caretaker's review-finding
//! shape, with `exit_code` 1 when a gated finding exists.
//!
//! ## Where each piece lives
//!
//! | file | what |
//! |---|---|
//! | [`declaration`] | `webfold-ml.yaml` and the tolerance history, read strictly |
//! | [`faces`] | the four faces, and how a file becomes rows |
//! | [`source`] | base/head as two directories or two git revisions |
//! | [`check`] | the comparison, the suite, the findings, the report |
//!
//! The validation itself is not re-implemented here: the profile, the distance, the threshold,
//! the suite and its records are iotadb's.

pub mod check;
pub mod declaration;
pub mod faces;
pub mod source;

pub use check::{
    check, compare_evals, EvalComparison, FaceComparison, Finding, GateError, MetricComparison, MetricSet,
    MlReport, Unprofiled, MAX_FACE_ROWS, PRODUCER,
};
pub use declaration::{
    Direction, Eval, MlGate, ToleranceBook, Triggers, DECLARATION, DEFAULT_METRIC_TOLERANCE, DRIFT_THRESHOLD,
    HISTORY_PATH,
};
pub use faces::{rows_from_bytes, Face, FaceError, MAX_FILE_BYTES};
pub use source::{DirPair, GitPair, Side, SourceError, TreeSource};

/// Read the declaration and the tolerance history from the head tree and run the gate.
///
/// # Errors
/// [`GateError`] when the trees cannot be read, the declaration is absent or invalid, the
/// history is invalid, or a metric file is invalid.
pub fn run(
    source: &dyn TreeSource,
    gate_path: &str,
    history_path: &str,
    base_metrics: Option<&MetricSet>,
    head_metrics: Option<&MetricSet>,
) -> Result<MlReport, GateError> {
    let text = |path: &str| -> Result<Option<String>, GateError> {
        match source.read(Side::Head, path)? {
            None => Ok(None),
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| GateError::Declaration(format!("{path} is not UTF-8"))),
        }
    };
    let declaration = text(gate_path)?
        .ok_or_else(|| GateError::Declaration(format!("{gate_path} is not in the head tree")))?;
    let gate = MlGate::parse(&declaration).map_err(GateError::Declaration)?;
    let book = match text(history_path)? {
        Some(history) => ToleranceBook::parse(&history).map_err(GateError::History)?,
        None => ToleranceBook::empty(),
    };
    check(source, &gate, &book, base_metrics, head_metrics)
}
