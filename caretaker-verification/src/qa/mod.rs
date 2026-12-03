//! QA checks: visual regression, accessibility audits, passive web-security
//! scans. See `docs/qa-checks.md`.
//!
//! * [`ingest`] — parse producer output into the normalised report.
//! * [`producer`] — run an allowlisted producer as a subprocess.
//! * [`gate`] — policy, suppressions and the pure evaluation function.
//! * [`check`] — orchestration: acquire, evaluate, derive records/evidence.

pub mod check;
pub mod gate;
pub mod ingest;
pub mod merge_base;
pub mod producer;
pub mod task;

pub use check::{
    effective_policy_digest, errored_outcome, evidence_for, outcome_from_report, run_qa_check,
    run_qa_check_failing_closed, AcquisitionMode, QaCheckConfig, QaCheckContext, QaCheckOutcome,
    QaChecksFile, QaError,
};
pub use gate::{
    evaluate, A11yGate, BaselineDecisions, DriftMode, GateError, QaEvaluation, QaGatePolicy, SecurityGate,
    SuppressionEntry, SuppressionSet, UnreviewedMode, VisualGate, VisualGateEntry, VisualOutcome,
};
pub use ingest::{parse_report, IngestError, IngestOptions, ManifestIndex, ReportFormat};
pub use producer::{
    run_producer, ExecutableId, ExecutableSpec, ProducerAllowlist, ProducerError, ProducerOutput,
    ProducerRequest,
};
