//! `runner-protocol` — the native, typed job-lease wire format.
//!
//! ## Why not GitHub Actions/GitLab CI protocol emulation
//!
//! The obvious alternative design was to make this crate speak GitHub Actions' and GitLab's own
//! runner-registration protocols directly, so existing `.github/workflows`/`.gitlab-ci.yml` files
//! would "just work" unmodified. That was rejected: those protocols carry a large amount of
//! platform-specific surface (marketplace actions, `uses:`/`with:`, GitHub's own runner
//! heartbeat/message-queue implementation details) that has nothing to do with *running a job
//! safely* — the actual problem this workspace exists to solve. Emulating all of it means this
//! crate's job graph forever chases two external platforms' evolving behavior instead of staying
//! small enough to reason about.
//!
//! The chosen design instead: [`JobSpec`] is this workspace's own typed job graph — image,
//! command, trust class, network policy, resource limits, nothing GitHub/GitLab-specific. A
//! GitHub/GitLab **importer** (not built in this crate, and not yet built at all) is a separate,
//! later translation layer: it parses their YAML and produces `JobSpec`s, the same way a compiler
//! frontend lowers a source language into a smaller IR. Everything downstream of `JobSpec`
//! (leasing, execution, results) never needs to know which frontend produced it.
//!
//! ## What's here
//!
//! - [`job`] — [`JobSpec`] and what it's built from ([`job::TrustClass`], [`job::NetworkPolicy`],
//!   [`job::ResourceLimits`]).
//! - [`lease`] — [`lease::JobLease`], a `JobSpec` bound to one runner for a bounded time window.
//! - [`result`] — [`result::JobResult`]/[`result::JobOutcome`], what happened when a leased job ran.
//! - [`capabilities`] — [`capabilities::RunnerCapabilities`], what a runner daemon advertises it
//!   can execute.
//! - [`envelope`] — [`envelope::SignedEnvelope`], the minimal HMAC-signed wrapper anything
//!   crossing the runner ↔ control-plane boundary rides inside.

pub mod capabilities;
pub mod envelope;
pub mod job;
pub mod lease;
pub mod result;

pub use capabilities::RunnerCapabilities;
pub use caretaker_domain::run_submission::{
    ExperimentRunId, RunOwnership, SubmissionProject, SubmissionScope, SubmissionTenant,
    SubmittedJob,
};
pub use envelope::{sign, verify, EnvelopeError, SignedEnvelope};
pub use job::{
    JobId, JobSpec, JobSpecError, NetworkPolicy, ResourceLimits, SourceSpec, TrustClass,
};
pub use lease::{JobLease, LeaseId};
pub type JobSubmission = SubmittedJob<JobSpec>;
pub use result::{JobOutcome, JobOutput, JobResult, OutputArtifact, STDOUT_TAIL_MAX_BYTES};
