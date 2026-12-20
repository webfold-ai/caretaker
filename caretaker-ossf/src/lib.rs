//! `caretaker-ossf` — OpenSSF Scorecard compliance for the fleet.
//!
//! One call closes every check that a repository's *contents* can close:
//! it computes a desired state (canonical pinned workflows, CodeQL,
//! cargo-fuzz, signed keyless releases with SLSA provenance, CODEOWNERS,
//! dependabot), renders it per-repo, applies it over any [`ForgeAdapter`],
//! and upserts the full default-branch protection ruleset that the
//! Branch-Protection check scores.
//!
//! # What stays manual
//!
//! Four checks cannot be closed by repo contents and are intentionally
//! out of scope for automation:
//!
//! - **Maintained** — time-gated (repository younger than 90 days).
//! - **Contributors** — requires genuine contributors from multiple
//!   organisations.
//! - **Code-Review / CI-Tests partials** — need approved human changesets
//!   to accumulate; the ruleset enforces the review requirement so they
//!   converge as PRs merge.
//! - **CII-Best-Practices** — a human earns the badge at
//!   <https://bestpractices.coreinfrastructure.org>; the badge survey
//!   cannot be filed by the daemon.

#![forbid(unsafe_code)]

pub mod apply;
pub mod assets;
pub mod error;
pub mod evidence;
pub mod plan;
pub mod policy;
pub mod posture;
pub mod report;
mod template_table;

pub use apply::{apply, compliance_branch_name, AppliedSummary};
pub use assets::{
    default_branch_ruleset_payload, rust_service_files, unrendered_placeholders, RepoIdentity,
    PROFILE_TARGET_CHECKS, RULESET_NAME,
};
pub use error::OssfError;
pub use plan::CompliancePlan;
pub use policy::SsdlcTier;
pub use report::{
    fetch_scorecard, measure, FileState, FleetReport, RepoCompliance, RulesetState, ScorecardSnapshot,
};
