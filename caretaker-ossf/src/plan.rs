//! Desired-state plan for OpenSSF Scorecard compliance.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::assets::{default_branch_ruleset_payload, rust_service_files, RepoIdentity, RULESET_NAME};

/// A computed compliance plan: files to ensure on a branch plus the
/// default-branch ruleset to upsert once the files merge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompliancePlan {
    pub ruleset_name: String,
    pub files: Vec<crate::assets::FileWrite>,
    pub ruleset: Value,
}

impl CompliancePlan {
    /// Compute the plan for a Rust service repository.
    pub fn rust_service(identity: &RepoIdentity) -> Result<Self, crate::error::OssfError> {
        Ok(Self {
            ruleset_name: RULESET_NAME.to_owned(),
            files: rust_service_files(identity)?,
            ruleset: default_branch_ruleset_payload(),
        })
    }

    /// Serialise for `caretakerctl ossf plan` output / daemon transport.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Rebuild from plan JSON.
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }
}
