//! Policy state — the policy engine's view of a `Change`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::digest::Digest;

/// The policy verdict on a particular `Change`. Pairs with a
/// `PolicyState::decision_at` timestamp; a decision is *valid only* until
/// its policy digest rotates or its decision_at age exceeds policy TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Pending,
    Allow,
    Warn,
    Deny,
    ExceptionRequired,
    ExceptionGranted,
    Expired,
}

/// A bounded-time waiver. Stored on the change aggregate. Bound by the
/// `evaluation_subject_digest`, so a moving base SHA invalidates it
/// automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exception {
    pub granted_by: String,
    pub reason: String,
    pub ticket: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionExpiry {
    pub expires_at: DateTime<Utc>,
    pub auto_reopen: bool,
}

/// The current policy picture for a `Change`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyState {
    pub policy_revision: Option<Digest>,
    pub decision: PolicyDecision,
    pub reasons: Vec<String>,
    pub required_approvals: u32,
    pub exceptions: Vec<Exception>,
    pub decision_at: Option<DateTime<Utc>>,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            policy_revision: None,
            decision: PolicyDecision::Pending,
            reasons: Vec::new(),
            required_approvals: 0,
            exceptions: Vec::new(),
            decision_at: None,
        }
    }
}

/// A digest-only summary used in PR/MR bodies and dashboard responses —
/// no internal policy decisions leak through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySummary {
    pub policy_revision: Option<Digest>,
    pub decision: PolicyDecision,
    pub reasons: Vec<String>,
}
