//! A granted right to run a [`JobSpec`] — what a runner daemon gets back from polling the
//! control plane, and what it hands to an [`Executor`](crate) (via `runner-core`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::job::JobSpec;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LeaseId(pub Uuid);

impl LeaseId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for LeaseId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for LeaseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A job bound to one runner for a bounded time window. `expires_at` exists so a control plane
/// can safely re-offer the job to a different runner if this one disappears mid-run (crash, host
/// death) without needing a separate heartbeat protocol for the common case — a runner that's
/// still alive and working renews before `expires_at`; see `runner-core`'s daemon loop for the
/// renewal call site.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobLease {
    pub lease_id: LeaseId,
    pub job: JobSpec,
    /// Verified submission metadata; never recovered from workload output or image labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_binding: Option<crate::RunOwnership>,
    pub runner_id: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl JobLease {
    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::{JobId, NetworkPolicy, ResourceLimits, TrustClass};

    fn lease(expires_at: DateTime<Utc>) -> JobLease {
        JobLease {
            run_binding: None,
            lease_id: LeaseId::new(),
            job: JobSpec {
                job_id: JobId::new(),
                executor: "oci".to_string(),
                image: "alpine:3.20".to_string(),
                command: vec!["true".to_string()],
                env: Vec::new(),
                workdir: None,
                trust_class: TrustClass::Trusted,
                network: NetworkPolicy::None,
                resources: ResourceLimits::default(),
                timeout_secs: None,
                source: None,
            },
            runner_id: "runner-1".to_string(),
            granted_at: Utc::now(),
            expires_at,
        }
    }

    #[test]
    fn a_lease_past_its_expiry_reports_expired() {
        let l = lease(Utc::now() - chrono::Duration::seconds(1));
        assert!(l.is_expired(Utc::now()));
    }

    #[test]
    fn a_lease_with_future_expiry_reports_not_expired() {
        let l = lease(Utc::now() + chrono::Duration::seconds(60));
        assert!(!l.is_expired(Utc::now()));
    }
}
