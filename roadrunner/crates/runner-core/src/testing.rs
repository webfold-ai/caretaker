//! Shared test fixtures for `runner-core`'s own tests and every dependent executor crate's tests
//! (`executor-oci` and later `executor-buildkit`/`executor-microvm`). Not `#[cfg(test)]`: a
//! dependent crate's `tests/*.rs` compiles against `runner-core` as an ordinary external
//! dependency, so `#[cfg(test)]` items here would be invisible to it — same reasoning as
//! `lore_auth::testing` in the `lore` workspace.

use chrono::Utc;
use runner_protocol::{
    JobId, JobLease, JobSpec, LeaseId, NetworkPolicy, ResourceLimits, TrustClass,
};

/// A minimal, valid [`JobLease`] for `executor` (e.g. `"oci"`), running `echo hi` in
/// `alpine:3.20`, trusted, no network, no resource limits, no timeout. Callers that need a
/// specific field different from this default should mutate the returned lease directly — this
/// is a starting point, not a builder.
#[must_use]
pub fn test_lease(executor: &str) -> JobLease {
    let job = JobSpec {
        job_id: JobId::new(),
        executor: executor.to_string(),
        image: "alpine:3.20".to_string(),
        command: vec!["echo".to_string(), "hi".to_string()],
        env: Vec::new(),
        workdir: None,
        trust_class: TrustClass::Trusted,
        network: NetworkPolicy::None,
        resources: ResourceLimits::default(),
        timeout_secs: Some(60),
        source: None,
    };
    JobLease {
        run_binding: None,
        lease_id: LeaseId::new(),
        job,
        runner_id: "test-runner".to_string(),
        granted_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::seconds(300),
    }
}
