//! What to run — `JobSpec` and the pieces it's built from. Deliberately small and typed, not a
//! shell script blob: an executor branches on `trust_class`/`network` to decide sandboxing, which
//! it cannot do safely if those are buried inside opaque `command` text.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unique per job. `Uuid` (v7 — time-ordered, sorts naturally in storage) rather than a ULID
/// string: one less string-parsing failure mode, and `uuid` is already a workspace dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JobId(pub Uuid);

impl JobId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for JobId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for JobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Whether a job's inputs (source, base image, build args) have been reviewed, or come from an
/// untrusted party (a fork PR, an unreviewed pipeline change). Drives sandboxing defaults —
/// `executor-oci`'s "no egress by default for untrusted work" reads this field directly, it does
/// not infer trust from anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustClass {
    Trusted,
    Untrusted,
}

/// Network egress policy for a job's sandbox.
///
/// `None` is the default for [`TrustClass::Untrusted`] jobs — see [`JobSpec::default_network_for`].
/// `Allowlist` and `Unrestricted` both require an explicit, reviewed opt-in; nothing in this
/// crate ever upgrades a job's network access on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum NetworkPolicy {
    /// No network access at all — Docker's `--network none`.
    None,
    /// Egress permitted only to these hosts. What "enforce" means is an executor concern (an
    /// egress proxy, firewall rules, DNS allow-list); this crate only carries the declared list.
    Allowlist(Vec<String>),
    /// No restriction. Requires the job to be [`TrustClass::Trusted`] — see
    /// [`JobSpec::validate`].
    Unrestricted,
}

/// Resource limits translated fairly directly to `docker create`'s own flags
/// (`-m`/`--cpus`/`--cpuset-cpus`) by `executor-oci` — see that crate for the exact mapping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Bytes. `None` means no memory limit.
    pub memory_limit_bytes: Option<u64>,
    /// Fraction of CPU cores (Docker's `--cpus`, e.g. `2.0` = two cores, `0.5` = half a core).
    pub cpu_limit: Option<f32>,
    /// Inclusive CPU index range (Docker's `--cpuset-cpus`), e.g. `0..=1`.
    pub cpuset_cpus: Option<(usize, usize)>,
}

/// The typed job graph this workspace's native protocol actually speaks. A GitHub/GitLab YAML
/// importer (deliberately not built here — see the crate doc) translates `.gitlab-ci.yml`/
/// workflow YAML into one or more of these; this type never grows GitHub Actions-specific fields
/// (`uses:`, `with:`, marketplace action refs) to accommodate that translation — the importer's
/// job is to resolve those down to a `command` + `image` this crate already understands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobSpec {
    pub job_id: JobId,
    /// Wire name of the executor kind this job needs, matching
    /// [`crate::capabilities::RunnerCapabilities::executors`]'s entries (e.g. `"oci"`,
    /// `"buildkit"`). A string for the same reason `RunnerCapabilities::executors` is: this crate
    /// doesn't own the closed set of executor kinds that will ever exist.
    pub executor: String,
    /// OCI image reference the job runs against.
    pub image: String,
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
    /// Relative to the job's mounted source directory; `None` means the source root.
    pub workdir: Option<String>,
    pub trust_class: TrustClass,
    pub network: NetworkPolicy,
    pub resources: ResourceLimits,
    /// Seconds. `None` means no timeout — an executor may still impose its own ceiling.
    pub timeout_secs: Option<u64>,
}

/// What went wrong constructing or validating a [`JobSpec`].
#[derive(Debug, thiserror::Error)]
pub enum JobSpecError {
    #[error("job image must not be empty")]
    EmptyImage,
    #[error("job command must not be empty")]
    EmptyCommand,
    #[error("job executor kind must not be empty")]
    EmptyExecutor,
    #[error("untrusted jobs cannot request NetworkPolicy::Unrestricted")]
    UnrestrictedNetworkOnUntrustedJob,
}

impl JobSpec {
    /// The network policy an untrusted job gets when nothing overrides it: `None` (no egress).
    /// Trusted jobs default to `None` too — network access is always an opt-in, trust only
    /// changes what opting in is *allowed to* request, per [`Self::validate`].
    #[must_use]
    pub fn default_network_for(_trust_class: TrustClass) -> NetworkPolicy {
        NetworkPolicy::None
    }

    /// Reject specs that can't be executed safely: an empty image/command, or an untrusted job
    /// requesting unrestricted network. Executors call this before `prepare` rather than
    /// re-deriving the same checks — see `executor-oci::run` for the call site.
    pub fn validate(&self) -> Result<(), JobSpecError> {
        if self.executor.trim().is_empty() {
            return Err(JobSpecError::EmptyExecutor);
        }
        if self.image.trim().is_empty() {
            return Err(JobSpecError::EmptyImage);
        }
        if self.command.is_empty() {
            return Err(JobSpecError::EmptyCommand);
        }
        if self.trust_class == TrustClass::Untrusted && self.network == NetworkPolicy::Unrestricted
        {
            return Err(JobSpecError::UnrestrictedNetworkOnUntrustedJob);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(trust: TrustClass, network: NetworkPolicy) -> JobSpec {
        JobSpec {
            job_id: JobId::new(),
            executor: "oci".to_string(),
            image: "alpine:3.20".to_string(),
            command: vec!["echo".to_string(), "hi".to_string()],
            env: Vec::new(),
            workdir: None,
            trust_class: trust,
            network,
            resources: ResourceLimits::default(),
            timeout_secs: Some(60),
        }
    }

    #[test]
    fn a_trusted_job_may_request_unrestricted_network() {
        spec(TrustClass::Trusted, NetworkPolicy::Unrestricted)
            .validate()
            .expect("trusted + unrestricted must validate");
    }

    #[test]
    fn an_untrusted_job_cannot_request_unrestricted_network() {
        let err = spec(TrustClass::Untrusted, NetworkPolicy::Unrestricted)
            .validate()
            .expect_err("untrusted + unrestricted must be rejected");
        assert!(matches!(
            err,
            JobSpecError::UnrestrictedNetworkOnUntrustedJob
        ));
    }

    #[test]
    fn an_untrusted_job_with_no_network_validates() {
        spec(TrustClass::Untrusted, NetworkPolicy::None)
            .validate()
            .expect("untrusted + none must validate");
    }

    #[test]
    fn empty_image_is_rejected() {
        let mut s = spec(TrustClass::Trusted, NetworkPolicy::None);
        s.image = String::new();
        assert!(matches!(s.validate(), Err(JobSpecError::EmptyImage)));
    }

    #[test]
    fn empty_command_is_rejected() {
        let mut s = spec(TrustClass::Trusted, NetworkPolicy::None);
        s.command.clear();
        assert!(matches!(s.validate(), Err(JobSpecError::EmptyCommand)));
    }

    #[test]
    fn empty_executor_is_rejected() {
        let mut s = spec(TrustClass::Trusted, NetworkPolicy::None);
        s.executor = String::new();
        assert!(matches!(s.validate(), Err(JobSpecError::EmptyExecutor)));
    }

    #[test]
    fn job_ids_are_unique_and_time_ordered() {
        let a = JobId::new();
        let b = JobId::new();
        assert_ne!(a, b);
        assert!(b.0.as_bytes() >= a.0.as_bytes(), "v7 UUIDs should sort by creation order");
    }
}
