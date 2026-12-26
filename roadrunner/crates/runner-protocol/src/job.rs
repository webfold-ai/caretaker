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
    /// Egress permitted only to these destinations: `host` (port 443) or `host:port`, exact match, no
    /// wildcards. `executor-oci` enforces it with `egress-proxy` (a CONNECT-only, deny-by-default proxy);
    /// this crate only carries the declared list.
    ///
    /// A struct variant, not a newtype: serde cannot serialise an internally tagged newtype
    /// variant that wraps a sequence, so `Allowlist(Vec<String>)` could never be put on the wire.
    Allowlist { hosts: Vec<String> },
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

/// Where a job's source comes from: a repository pinned to an immutable commit. A branch or tag
/// is never accepted here -- the control plane resolves it first -- so a job's inputs cannot
/// change between lease and execution (reproducibility: the same pin builds the same thing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpec {
    /// `https://` remote. Other schemes (`ssh`, `git`, `file`) are refused.
    pub repo_url: String,
    /// 40 lowercase hex characters.
    pub commit: String,
    /// Directory inside the repository the job's workdir is rooted at; empty for the root.
    #[serde(default)]
    pub subdir: String,
}

impl SourceSpec {
    pub fn validate(&self) -> Result<(), JobSpecError> {
        let c = &self.commit;
        if c.len() != 40
            || !c
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(JobSpecError::BadSource(format!(
                "commit must be 40 lowercase hex, got {c:?}"
            )));
        }
        if !self.repo_url.starts_with("https://") || self.repo_url.contains(char::is_whitespace) {
            return Err(JobSpecError::BadSource(format!(
                "repo_url must be an https:// URL, got {:?}",
                self.repo_url
            )));
        }
        if !is_safe_relative_path(&self.subdir) {
            return Err(JobSpecError::BadSource(format!(
                "subdir must be relative with no `..`, got {:?}",
                self.subdir
            )));
        }
        Ok(())
    }
}

/// A relative path with no `..` segment and no leading `/` (the empty path is the root).
#[must_use]
pub fn is_safe_relative_path(p: &str) -> bool {
    !p.starts_with('/') && !p.contains('\0') && p.split('/').all(|seg| seg != "..")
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
    /// The source the job runs against. `None` keeps the old behaviour: the command runs in the
    /// image with nothing mounted.
    #[serde(default)]
    pub source: Option<SourceSpec>,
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
    #[error("invalid job source: {0}")]
    BadSource(String),
    #[error("workdir must be relative with no `..` (got {0:?})")]
    BadWorkdir(String),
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
        if let Some(w) = &self.workdir {
            if !is_safe_relative_path(w) {
                return Err(JobSpecError::BadWorkdir(w.clone()));
            }
        }
        if let Some(src) = &self.source {
            src.validate()?;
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
            source: None,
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

    fn pinned_source() -> SourceSpec {
        SourceSpec {
            repo_url: "https://github.com/acme/site.git".to_string(),
            commit: "a".repeat(40),
            subdir: String::new(),
        }
    }

    #[test]
    fn a_pinned_https_source_validates() {
        let mut s = spec(TrustClass::Untrusted, NetworkPolicy::None);
        s.source = Some(pinned_source());
        s.validate().expect("pinned https source must validate");
    }

    #[test]
    fn a_branch_name_is_not_a_source_pin() {
        let mut s = spec(TrustClass::Trusted, NetworkPolicy::None);
        let mut src = pinned_source();
        src.commit = "main".to_string();
        s.source = Some(src);
        assert!(matches!(s.validate(), Err(JobSpecError::BadSource(_))));
    }

    #[test]
    fn non_https_remotes_are_refused() {
        for url in [
            "git@github.com:acme/site.git",
            "file:///etc",
            "ssh://x/y",
            "http://x/y",
            "https://x/y z",
        ] {
            let mut s = spec(TrustClass::Trusted, NetworkPolicy::None);
            let mut src = pinned_source();
            src.repo_url = url.to_string();
            s.source = Some(src);
            assert!(
                matches!(s.validate(), Err(JobSpecError::BadSource(_))),
                "{url}"
            );
        }
    }

    #[test]
    fn path_escapes_in_subdir_and_workdir_are_refused() {
        for bad in ["/etc", "../x", "a/../../b"] {
            let mut s = spec(TrustClass::Trusted, NetworkPolicy::None);
            let mut src = pinned_source();
            src.subdir = bad.to_string();
            s.source = Some(src);
            assert!(
                matches!(s.validate(), Err(JobSpecError::BadSource(_))),
                "subdir {bad}"
            );

            let mut s = spec(TrustClass::Trusted, NetworkPolicy::None);
            s.workdir = Some(bad.to_string());
            assert!(
                matches!(s.validate(), Err(JobSpecError::BadWorkdir(_))),
                "workdir {bad}"
            );
        }
    }

    #[test]
    fn every_network_policy_round_trips_through_json() {
        for p in [
            NetworkPolicy::None,
            NetworkPolicy::Allowlist {
                hosts: vec!["registry.npmjs.org".to_string()],
            },
            NetworkPolicy::Unrestricted,
        ] {
            let json = serde_json::to_string(&p).expect("every policy must serialise");
            let back: NetworkPolicy = serde_json::from_str(&json).expect("and deserialise");
            assert_eq!(back, p, "{json}");
        }
        assert_eq!(
            serde_json::to_string(&NetworkPolicy::Allowlist {
                hosts: vec!["a".to_string()]
            })
            .expect("json"),
            r#"{"kind":"allowlist","hosts":["a"]}"#
        );
    }

    #[test]
    fn a_spec_without_a_source_field_still_deserialises() {
        let json = r#"{"job_id":"01890a5d-ac96-7ab2-80e8-0d2b5a8e4c11","executor":"oci","image":"alpine:3.20",
            "command":["true"],"env":[],"workdir":null,"trust_class":"trusted","network":{"kind":"none"},
            "resources":{},"timeout_secs":null}"#;
        let s: JobSpec = serde_json::from_str(json).expect("old specs must keep working");
        assert!(s.source.is_none());
    }

    #[test]
    fn a_legacy_signed_job_verifies_as_an_unbound_submission() {
        let original = spec(TrustClass::Trusted, NetworkPolicy::None);
        let signed = crate::sign(original.clone(), b"synthetic-test-key").unwrap();
        let bytes = serde_json::to_vec(&signed).unwrap();
        let submission: crate::SignedEnvelope<crate::JobSubmission> =
            serde_json::from_slice(&bytes).unwrap();
        crate::verify(&submission, b"synthetic-test-key").unwrap();
        assert_eq!(submission.payload.job, original);
        assert!(submission.payload.run_binding.is_none());
        // The old worker can also verify new unbound producers byte for byte.
        let bytes =
            serde_json::to_vec(&crate::sign(submission.payload, b"synthetic-test-key").unwrap())
                .unwrap();
        let legacy: crate::SignedEnvelope<JobSpec> = serde_json::from_slice(&bytes).unwrap();
        crate::verify(&legacy, b"synthetic-test-key").unwrap();
    }

    #[test]
    fn job_ids_are_unique_and_time_ordered() {
        let a = JobId::new();
        let b = JobId::new();
        assert_ne!(a, b);
        assert!(
            b.0.as_bytes() >= a.0.as_bytes(),
            "v7 UUIDs should sort by creation order"
        );
    }
}
