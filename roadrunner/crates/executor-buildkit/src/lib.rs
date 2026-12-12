//! `executor-buildkit` -- build a pinned commit into an OCI image with `docker buildx build`.
//!
//! This is the `source -> image` half of the pipeline (`saga-pipeline`'s Build stage on the
//! docker lane). It runs against the host's BuildKit through the `docker buildx` CLI, so it
//! shares the docker lane's trust model: **only trusted jobs are accepted**. Untrusted builds
//! (fork PRs) need an isolated lane (youki / microVM), not a shared daemon, and are refused here
//! rather than quietly downgraded.
//!
//! ## Job shape
//!
//! - `executor` = `"buildkit"`, `command` = anything non-empty (e.g. `["build"]`; it is not run).
//! - `source` is **required**: the pinned commit to build (fetched by `runner_core::source`).
//! - `image` is the **destination reference** (`registry.example/acme/site:abc123`), not a base
//!   image. It is validated as a safe docker identifier.
//! - Options ride in `env` as `BUILD_*`; any other `BUILD_*` key is an error (typos fail closed):
//!   `BUILD_FILE` (default `Dockerfile`, relative to the build context), `BUILD_TARGET`,
//!   `BUILD_PLATFORM`, `BUILD_BUILDER`, `BUILD_PUSH` (`1`/`true` to push), and
//!   `BUILD_ARG_<NAME>=<value>` for `--build-arg`. Other `env` entries are ignored: they are the
//!   job's runtime environment, and nothing but explicit `BUILD_ARG_*` reaches the image build.
//!   (Build args are visible in image history; never put secrets in them.)
//! - `NetworkPolicy::None` and `Allowlist` run `RUN` steps with `--network=none` (allowlist is
//!   not enforceable yet, so it is treated as none, the stricter reading); `Unrestricted` leaves
//!   the default.
//!
//! ## Output
//!
//! A pushed build returns an `oci-image` artifact addressed by the **registry digest** BuildKit
//! reports, and requests SBOM and `mode=max` provenance attestations (they ride in the pushed
//! index; this executor does not yet fetch or sign them). A local build (`BUILD_PUSH` unset)
//! returns an `oci-image-local` artifact addressed by the image config digest, which is not a
//! registry digest and must not be published.
//!
//! ## Not here yet
//!
//! Cache scoping by `(repo, trust, lockfile hash, toolchain)`; SBOM/provenance digests in the
//! result; signing; a rootless or microVM BuildKit. Nothing in this crate has run against a live
//! daemon: the pure parts (argument building, option parsing, metadata parsing) are unit-tested.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::Utc;
use runner_core::docker_ref::is_safe_docker_identifier;
use runner_core::{EventSink, Executor, ExecutorError, PreparedJob};
use runner_protocol::{
    JobLease, JobOutcome, JobOutput, JobResult, JobSpec, NetworkPolicy, OutputArtifact, TrustClass,
};

/// Parsed `BUILD_*` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOptions {
    pub file: String,
    pub target: Option<String>,
    pub platform: Option<String>,
    pub builder: Option<String>,
    pub push: bool,
    pub build_args: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildkitError {
    #[error("buildkit jobs need a `source`")]
    NoSource,
    #[error("untrusted builds are refused on the shared buildkit daemon; use an isolated lane")]
    Untrusted,
    #[error("destination {0:?} is not a safe image reference")]
    BadDestination(String),
    #[error("unknown build option {0:?}")]
    UnknownOption(String),
    #[error("bad value for {key}: {value:?}")]
    BadValue { key: &'static str, value: String },
    #[error("bad build arg name {0:?}")]
    BadArgName(String),
    #[error("build metadata is not valid JSON: {0}")]
    BadMetadata(String),
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_platform(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'/' | b',' | b'.' | b'-')
        })
}

impl BuildOptions {
    pub fn from_env(env: &[(String, String)]) -> Result<Self, BuildkitError> {
        let mut o = Self {
            file: "Dockerfile".to_string(),
            target: None,
            platform: None,
            builder: None,
            push: false,
            build_args: Vec::new(),
        };
        for (k, v) in env {
            let Some(rest) = k.strip_prefix("BUILD_") else {
                continue;
            };
            if let Some(name) = rest.strip_prefix("ARG_") {
                let valid = name
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !valid {
                    return Err(BuildkitError::BadArgName(name.to_string()));
                }
                o.build_args.push((name.to_string(), v.clone()));
                continue;
            }
            match rest {
                "FILE"
                    if runner_protocol::job::is_safe_relative_path(v)
                        && !v.is_empty()
                        && !v.starts_with('-') =>
                {
                    o.file = v.clone();
                }
                "TARGET" if is_name(v) => o.target = Some(v.clone()),
                "PLATFORM" if is_platform(v) => o.platform = Some(v.clone()),
                "BUILDER" if is_name(v) => o.builder = Some(v.clone()),
                "PUSH" if matches!(v.as_str(), "1" | "true" | "0" | "false") => {
                    o.push = matches!(v.as_str(), "1" | "true");
                }
                "FILE" => {
                    return Err(BuildkitError::BadValue {
                        key: "BUILD_FILE",
                        value: v.clone(),
                    })
                }
                "TARGET" => {
                    return Err(BuildkitError::BadValue {
                        key: "BUILD_TARGET",
                        value: v.clone(),
                    })
                }
                "PLATFORM" => {
                    return Err(BuildkitError::BadValue {
                        key: "BUILD_PLATFORM",
                        value: v.clone(),
                    })
                }
                "BUILDER" => {
                    return Err(BuildkitError::BadValue {
                        key: "BUILD_BUILDER",
                        value: v.clone(),
                    })
                }
                "PUSH" => {
                    return Err(BuildkitError::BadValue {
                        key: "BUILD_PUSH",
                        value: v.clone(),
                    })
                }
                _ => return Err(BuildkitError::UnknownOption(k.clone())),
            }
        }
        Ok(o)
    }
}

/// Everything needed to run one build, computed and validated before any process starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPlan {
    pub destination: String,
    pub options: BuildOptions,
    /// Full `docker` argv (without the leading `docker`).
    pub args: Vec<String>,
}

impl BuildPlan {
    /// Validate `job` and build the `docker buildx build` argv for `context` (the checked-out
    /// source plus its `subdir`) and a `metadata` file path.
    pub fn new(job: &JobSpec, context: &Path, metadata: &Path) -> Result<Self, BuildkitError> {
        if job.source.is_none() {
            return Err(BuildkitError::NoSource);
        }
        if job.trust_class != TrustClass::Trusted {
            return Err(BuildkitError::Untrusted);
        }
        if !is_safe_docker_identifier(&job.image) {
            return Err(BuildkitError::BadDestination(job.image.clone()));
        }
        let options = BuildOptions::from_env(&job.env)?;

        let mut args = vec!["buildx".to_string(), "build".to_string()];
        if let Some(b) = &options.builder {
            args.push(format!("--builder={b}"));
        }
        args.push(format!("--metadata-file={}", metadata.display()));
        args.push(format!("--file={}", options.file));
        args.push(format!("--tag={}", job.image));
        if let Some(t) = &options.target {
            args.push(format!("--target={t}"));
        }
        if let Some(p) = &options.platform {
            args.push(format!("--platform={p}"));
        }
        for (k, v) in &options.build_args {
            args.push(format!("--build-arg={k}={v}"));
        }
        if options.push {
            // Attestations ride in the pushed index; the local docker store cannot hold them.
            args.push("--provenance=mode=max".to_string());
            args.push("--sbom=true".to_string());
            args.push("--push".to_string());
        } else {
            args.push("--provenance=false".to_string());
            args.push("--sbom=false".to_string());
            args.push("--load".to_string());
        }
        if !matches!(job.network, NetworkPolicy::Unrestricted) {
            args.push("--network=none".to_string());
        }
        args.push(context.display().to_string());
        Ok(Self {
            destination: job.image.clone(),
            options,
            args,
        })
    }
}

/// What `--metadata-file` told us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildMetadata {
    /// Registry manifest digest (pushed builds).
    pub image_digest: Option<String>,
    /// Image config digest / image ID (always present for a successful image build).
    pub config_digest: Option<String>,
}

pub fn parse_metadata(raw: &str) -> Result<BuildMetadata, BuildkitError> {
    let v: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| BuildkitError::BadMetadata(e.to_string()))?;
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    Ok(BuildMetadata {
        image_digest: get("containerimage.digest"),
        config_digest: get("containerimage.config.digest"),
    })
}

/// `registry/repo:tag` or `registry/repo@sha256:..` -> `registry/repo`.
#[must_use]
pub fn repo_without_tag(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or(image);
    match image.rfind(':') {
        Some(i) if !image[i + 1..].contains('/') => &image[..i],
        _ => image,
    }
}

fn is_sha256(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Turn a finished build's metadata into the job's artifacts.
#[must_use]
pub fn artifacts_for(plan: &BuildPlan, meta: &BuildMetadata) -> Result<JobOutput, String> {
    if plan.options.push {
        let digest = meta
            .image_digest
            .as_deref()
            .filter(|d| is_sha256(d))
            .ok_or("buildx did not report a registry digest for the pushed image")?;
        Ok(JobOutput {
            artifacts: vec![OutputArtifact {
                kind: "oci-image".to_string(),
                uri: format!("{}@{digest}", repo_without_tag(&plan.destination)),
                digest: digest.to_string(),
            }],
            ..JobOutput::default()
        })
    } else {
        let digest = meta
            .config_digest
            .as_deref()
            .filter(|d| is_sha256(d))
            .ok_or("buildx did not report an image id for the local image")?;
        Ok(JobOutput {
            artifacts: vec![OutputArtifact {
                kind: "oci-image-local".to_string(),
                uri: plan.destination.clone(),
                digest: digest.to_string(),
            }],
            ..JobOutput::default()
        })
    }
}

struct Prepared {
    plan: BuildPlan,
    timeout: Option<std::time::Duration>,
    context: PathBuf,
    metadata: PathBuf,
    // Held so both directories live until `cleanup`.
    _workspace: tempfile::TempDir,
    _scratch: tempfile::TempDir,
}

#[derive(Default)]
pub struct BuildkitExecutor;

impl BuildkitExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Executor for BuildkitExecutor {
    fn kind(&self) -> &'static str {
        "buildkit"
    }

    async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
        let job = &lease.job;
        job.validate()
            .map_err(|e| ExecutorError::InvalidSpec(e.to_string()))?;
        let src = job
            .source
            .as_ref()
            .ok_or_else(|| ExecutorError::InvalidSpec(BuildkitError::NoSource.to_string()))?;

        let scratch = tempfile::Builder::new()
            .prefix("lore-bk-")
            .tempdir()
            .map_err(|e| ExecutorError::PrepareFailed(format!("scratch dir: {e}")))?;
        let metadata = scratch.path().join("metadata.json");
        let workspace = runner_core::source::checkout_to_tempdir(src, false)
            .await
            .map_err(|e| ExecutorError::PrepareFailed(format!("source checkout: {e}")))?;
        let context = if src.subdir.trim_matches('/').is_empty() {
            workspace.path().to_path_buf()
        } else {
            workspace.path().join(src.subdir.trim_matches('/'))
        };
        let plan = BuildPlan::new(job, &context, &metadata)
            .map_err(|e| ExecutorError::InvalidSpec(e.to_string()))?;

        Ok(PreparedJob::new(
            lease.clone(),
            Prepared {
                plan,
                timeout: job.timeout_secs.map(std::time::Duration::from_secs),
                context,
                metadata,
                _workspace: workspace,
                _scratch: scratch,
            },
        ))
    }

    async fn run(
        &self,
        prepared: &PreparedJob,
        events: &dyn EventSink,
    ) -> Result<JobResult, ExecutorError> {
        let p = prepared.state::<Prepared>();
        let started_at = Utc::now();
        let mut cmd = tokio::process::Command::new("docker");
        cmd.args(&p.plan.args).current_dir(&p.context);
        events.emit_progress(&format!("building {}", p.plan.destination));

        let exit = runner_core::process::run_streaming(cmd, events, p.timeout)
            .await
            .map_err(|e| ExecutorError::RunFailed(format!("spawn docker buildx: {e}")))?;

        let (outcome, output) = if exit.timed_out {
            (JobOutcome::TimedOut, None)
        } else if exit.code != Some(0) {
            (JobOutcome::from_exit_code(exit.code.unwrap_or(-1)), None)
        } else {
            let meta = tokio::fs::read_to_string(&p.metadata)
                .await
                .map_err(|e| e.to_string())
                .and_then(|raw| parse_metadata(&raw).map_err(|e| e.to_string()));
            match meta.and_then(|m| artifacts_for(&p.plan, &m)) {
                Ok(out) => (JobOutcome::Succeeded, Some(out)),
                // A build that "succeeded" without telling us what it produced is not a success
                // the pipeline can act on.
                Err(reason) => (JobOutcome::Aborted { reason }, None),
            }
        };

        Ok(JobResult {
            job_id: prepared.lease.job.job_id,
            lease_id: prepared.lease.lease_id,
            outcome,
            started_at,
            finished_at: Utc::now(),
            output,
        })
    }

    async fn cleanup(&self, prepared: PreparedJob) -> Result<(), ExecutorError> {
        // Dropping the prepared state removes the checkout and scratch directories.
        drop(prepared);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use runner_protocol::{JobId, ResourceLimits, SourceSpec};

    use super::*;

    fn job(env: &[(&str, &str)]) -> JobSpec {
        JobSpec {
            job_id: JobId::new(),
            executor: "buildkit".to_string(),
            image: "registry.example/acme/site:abc123".to_string(),
            command: vec!["build".to_string()],
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            workdir: None,
            trust_class: TrustClass::Trusted,
            network: NetworkPolicy::None,
            resources: ResourceLimits::default(),
            timeout_secs: Some(600),
            source: Some(SourceSpec {
                repo_url: "https://github.com/acme/site.git".to_string(),
                commit: "a".repeat(40),
                subdir: String::new(),
            }),
        }
    }

    fn plan(env: &[(&str, &str)]) -> Result<BuildPlan, BuildkitError> {
        BuildPlan::new(&job(env), Path::new("/ctx"), Path::new("/meta.json"))
    }

    fn has(plan: &BuildPlan, arg: &str) -> bool {
        plan.args.iter().any(|a| a == arg)
    }

    #[test]
    fn a_local_build_loads_and_asks_for_no_attestations() {
        let p = plan(&[]).unwrap();
        assert_eq!(&p.args[..2], ["buildx", "build"]);
        for a in [
            "--load",
            "--provenance=false",
            "--sbom=false",
            "--file=Dockerfile",
            "--network=none",
            "--tag=registry.example/acme/site:abc123",
        ] {
            assert!(has(&p, a), "missing {a}: {:?}", p.args);
        }
        assert!(!has(&p, "--push"));
        assert_eq!(p.args.last().unwrap(), "/ctx");
    }

    #[test]
    fn a_pushed_build_asks_for_sbom_and_max_provenance() {
        let p = plan(&[("BUILD_PUSH", "1")]).unwrap();
        for a in ["--push", "--provenance=mode=max", "--sbom=true"] {
            assert!(has(&p, a), "missing {a}");
        }
        assert!(!has(&p, "--load"));
    }

    #[test]
    fn options_map_to_flags_as_single_arguments() {
        let p = plan(&[
            ("BUILD_FILE", "docker/Dockerfile.prod"),
            ("BUILD_TARGET", "runtime"),
            ("BUILD_PLATFORM", "linux/amd64,linux/arm64"),
            ("BUILD_BUILDER", "tc-builder"),
            ("BUILD_ARG_NODE_ENV", "production"),
            ("RUNTIME_ONLY", "ignored"),
        ])
        .unwrap();
        for a in [
            "--file=docker/Dockerfile.prod",
            "--target=runtime",
            "--platform=linux/amd64,linux/arm64",
            "--builder=tc-builder",
            "--build-arg=NODE_ENV=production",
        ] {
            assert!(has(&p, a), "missing {a}: {:?}", p.args);
        }
        assert!(
            !p.args.iter().any(|a| a.contains("RUNTIME_ONLY")),
            "non-BUILD env never reaches the build"
        );
    }

    #[test]
    fn a_value_cannot_break_out_into_another_flag() {
        // The value is glued to its flag with `=`, so even a hostile value stays one argument.
        let p = plan(&[("BUILD_ARG_X", "1 --privileged --push")]).unwrap();
        assert!(has(&p, "--build-arg=X=1 --privileged --push"));
        assert!(!has(&p, "--privileged"));
        assert!(!has(&p, "--push"));
    }

    #[test]
    fn typos_and_bad_values_fail_closed() {
        for env in [
            vec![("BUILD_PUHS", "1")],
            vec![("BUILD_PUSH", "yes")],
            vec![("BUILD_TARGET", "--privileged")],
            vec![("BUILD_PLATFORM", "linux/amd64; rm")],
            vec![("BUILD_FILE", "../../etc/passwd")],
            vec![("BUILD_FILE", "/abs")],
            vec![("BUILD_FILE", "-f")],
            vec![("BUILD_ARG_1BAD", "x")],
            vec![("BUILD_ARG_A-B", "x")],
        ] {
            assert!(plan(&env).is_err(), "{env:?} must be rejected");
        }
    }

    #[test]
    fn untrusted_builds_and_sourceless_jobs_are_refused() {
        let mut j = job(&[]);
        j.trust_class = TrustClass::Untrusted;
        assert_eq!(
            BuildPlan::new(&j, Path::new("/c"), Path::new("/m")),
            Err(BuildkitError::Untrusted)
        );
        let mut j = job(&[]);
        j.source = None;
        assert_eq!(
            BuildPlan::new(&j, Path::new("/c"), Path::new("/m")),
            Err(BuildkitError::NoSource)
        );
    }

    #[test]
    fn a_destination_that_looks_like_a_flag_is_refused() {
        let mut j = job(&[]);
        j.image = "--privileged".to_string();
        assert!(matches!(
            BuildPlan::new(&j, Path::new("/c"), Path::new("/m")),
            Err(BuildkitError::BadDestination(_))
        ));
    }

    #[test]
    fn unrestricted_network_omits_the_network_flag() {
        let mut j = job(&[]);
        j.network = NetworkPolicy::Unrestricted;
        let p = BuildPlan::new(&j, Path::new("/c"), Path::new("/m")).unwrap();
        assert!(!p.args.iter().any(|a| a.starts_with("--network")));
        j.network = NetworkPolicy::Allowlist {
            hosts: vec!["registry.npmjs.org".to_string()],
        };
        let p = BuildPlan::new(&j, Path::new("/c"), Path::new("/m")).unwrap();
        assert!(
            has(&p, "--network=none"),
            "allowlist is not enforceable, so it runs closed"
        );
    }

    const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn metadata_parses_both_digests() {
        let m = parse_metadata(&format!(
            r#"{{"containerimage.digest":"{D1}","containerimage.config.digest":"{D2}","image.name":"x"}}"#
        ))
        .unwrap();
        assert_eq!(m.image_digest.as_deref(), Some(D1));
        assert_eq!(m.config_digest.as_deref(), Some(D2));
        assert!(parse_metadata("not json").is_err());
    }

    #[test]
    fn a_pushed_build_is_addressed_by_registry_digest_not_tag() {
        let p = plan(&[("BUILD_PUSH", "1")]).unwrap();
        let m = BuildMetadata {
            image_digest: Some(D1.to_string()),
            config_digest: Some(D2.to_string()),
        };
        let out = artifacts_for(&p, &m).unwrap();
        assert_eq!(out.artifacts.len(), 1);
        assert_eq!(out.artifacts[0].kind, "oci-image");
        assert_eq!(out.artifacts[0].digest, D1);
        assert_eq!(
            out.artifacts[0].uri,
            format!("registry.example/acme/site@{D1}")
        );
    }

    #[test]
    fn a_pushed_build_with_no_registry_digest_is_not_a_success() {
        let p = plan(&[("BUILD_PUSH", "1")]).unwrap();
        let only_id = BuildMetadata {
            image_digest: None,
            config_digest: Some(D2.to_string()),
        };
        assert!(
            artifacts_for(&p, &only_id).is_err(),
            "an image id must not stand in for a registry digest"
        );
        let bad = BuildMetadata {
            image_digest: Some("latest".to_string()),
            config_digest: None,
        };
        assert!(artifacts_for(&p, &bad).is_err());
    }

    #[test]
    fn a_local_build_is_labelled_local_so_it_cannot_be_published() {
        let p = plan(&[]).unwrap();
        let m = BuildMetadata {
            image_digest: None,
            config_digest: Some(D2.to_string()),
        };
        let out = artifacts_for(&p, &m).unwrap();
        assert_eq!(out.artifacts[0].kind, "oci-image-local");
    }

    #[test]
    fn repo_without_tag_handles_ports_tags_and_digests() {
        assert_eq!(
            repo_without_tag("registry.example/acme/site:abc"),
            "registry.example/acme/site"
        );
        assert_eq!(
            repo_without_tag("localhost:5000/site:abc"),
            "localhost:5000/site"
        );
        assert_eq!(
            repo_without_tag("localhost:5000/site"),
            "localhost:5000/site"
        );
        assert_eq!(repo_without_tag(&format!("r/x@{D1}")), "r/x");
        assert_eq!(repo_without_tag("site"), "site");
    }

    /// The job `saga-pipeline::jobs::plan_build_job` emits, verbatim (mirrored in that crate's
    /// `the_build_job_matches_the_lore_runner_contract`). If this stops deserialising, or stops
    /// planning, the two repos have drifted.
    #[test]
    fn a_saga_pipeline_job_deserialises_and_plans() {
        let json = r#"{
            "job_id": "01890a5d-ac96-7ab2-80e8-0d2b5a8e4c11",
            "executor": "buildkit",
            "image": "registry.example/site:aaaaaaaaaaaa",
            "command": ["build"],
            "env": [["BUILD_PUSH", "1"]],
            "workdir": null,
            "trust_class": "trusted",
            "network": {"kind": "allowlist", "hosts": ["registry.npmjs.org"]},
            "resources": {},
            "timeout_secs": 1800,
            "source": {
                "repo_url": "https://github.com/acme/site.git",
                "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "subdir": "apps/web"
            }
        }"#;
        let spec: JobSpec = serde_json::from_str(json).expect("saga's job must deserialise");
        spec.validate().expect("and validate");
        let p =
            BuildPlan::new(&spec, Path::new("/ctx"), Path::new("/meta.json")).expect("and plan");
        assert!(p.options.push);
        assert!(has(&p, "--push") && has(&p, "--sbom=true") && has(&p, "--provenance=mode=max"));
        assert!(
            has(&p, "--network=none"),
            "an allowlist runs closed until it can be enforced"
        );
        assert_eq!(p.destination, "registry.example/site:aaaaaaaaaaaa");
    }

    #[test]
    fn kind_is_buildkit() {
        assert_eq!(BuildkitExecutor::new().kind(), "buildkit");
    }
}
