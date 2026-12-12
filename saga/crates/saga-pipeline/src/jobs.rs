//! A run request -> the `JobSpec` JSON `lore-runner` leases to a runner.
//!
//! The wire shape is lore-runner's `runner_protocol::JobSpec`. This crate does not depend on
//! lore-runner, so the shape is built here by hand and pinned by a fixture test on both sides
//! (`tests::the_build_job_matches_the_lore_runner_contract` here, and
//! `executor-buildkit`'s `a_saga_pipeline_job_deserialises_and_plans` there). Change one, change
//! the other.
//!
//! Only the docker lane has a build executor today (`executor-buildkit`), so only it can plan a
//! job. Every other lane returns [`JobError::NoBuildExecutor`] naming the lane, rather than
//! quietly building on a weaker one.

use serde_json::{json, Value};

use crate::build::{Egress, Trust};
use crate::intake::RunRequest;
use crate::lane::{select_lane, Lane, LaneError};

/// How long a build may run.
pub const BUILD_TIMEOUT_SECS: u64 = 1800;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JobError {
    #[error(transparent)]
    Lane(#[from] LaneError),
    #[error("lane {0} has no build executor yet")]
    NoBuildExecutor(&'static str),
    #[error("job id must not be empty")]
    EmptyJobId,
}

/// The lore-runner executor that builds on `lane`, if one exists.
#[must_use]
pub const fn build_executor(lane: Lane) -> Option<&'static str> {
    match lane {
        Lane::OciDocker => Some("buildkit"),
        _ => None,
    }
}

/// `<registry>/<slug>:<first 12 of commit>`: a human-readable tag. The digest, not this tag, is
/// the artifact's identity.
#[must_use]
pub fn destination_ref(registry: &str, slug: &str, commit: &str) -> String {
    let short: String = commit.chars().take(12).collect();
    format!("{}/{slug}:{short}", registry.trim_end_matches('/'))
}

/// A planned job: the lane it was placed on and the lore-runner `JobSpec` JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedJob {
    pub lane: Lane,
    pub job: Value,
}

/// How long a test command may run.
pub const TEST_TIMEOUT_SECS: u64 = 900;

/// Plan the build job for `req`. `available` is the set of lanes the runner pool offers;
/// `destination` is where the image is pushed.
pub fn plan_build_job(
    req: &RunRequest,
    available: &[Lane],
    job_id: &str,
    destination: &str,
) -> Result<PlannedJob, JobError> {
    if job_id.is_empty() {
        return Err(JobError::EmptyJobId);
    }
    let b = &req.build;
    let lane = select_lane(b.lane, b.artifact, b.trust, available)?;
    let executor = build_executor(lane).ok_or(JobError::NoBuildExecutor(lane.wire_name()))?;

    let network = match &b.egress {
        Egress::None => json!({"kind": "none"}),
        Egress::Allowlist(hosts) => json!({"kind": "allowlist", "hosts": hosts}),
    };
    let job = json!({
        "job_id": job_id,
        "executor": executor,
        "image": destination,
        "command": ["build"],
        // Pipeline builds always push: the registry digest is what publish and promote pin.
        "env": [["BUILD_PUSH", "1"]],
        "workdir": null,
        "trust_class": match b.trust { Trust::Trusted => "trusted", Trust::Untrusted => "untrusted" },
        "network": network,
        "resources": {},
        "timeout_secs": BUILD_TIMEOUT_SECS,
        "source": {
            "repo_url": b.source.repo_url,
            "commit": b.source.commit,
            "subdir": b.source.subdir,
        },
    });
    Ok(PlannedJob { lane, job })
}

/// Plan the job that runs `req`'s test command **inside the image that was just built**
/// (`image_ref` is `repo@sha256:...`). It has no source mount and no network: the tests see
/// exactly what will ship.
pub fn plan_test_job(
    req: &RunRequest,
    available: &[Lane],
    job_id: &str,
    image_ref: &str,
) -> Result<PlannedJob, JobError> {
    if job_id.is_empty() {
        return Err(JobError::EmptyJobId);
    }
    let b = &req.build;
    let lane = select_lane(b.lane, b.artifact, b.trust, available)?;
    if lane != Lane::OciDocker {
        return Err(JobError::NoBuildExecutor(lane.wire_name()));
    }
    let job = json!({
        "job_id": job_id,
        "executor": "oci",
        "image": image_ref,
        "command": req.test_command,
        "env": [],
        "workdir": null,
        "trust_class": match b.trust { Trust::Trusted => "trusted", Trust::Untrusted => "untrusted" },
        "network": {"kind": "none"},
        "resources": {},
        "timeout_secs": TEST_TIMEOUT_SECS,
        "source": null,
    });
    Ok(PlannedJob { lane, job })
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use super::*;
    use crate::build::{BuildSpec, RecipeRef, SourceRef};
    use crate::lane::ArtifactKind;
    use crate::run::RunKind;

    fn request(trust: Trust, egress: Egress) -> RunRequest {
        RunRequest {
            kind: RunKind::Production,
            build: BuildSpec {
                project: "acme/site".into(),
                source: SourceRef {
                    repo_url: "https://github.com/acme/site.git".into(),
                    commit: "a".repeat(40),
                    subdir: "apps/web".into(),
                },
                artifact: ArtifactKind::OciImage,
                lane: None,
                trust,
                egress,
                recipe: RecipeRef {
                    id: "static-site".into(),
                    version: "1.2.0".into(),
                },
                env_snapshot_ref: None,
                toolchain: "builder@sha256:1".into(),
            },
            hostname: "site.example.com".into(),
            actor: "alice".into(),
            approvals_required: 1,
            slug: "site".into(),
            test_command: Vec::new(),
            health_path: "/healthz".into(),
            publish_policy: crate::build::PublishPolicy::PRODUCTION,
        }
    }

    const JOB: &str = "01890a5d-ac96-7ab2-80e8-0d2b5a8e4c11";

    #[test]
    fn the_build_job_matches_the_lore_runner_contract() {
        let req = request(
            Trust::Trusted,
            Egress::Allowlist(vec!["registry.npmjs.org".into()]),
        );
        let dest = destination_ref("registry.example/", "site", &req.build.source.commit);
        let planned = plan_build_job(&req, &[Lane::OciDocker], JOB, &dest).unwrap();
        assert_eq!(planned.lane, Lane::OciDocker);
        let job = planned.job;
        // This literal is mirrored in lore-runner's executor-buildkit test.
        let expected = json!({
            "job_id": JOB,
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
                "commit": "a".repeat(40),
                "subdir": "apps/web"
            }
        });
        assert_eq!(job, expected);
    }

    #[test]
    fn untrusted_builds_cannot_be_planned_on_the_only_lane_with_an_executor() {
        // Untrusted + docker-only pool: refused, never downgraded onto the shared daemon.
        let req = request(Trust::Untrusted, Egress::None);
        let e = plan_build_job(&req, &[Lane::OciDocker], JOB, "r/s:t").unwrap_err();
        assert!(
            matches!(e, JobError::Lane(LaneError::NoLane { .. })),
            "{e:?}"
        );
    }

    #[test]
    fn a_lane_without_a_build_executor_is_named_not_substituted() {
        let req = request(Trust::Trusted, Egress::None);
        let e = plan_build_job(&req, &[Lane::OciYouki], JOB, "r/s:t").unwrap_err();
        assert_eq!(e, JobError::NoBuildExecutor("youki"));
    }

    #[test]
    fn the_destination_tag_is_short_and_the_registry_slash_is_normalised() {
        assert_eq!(
            destination_ref("r.example", "site", &"b".repeat(40)),
            "r.example/site:bbbbbbbbbbbb"
        );
        assert_eq!(
            destination_ref("r.example///", "site", "abc"),
            "r.example/site:abc"
        );
    }

    #[test]
    fn the_test_job_runs_the_command_in_the_built_image_with_no_source_and_no_network() {
        let mut req = request(
            Trust::Trusted,
            Egress::Allowlist(vec!["registry.npmjs.org".into()]),
        );
        req.test_command = vec!["npm".into(), "test".into()];
        let image = format!("registry.example/site@sha256:{}", "c".repeat(64));
        let planned = plan_test_job(&req, &[Lane::OciDocker], JOB, &image).unwrap();
        assert_eq!(
            planned.job,
            json!({
                "job_id": JOB, "executor": "oci", "image": image, "command": ["npm", "test"],
                "env": [], "workdir": null, "trust_class": "trusted",
                "network": {"kind": "none"}, "resources": {}, "timeout_secs": 900, "source": null
            })
        );
    }

    #[test]
    fn untrusted_code_gets_no_test_job_on_the_shared_daemon() {
        let mut req = request(Trust::Untrusted, Egress::None);
        req.test_command = vec!["true".into()];
        assert!(plan_test_job(&req, &[Lane::OciDocker], JOB, "r/s@sha256:x").is_err());
    }

    #[test]
    fn an_empty_job_id_is_refused() {
        let req = request(Trust::Trusted, Egress::None);
        assert_eq!(
            plan_build_job(&req, &[Lane::OciDocker], "", "r/s:t"),
            Err(JobError::EmptyJobId)
        );
    }
}
