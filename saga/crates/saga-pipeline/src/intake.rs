//! Webhook delivery -> what the platform should do about it.
//!
//! One pure function, [`handle`], so the HTTP route (in whichever service hosts it) is a thin
//! shell: read headers and body, call this, act on the [`Action`], map an [`IntakeError`] to its
//! [`IntakeError::http_status`].
//!
//! Safety properties, each tested:
//! - the delivery is authenticated (HMAC over the raw body) before anything is parsed;
//! - **only registered projects act**: an event from any other repository is ignored, so a
//!   leaked or shared webhook secret cannot be used to build arbitrary code;
//! - trusted pushes build from the *registered* repository URL, never one taken from the payload;
//!   only fork PRs use the payload's (fork) URL, and those are untrusted with no egress;
//! - the preview hostname is derived from the registered slug, not from attacker text alone.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::build::{BuildSpec, BuildSpecError, Egress, PublishPolicy, RecipeRef, SourceRef, Trust};
use crate::github::{to_trigger, verify_signature, BuildKind, GithubError, Trigger};
use crate::lane::{ArtifactKind, Lane};
use crate::preview;
use crate::run::RunKind;
use crate::runner::{LabelError, PoolLimits, RunnerSpec};

fn default_health_path() -> String {
    "/healthz".to_string()
}

const fn one() -> u8 {
    1
}

/// What the platform knows about a project it is willing to build.
#[derive(Debug, Clone, Deserialize)]
pub struct ProjectConfig {
    /// Short DNS-safe name used in preview hostnames and image names (e.g. `site`).
    pub slug: String,
    /// The repository to build for trusted pushes.
    pub repo_url: String,
    /// Directory inside the repository to build from; empty for the root.
    #[serde(default)]
    pub subdir: String,
    /// The hostname production serves on.
    pub production_hostname: String,
    pub recipe: RecipeRef,
    pub toolchain: String,
    pub artifact: ArtifactKind,
    /// A lane request; `None` takes the default for the artifact and trust.
    #[serde(default)]
    pub lane: Option<Lane>,
    #[serde(default)]
    pub env_snapshot_ref: Option<String>,
    /// Egress for *trusted* builds. Untrusted builds always get none.
    #[serde(default)]
    pub egress: Egress,
    /// Approvals required before a production promote (at least 1).
    #[serde(default = "one")]
    pub approvals_required: u8,
    /// Run in the built image after the build; empty means no test stage command.
    #[serde(default)]
    pub test_command: Vec<String>,
    /// The path the edge probes on a staged unit before it goes live.
    #[serde(default = "default_health_path")]
    pub health_path: String,
    /// Evidence a **production** artifact must carry. Defaults to everything; a project opts out
    /// of a piece explicitly, here, until that piece exists (signing is not built yet).
    #[serde(default = "PublishPolicy::production")]
    pub publish_policy: PublishPolicy,
}

/// Everything the intake needs. Holds a secret, so it deliberately has no `Debug`.
pub struct IntakeConfig {
    pub webhook_secret: Vec<u8>,
    /// Base domain for preview hostnames (e.g. `tascloud.dev`).
    pub preview_domain: String,
    /// Registered projects, by `owner/repo`.
    pub projects: BTreeMap<String, ProjectConfig>,
    pub pool: PoolLimits,
}

/// One webhook delivery, as received.
#[derive(Debug, Clone, Copy)]
pub struct Delivery<'a> {
    /// `X-GitHub-Event`.
    pub event: &'a str,
    /// `X-Hub-Signature-256`.
    pub signature: &'a str,
    /// The exact body bytes.
    pub body: &'a [u8],
}

/// A request to start a pipeline run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRequest {
    pub kind: RunKind,
    pub build: BuildSpec,
    /// The hostname this run's release will serve on (production hostname or the preview alias).
    pub hostname: String,
    /// Who pushed.
    pub actor: String,
    pub approvals_required: u8,
    pub slug: String,
    pub test_command: Vec<String>,
    pub health_path: String,
    /// Evidence the build output must carry (previews always use the lenient preview policy).
    pub publish_policy: PublishPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    StartRun(Box<RunRequest>),
    TearDownPreview {
        project: String,
        hostname: String,
    },
    ProvisionRunner {
        project: String,
        job_id: u64,
        spec: RunnerSpec,
    },
    ReleaseRunner {
        job_id: u64,
    },
    /// Nothing to do, and why (for logs; not an error).
    Ignore {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntakeError {
    #[error("unauthenticated delivery: {0}")]
    Unauthenticated(GithubError),
    #[error("bad payload: {0}")]
    BadPayload(GithubError),
    #[error("invalid build spec: {0}")]
    BadSpec(BuildSpecError),
    #[error("invalid runner labels: {0}")]
    BadRunnerLabels(LabelError),
}

impl IntakeError {
    /// The HTTP status to answer with.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthenticated(_) => 401,
            Self::BadPayload(_) => 400,
            Self::BadSpec(_) | Self::BadRunnerLabels(_) => 422,
        }
    }
}

fn ignore(reason: impl Into<String>) -> Action {
    Action::Ignore {
        reason: reason.into(),
    }
}

/// Decide what a delivery means.
pub fn handle(cfg: &IntakeConfig, d: Delivery<'_>) -> Result<Action, IntakeError> {
    verify_signature(&cfg.webhook_secret, d.body, d.signature)
        .map_err(IntakeError::Unauthenticated)?;
    let Some(trigger) = to_trigger(d.event, d.body).map_err(IntakeError::BadPayload)? else {
        return Ok(ignore(format!("event {:?} is not handled", d.event)));
    };

    match trigger {
        Trigger::Build {
            project,
            repo_url,
            commit,
            kind,
            trust,
            actor,
        } => {
            let Some(p) = cfg.projects.get(&project) else {
                return Ok(ignore(format!("project {project:?} is not registered")));
            };
            // Trusted code comes from the registered remote. Only a fork PR names its own.
            let repo_url = if trust == Trust::Trusted {
                p.repo_url.clone()
            } else {
                repo_url
            };
            let (run_kind, hostname) = match &kind {
                BuildKind::Production => (RunKind::Production, p.production_hostname.clone()),
                BuildKind::Preview { key } => (
                    RunKind::Preview,
                    preview::hostname(&p.slug, key, &cfg.preview_domain),
                ),
            };
            let build = BuildSpec {
                project,
                source: SourceRef {
                    repo_url,
                    commit,
                    subdir: p.subdir.clone(),
                },
                artifact: p.artifact,
                lane: p.lane,
                trust,
                egress: if trust == Trust::Trusted {
                    p.egress.clone()
                } else {
                    Egress::None
                },
                recipe: p.recipe.clone(),
                env_snapshot_ref: p.env_snapshot_ref.clone(),
                toolchain: p.toolchain.clone(),
            };
            build.validate().map_err(IntakeError::BadSpec)?;
            Ok(Action::StartRun(Box::new(RunRequest {
                kind: run_kind,
                build,
                hostname,
                actor,
                approvals_required: p.approvals_required.max(1),
                slug: p.slug.clone(),
                test_command: p.test_command.clone(),
                health_path: p.health_path.clone(),
                publish_policy: match run_kind {
                    RunKind::Production => p.publish_policy,
                    RunKind::Preview => PublishPolicy::PREVIEW,
                },
            })))
        }
        Trigger::TearDownPreview { project, key } => {
            let Some(p) = cfg.projects.get(&project) else {
                return Ok(ignore(format!("project {project:?} is not registered")));
            };
            Ok(Action::TearDownPreview {
                hostname: preview::hostname(&p.slug, &key, &cfg.preview_domain),
                project,
            })
        }
        Trigger::RunnerRequested {
            project,
            job_id,
            labels,
        } => {
            if !cfg.projects.contains_key(&project) {
                return Ok(ignore(format!("project {project:?} is not registered")));
            }
            match RunnerSpec::from_labels(&labels, cfg.pool) {
                Ok(spec) => Ok(Action::ProvisionRunner {
                    project,
                    job_id,
                    spec,
                }),
                Err(LabelError::NotOurs) => Ok(ignore("job has no tc-* label")),
                Err(e) => Err(IntakeError::BadRunnerLabels(e)),
            }
        }
        Trigger::RunnerReleased { job_id } => Ok(Action::ReleaseRunner { job_id }),
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    #![expect(
        clippy::panic,
        reason = "test assertions via panic! on the unexpected arm"
    )]
    use hmac::{Hmac, Mac};
    use serde_json::json;
    use sha2::Sha256;

    use super::*;

    const SECRET: &[u8] = b"s3cret";

    fn cfg() -> IntakeConfig {
        let mut projects = BTreeMap::new();
        projects.insert(
            "acme/site".to_string(),
            ProjectConfig {
                slug: "site".into(),
                repo_url: "https://github.com/acme/site.git".into(),
                subdir: String::new(),
                production_hostname: "site.example.com".into(),
                recipe: RecipeRef {
                    id: "static-site".into(),
                    version: "1.2.0".into(),
                },
                toolchain: "builder@sha256:1".into(),
                artifact: ArtifactKind::OciImage,
                lane: None,
                env_snapshot_ref: Some("snap-1".into()),
                egress: Egress::Allowlist(vec!["registry.npmjs.org".into()]),
                approvals_required: 1,
                test_command: vec!["npm".into(), "test".into()],
                health_path: "/healthz".into(),
                publish_policy: PublishPolicy::PRODUCTION,
            },
        );
        IntakeConfig {
            webhook_secret: SECRET.to_vec(),
            preview_domain: "tascloud.dev".into(),
            projects,
            pool: PoolLimits {
                max_cpu: 16,
                max_mem_gb: 64,
                max_disk_gb: 200,
            },
        }
    }

    fn deliver(
        cfg: &IntakeConfig,
        event: &str,
        body: &serde_json::Value,
    ) -> Result<Action, IntakeError> {
        let bytes = serde_json::to_vec(body).unwrap();
        let mut mac = Hmac::<Sha256>::new_from_slice(SECRET).unwrap();
        mac.update(&bytes);
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        handle(
            cfg,
            Delivery {
                event,
                signature: &sig,
                body: &bytes,
            },
        )
    }

    fn repo(full: &str) -> serde_json::Value {
        json!({"full_name": full, "clone_url": format!("https://github.com/{full}.git"), "default_branch": "main"})
    }

    fn push(full: &str, branch: &str) -> serde_json::Value {
        json!({"ref": format!("refs/heads/{branch}"), "after": "a".repeat(40), "repository": repo(full), "sender": {"login": "alice"}})
    }

    #[test]
    fn a_default_branch_push_starts_a_production_run_on_the_production_hostname() {
        let c = cfg();
        match deliver(&c, "push", &push("acme/site", "main")).unwrap() {
            Action::StartRun(r) => {
                assert_eq!(r.kind, RunKind::Production);
                assert_eq!(r.hostname, "site.example.com");
                assert_eq!(r.actor, "alice");
                assert_eq!(r.build.trust, Trust::Trusted);
                assert_eq!(r.build.source.repo_url, "https://github.com/acme/site.git");
                assert_eq!(
                    r.build.egress,
                    Egress::Allowlist(vec!["registry.npmjs.org".into()])
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_branch_push_starts_a_preview_on_a_derived_hostname() {
        let c = cfg();
        match deliver(&c, "push", &push("acme/site", "feat/login")).unwrap() {
            Action::StartRun(r) => {
                assert_eq!(r.kind, RunKind::Preview);
                assert!(
                    r.hostname.starts_with("site--feat-login-"),
                    "{}",
                    r.hostname
                );
                assert!(r.hostname.ends_with(".tascloud.dev"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_project_file_deserialises_with_safe_defaults() {
        let p: ProjectConfig = serde_json::from_value(json!({
            "slug": "site",
            "repo_url": "https://github.com/acme/site.git",
            "production_hostname": "site.example.com",
            "recipe": {"id": "static-site", "version": "1.0.0"},
            "toolchain": "builder@sha256:1",
            "artifact": "oci_image"
        }))
        .unwrap();
        assert_eq!(p.egress, Egress::None, "omitted egress means none");
        assert_eq!(p.approvals_required, 1);
        assert_eq!(p.health_path, "/healthz");
        assert_eq!(
            p.publish_policy,
            PublishPolicy::PRODUCTION,
            "omitted policy means full evidence"
        );
        assert!(p.test_command.is_empty() && p.lane.is_none() && p.subdir.is_empty());
    }

    #[test]
    fn previews_use_the_lenient_policy_even_if_production_is_strict() {
        let c = cfg();
        match deliver(&c, "push", &push("acme/site", "feat/x")).unwrap() {
            Action::StartRun(r) => assert_eq!(r.publish_policy, PublishPolicy::PREVIEW),
            other => panic!("unexpected {other:?}"),
        }
        match deliver(&c, "push", &push("acme/site", "main")).unwrap() {
            Action::StartRun(r) => assert_eq!(r.publish_policy, PublishPolicy::PRODUCTION),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unregistered_repositories_never_build_even_with_a_valid_signature() {
        let c = cfg();
        let a = deliver(&c, "push", &push("mallory/evil", "main")).unwrap();
        assert!(matches!(a, Action::Ignore { .. }), "{a:?}");
        let a = deliver(&c, "workflow_job", &json!({"action": "queued", "workflow_job": {"id": 1, "labels": ["tc-cpu-2"]}, "repository": repo("mallory/evil")})).unwrap();
        assert!(matches!(a, Action::Ignore { .. }), "{a:?}");
    }

    #[test]
    fn a_trusted_push_ignores_the_url_in_the_payload() {
        let c = cfg();
        let mut body = push("acme/site", "main");
        body["repository"]["clone_url"] = json!("https://evil.example/steal.git");
        match deliver(&c, "push", &body).unwrap() {
            Action::StartRun(r) => {
                assert_eq!(r.build.source.repo_url, "https://github.com/acme/site.git");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_fork_pr_builds_the_fork_untrusted_with_no_egress() {
        let c = cfg();
        let body = json!({
            "action": "opened", "number": 7,
            "pull_request": {"head": {"sha": "c".repeat(40), "ref": "patch-1",
                "repo": {"full_name": "mallory/site", "clone_url": "https://github.com/mallory/site.git"}}},
            "repository": repo("acme/site"), "sender": {"login": "mallory"},
        });
        match deliver(&c, "pull_request", &body).unwrap() {
            Action::StartRun(r) => {
                assert_eq!(r.build.trust, Trust::Untrusted);
                assert_eq!(
                    r.build.egress,
                    Egress::None,
                    "no allowlist for untrusted code"
                );
                assert_eq!(
                    r.build.source.repo_url,
                    "https://github.com/mallory/site.git"
                );
                assert!(r.hostname.starts_with("site--pr-7-"), "{}", r.hostname);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn closing_a_pr_tears_down_the_same_hostname_the_push_created() {
        let c = cfg();
        let Action::StartRun(started) =
            deliver(&c, "push", &push("acme/site", "feat/login")).unwrap()
        else {
            panic!("expected a run");
        };
        let closed = json!({
            "action": "closed", "number": 3,
            "pull_request": {"head": {"sha": "d".repeat(40), "ref": "feat/login",
                "repo": {"full_name": "acme/site", "clone_url": "https://github.com/acme/site.git"}}},
            "repository": repo("acme/site"), "sender": {"login": "alice"},
        });
        match deliver(&c, "pull_request", &closed).unwrap() {
            Action::TearDownPreview { hostname, .. } => assert_eq!(hostname, started.hostname),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_bad_signature_is_a_401_and_nothing_is_parsed() {
        let c = cfg();
        let body = serde_json::to_vec(&push("acme/site", "main")).unwrap();
        let e = handle(
            &c,
            Delivery {
                event: "push",
                signature: "sha256=00",
                body: &body,
            },
        )
        .unwrap_err();
        assert_eq!(e.http_status(), 401);
        let e = handle(
            &c,
            Delivery {
                event: "push",
                signature: "",
                body: b"not even json",
            },
        )
        .unwrap_err();
        assert_eq!(
            e.http_status(),
            401,
            "authentication comes first, so garbage bodies are 401 not 400"
        );
    }

    #[test]
    fn a_signed_but_malformed_payload_is_a_400() {
        let c = cfg();
        let e = deliver(&c, "push", &json!({})).unwrap_err();
        assert_eq!(e.http_status(), 400);
    }

    #[test]
    fn unhandled_events_are_ignored_not_errors() {
        let c = cfg();
        assert!(matches!(
            deliver(&c, "star", &json!({})).unwrap(),
            Action::Ignore { .. }
        ));
    }

    #[test]
    fn runner_requests_provision_and_completions_release() {
        let c = cfg();
        let q = json!({"action": "queued", "workflow_job": {"id": 9, "labels": ["self-hosted", "tc-lane-firecracker", "tc-cpu-4"]}, "repository": repo("acme/site")});
        match deliver(&c, "workflow_job", &q).unwrap() {
            Action::ProvisionRunner { job_id, spec, .. } => {
                assert_eq!(job_id, 9);
                assert_eq!(spec.lane, Lane::Firecracker);
                assert_eq!(spec.cpu, 4);
            }
            other => panic!("unexpected {other:?}"),
        }
        let done = json!({"action": "completed", "workflow_job": {"id": 9, "labels": []}, "repository": repo("acme/site")});
        assert_eq!(
            deliver(&c, "workflow_job", &done).unwrap(),
            Action::ReleaseRunner { job_id: 9 }
        );
    }

    #[test]
    fn jobs_without_our_labels_are_ignored_and_typos_are_422() {
        let c = cfg();
        let other = json!({"action": "queued", "workflow_job": {"id": 1, "labels": ["self-hosted", "linux"]}, "repository": repo("acme/site")});
        assert!(matches!(
            deliver(&c, "workflow_job", &other).unwrap(),
            Action::Ignore { .. }
        ));
        let typo = json!({"action": "queued", "workflow_job": {"id": 1, "labels": ["tc-cpuu-4"]}, "repository": repo("acme/site")});
        assert_eq!(
            deliver(&c, "workflow_job", &typo)
                .unwrap_err()
                .http_status(),
            422
        );
    }

    #[test]
    fn a_registered_project_with_a_bad_config_is_a_422_not_a_silent_build() {
        let mut c = cfg();
        c.projects.get_mut("acme/site").unwrap().toolchain = String::new();
        let e = deliver(&c, "push", &push("acme/site", "main")).unwrap_err();
        assert_eq!(e.http_status(), 422);
    }
}
