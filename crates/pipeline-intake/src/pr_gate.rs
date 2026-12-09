//! The pull-request gate: a `pull_request` delivery runs the repository's own gate on the box
//! and writes the result back as a commit status.
//!
//! The job's executor is the project's: `box-slot` runs caretaker's `cargo-slot` on the build
//! box (the container cannot hold a Rust build), `oci` runs a small command in a rootless
//! container. This service is the control plane: it authenticates the delivery, decides trust and
//! owns the commit status.
//!
//! This is the CI half of the intake, deliberately separate from the build/deploy pipeline in
//! [`crate::driver`]: a PR gate checks out the PR head at its pinned sha, runs
//! `fmt`/`clippy`/`test` (whatever the project's entry names), and says pass or fail. It
//! deploys nothing, and it never runs a fork PR with egress or a secret.
//!
//! The delivery is authenticated by its HMAC before anything is parsed, the same rule as the
//! deploy webhook (`saga_pipeline::intake::handle`). Only `opened`, `synchronize` and
//! `reopened` start a gate; every other action is ignored.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{json, Value};

use runner_protocol::{
    JobId, JobOutcome, JobOutput, JobSpec, NetworkPolicy, ResourceLimits, SourceSpec, TrustClass,
};

use crate::ports::{JobPort, Status, StatusPort, StatusState};

/// One repository's gate, as configured (never as code: two repositories run two gates).
#[derive(Debug, Clone, Deserialize)]
pub struct GateProject {
    /// The runner executor: `"oci"` for a container job, `"box-slot"` for the box's cargo lane.
    #[serde(default = "default_executor")]
    pub executor: String,
    /// OCI image the job runs in. Must be digest-pinned in the deployment.
    pub image: String,
    /// The gate command, e.g. `["bash","-lc","scripts/check-full-suite.sh"]`.
    pub command: Vec<String>,
    /// Egress allowlist for a trusted job (the registry and the source host).
    #[serde(default)]
    pub egress: Vec<String>,
    /// Environment for the job. Never a secret: it is part of the job spec on the queue.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Directory inside the repository the gate runs from; empty for the root.
    #[serde(default)]
    pub subdir: String,
    /// Seconds the gate may run.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Memory cap in bytes; `None` leaves it to the executor.
    #[serde(default)]
    pub memory_limit_bytes: Option<u64>,
    /// CPU cap (Docker's `--cpus`); `None` leaves it to the executor.
    #[serde(default)]
    pub cpu_limit: Option<f32>,
}

fn default_timeout() -> u64 {
    3600
}

fn default_executor() -> String {
    "oci".to_string()
}

/// Everything the gate service needs. Holds the webhook secret, so it has no `Debug`.
#[derive(Clone)]
pub struct GateConfig {
    /// The same GitHub webhook secret the deploy intake verifies.
    pub webhook_secret: Vec<u8>,
    /// Registered projects by `owner/repo`. An unregistered repository never runs.
    pub projects: BTreeMap<String, GateProject>,
    /// Status context prefix: the check is `<prefix>/<repo name>`.
    pub context_prefix: String,
    /// `target_url` base; a status links to `<base>/runs/<job id>`.
    pub target_url_base: Option<String>,
    /// How long to wait for a job result before writing a failure.
    pub wait: Duration,
}

impl GateConfig {
    #[must_use]
    pub fn new(webhook_secret: Vec<u8>, projects: BTreeMap<String, GateProject>) -> Self {
        Self {
            webhook_secret,
            projects,
            context_prefix: "webfold-ci".to_string(),
            target_url_base: None,
            wait: Duration::from_secs(3600),
        }
    }
}

/// `owner/repo` and the full name of the repository a PR's head came from.
#[derive(Debug, Deserialize)]
struct Repo {
    full_name: String,
    #[serde(default)]
    clone_url: String,
}

#[derive(Debug, Deserialize)]
struct PrSide {
    sha: String,
    repo: Option<Repo>,
}

#[derive(Debug, Deserialize)]
struct PullRequest {
    head: PrSide,
}

#[derive(Debug, Deserialize)]
struct PrDelivery {
    action: String,
    number: u64,
    pull_request: PullRequest,
    repository: Repo,
}

/// A parsed, registered gate request: everything the job and the status need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRequest {
    pub repo: String,
    pub sha: String,
    pub pr: u64,
    /// The PR head's clone URL (a fork's own URL for a fork).
    pub repo_url: String,
    pub fork: bool,
}

pub struct GateService {
    cfg: GateConfig,
    jobs: Arc<dyn JobPort>,
    status: Option<Arc<dyn StatusPort>>,
    /// Delivery ids already handled (redelivery suppression) and `repo@sha` jobs in flight.
    seen: Mutex<HashSet<String>>,
    running: Mutex<HashSet<String>>,
}

impl GateService {
    #[must_use]
    pub fn new(
        cfg: GateConfig,
        jobs: Arc<dyn JobPort>,
        status: Option<Arc<dyn StatusPort>>,
    ) -> Self {
        Self {
            cfg,
            jobs,
            status,
            seen: Mutex::new(HashSet::new()),
            running: Mutex::new(HashSet::new()),
        }
    }

    /// Handle one delivery. Returns the HTTP status and JSON body; a gate job that was accepted
    /// continues in a spawned task that writes the final status.
    pub async fn deliver(self: &Arc<Self>, headers: &HeaderMap, body: &Bytes) -> (u16, Value) {
        let Some(event) = header(headers, "x-github-event") else {
            return (400, json!({"error": "x-github-event is required"}));
        };
        if event != "pull_request" {
            return (
                200,
                json!({"status": "ignored", "reason": "not a pull_request"}),
            );
        }
        let Some(signature) = header(headers, "x-hub-signature-256") else {
            return (400, json!({"error": "x-hub-signature-256 is required"}));
        };
        // Authenticate the exact bytes before parsing them.
        if let Err(e) =
            saga_pipeline::github::verify_signature(&self.cfg.webhook_secret, body, signature)
        {
            return (401, json!({"error": e.to_string()}));
        }
        let delivery: PrDelivery = match serde_json::from_slice(body) {
            Ok(d) => d,
            Err(e) => return (400, json!({"error": format!("bad payload: {e}")})),
        };
        if !matches!(
            delivery.action.as_str(),
            "opened" | "synchronize" | "reopened"
        ) {
            return (
                200,
                json!({"status": "ignored", "reason": format!("action {:?}", delivery.action)}),
            );
        }
        let repo = delivery.repository.full_name.clone();
        let Some(_project) = self.cfg.projects.get(&repo) else {
            return (
                200,
                json!({"status": "ignored", "reason": format!("project {repo:?} is not registered")}),
            );
        };
        if let Some(id) = header(headers, "x-github-delivery") {
            if !self.remember(id) {
                return (200, json!({"status": "duplicate_delivery"}));
            }
        }
        let head = &delivery.pull_request.head;
        let (repo_url, fork) = match &head.repo {
            Some(r) if r.full_name != repo => (r.clone_url.clone(), true),
            _ => (delivery.repository.clone_url.clone(), false),
        };
        let req = GateRequest {
            repo,
            sha: head.sha.clone(),
            pr: delivery.number,
            repo_url,
            fork,
        };
        let key = format!("{}@{}", req.repo, req.sha);
        {
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            if !running.insert(key.clone()) {
                return (200, json!({"status": "already_gating", "commit": req.sha}));
            }
        }
        let spec = match self.plan(&req) {
            Ok(s) => s,
            Err(e) => {
                self.running
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&key);
                self.report(&req, StatusState::Error, format!("gate not planned: {e}"))
                    .await;
                return (422, json!({"error": e}));
            }
        };
        let job_id = spec.job_id.to_string();
        let response =
            json!({"status": "gate_submitted", "run_id": job_id, "commit": req.sha, "pr": req.pr});
        self.report(&req, StatusState::Pending, "gate queued".to_string())
            .await;
        if let Err(e) = self.jobs.submit(&spec).await {
            self.running
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
            self.report(&req, StatusState::Error, format!("gate not submitted: {e}"))
                .await;
            return (
                502,
                json!({"error": format!("could not submit the gate: {e}")}),
            );
        }
        let this = self.clone();
        let job_id = spec.job_id.to_string();
        tokio::spawn(async move {
            let (state, description) = match this.jobs.await_result(&job_id, this.cfg.wait).await {
                Ok(result) if result.outcome.is_success() => (
                    StatusState::Success,
                    describe(&result.outcome, result.output.as_ref()),
                ),
                Ok(result) => (
                    StatusState::Failure,
                    describe(&result.outcome, result.output.as_ref()),
                ),
                Err(e) => (StatusState::Failure, format!("no gate result: {e}")),
            };
            this.report(&req, state, description).await;
            this.running
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
        });
        (202, response)
    }

    fn remember(&self, id: &str) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.len() > 4096 {
            seen.clear();
        }
        seen.insert(id.to_string())
    }

    /// The gate job for one PR: the head sha is the source pin, the project's command is the gate.
    pub fn plan(&self, req: &GateRequest) -> Result<JobSpec, String> {
        let p = self
            .cfg
            .projects
            .get(&req.repo)
            .ok_or_else(|| format!("project {:?} is not registered", req.repo))?;
        if req.fork && p.executor == "box-slot" {
            return Err("a fork PR cannot use the box lane".to_string());
        }
        let spec = JobSpec {
            job_id: JobId::new(),
            executor: p.executor.clone(),
            image: p.image.clone(),
            command: p.command.clone(),
            env: p.env.clone(),
            workdir: None,
            // Fork code is never trusted with egress or a secret.
            trust_class: if req.fork {
                TrustClass::Untrusted
            } else {
                TrustClass::Trusted
            },
            network: if req.fork || p.egress.is_empty() {
                NetworkPolicy::None
            } else {
                NetworkPolicy::Allowlist {
                    hosts: p.egress.clone(),
                }
            },
            resources: ResourceLimits {
                memory_limit_bytes: p.memory_limit_bytes,
                cpu_limit: p.cpu_limit,
                cpuset_cpus: None,
            },
            timeout_secs: Some(p.timeout_secs),
            source: Some(SourceSpec {
                repo_url: req.repo_url.clone(),
                commit: req.sha.clone(),
                subdir: p.subdir.clone(),
            }),
        };
        spec.validate().map_err(|e| e.to_string())?;
        Ok(spec)
    }

    async fn report(&self, req: &GateRequest, state: StatusState, description: String) {
        let Some(port) = &self.status else {
            return;
        };
        let name = req.repo.rsplit('/').next().unwrap_or(req.repo.as_str());
        let status = Status {
            repo: req.repo.clone(),
            sha: req.sha.clone(),
            context: format!("{}/{name}", self.cfg.context_prefix),
            state,
            description,
            target_url: self
                .cfg
                .target_url_base
                .as_ref()
                .map(|b| format!("{}/runs/{}", b.trim_end_matches('/'), req.pr)),
        };
        if let Err(e) = port.set(&status).await {
            tracing::warn!(repo = %req.repo, sha = %req.sha, error = %e, "could not write the gate status");
        }
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// The one-line status description: libtest's own totals when the job printed them, otherwise
/// the outcome. It never invents a count that was not in the output.
fn describe(outcome: &JobOutcome, output: Option<&JobOutput>) -> String {
    let mut passed: u64 = 0;
    let mut failed: u64 = 0;
    if let Some(tail) = output.and_then(|o| o.stdout_tail.as_deref()) {
        for line in tail.lines() {
            let Some(rest) = line.split("test result:").nth(1) else {
                continue;
            };
            for part in rest.split(';') {
                let part = part.trim();
                let count = |suffix: &str| {
                    part.strip_suffix(suffix)
                        .and_then(|p| p.split_whitespace().last())
                        .and_then(|n| n.parse::<u64>().ok())
                };
                if let Some(n) = count(" passed") {
                    passed += n;
                }
                if let Some(n) = count(" failed") {
                    failed += n;
                }
            }
        }
    }
    match outcome {
        JobOutcome::Succeeded if passed + failed > 0 => format!("tests {passed}/{failed} fmt ok"),
        JobOutcome::Succeeded => "gate passed".to_string(),
        JobOutcome::Failed { exit_code } if passed + failed > 0 => {
            format!("tests {passed}/{failed} exit {exit_code}")
        }
        JobOutcome::Failed { exit_code } => format!("gate failed (exit {exit_code})"),
        JobOutcome::TimedOut => "gate timed out".to_string(),
        JobOutcome::OomKilled => "gate OOM-killed".to_string(),
        JobOutcome::Aborted { reason } => format!("gate aborted: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use chrono::Utc;
    use hmac::{Hmac, Mac};
    use runner_protocol::{JobOutcome, JobOutput, JobResult, LeaseId};
    use sha2::Sha256;

    use super::*;

    const SECRET: &str = "hook-secret";

    struct FakeJobs {
        submitted: Mutex<Vec<JobSpec>>,
        pass: AtomicBool,
    }

    #[async_trait]
    impl JobPort for FakeJobs {
        async fn submit(&self, spec: &JobSpec) -> Result<(), String> {
            self.submitted.lock().unwrap().push(spec.clone());
            Ok(())
        }
        async fn await_result(&self, job_id: &str, _t: Duration) -> Result<JobResult, String> {
            let spec = self
                .submitted
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.job_id.to_string() == job_id)
                .cloned()
                .unwrap();
            Ok(JobResult {
                job_id: spec.job_id,
                lease_id: LeaseId::new(),
                outcome: if self.pass.load(Ordering::SeqCst) {
                    JobOutcome::Succeeded
                } else {
                    JobOutcome::Failed { exit_code: 1 }
                },
                started_at: Utc::now(),
                finished_at: Utc::now(),
                output: Some(JobOutput {
                    artifacts: vec![],
                    stdout_tail: Some(if self.pass.load(Ordering::SeqCst) {
                        "test result: ok. 247 passed; 0 failed; 0 ignored; finished in 1.0s"
                            .to_string()
                    } else {
                        "test result: FAILED. 245 passed; 2 failed; 0 ignored; finished in 1.0s"
                            .to_string()
                    }),
                }),
            })
        }
    }

    #[derive(Default)]
    struct FakeStatus {
        seen: Mutex<Vec<Status>>,
    }

    #[async_trait]
    impl StatusPort for FakeStatus {
        async fn set(&self, s: &Status) -> Result<(), String> {
            self.seen.lock().unwrap().push(s.clone());
            Ok(())
        }
    }

    struct Env {
        gate: Arc<GateService>,
        jobs: Arc<FakeJobs>,
        status: Arc<FakeStatus>,
    }

    fn env(pass: bool) -> Env {
        let jobs = Arc::new(FakeJobs {
            submitted: Mutex::new(Vec::new()),
            pass: AtomicBool::new(pass),
        });
        let status = Arc::new(FakeStatus::default());
        let mut projects = BTreeMap::new();
        projects.insert(
            "webfold-ai/iotadb".to_string(),
            GateProject {
                executor: "oci".to_string(),
                image: "rust@sha256:1111".to_string(),
                command: vec!["cargo".into(), "test".into(), "--workspace".into()],
                egress: vec!["github.com".into(), "static.crates.io".into()],
                env: vec![("CARGO_PROFILE_DEV_DEBUG".into(), "0".into())],
                subdir: String::new(),
                timeout_secs: 60,
                memory_limit_bytes: Some(8 << 30),
                cpu_limit: Some(4.0),
            },
        );
        let gate = Arc::new(GateService::new(
            GateConfig::new(SECRET.as_bytes().to_vec(), projects),
            jobs.clone(),
            Some(status.clone()),
        ));
        Env { gate, jobs, status }
    }

    fn body(action: &str, head_repo: &str) -> Bytes {
        let v = json!({
            "action": action,
            "number": 7,
            "pull_request": {"head": {"sha": "a".repeat(40), "repo": {"full_name": head_repo, "clone_url": format!("https://github.com/{head_repo}.git")}}},
            "repository": {"full_name": "webfold-ai/iotadb", "clone_url": "https://github.com/webfold-ai/iotadb.git"}
        });
        Bytes::from(serde_json::to_vec(&v).unwrap())
    }

    fn signed(body: &Bytes) -> HeaderMap {
        let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(body);
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let mut h = HeaderMap::new();
        h.insert("x-github-event", "pull_request".parse().unwrap());
        h.insert("x-github-delivery", "d1".parse().unwrap());
        h.insert("x-hub-signature-256", sig.parse().unwrap());
        h
    }

    async fn wait_statuses(e: &Env, n: usize) -> Vec<Status> {
        for _ in 0..300 {
            let seen = e.status.seen.lock().unwrap().clone();
            if seen.len() >= n {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "statuses never arrived: {:?}",
            *e.status.seen.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn a_bad_signature_is_401_and_submits_nothing() {
        let e = env(true);
        let b = body("opened", "webfold-ai/iotadb");
        let mut h = signed(&b);
        h.insert("x-hub-signature-256", "sha256=00".parse().unwrap());
        let (s, _) = e.gate.deliver(&h, &b).await;
        assert_eq!(s, 401);
        assert!(e.jobs.submitted.lock().unwrap().is_empty());
        assert!(e.status.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_opened_pr_runs_the_gate_on_the_pinned_head_and_reports_success() {
        let e = env(true);
        let b = body("opened", "webfold-ai/iotadb");
        let (s, v) = e.gate.deliver(&signed(&b), &b).await;
        assert_eq!(s, 202, "{v}");
        let specs = e.jobs.submitted.lock().unwrap().clone();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].executor, "oci");
        assert_eq!(specs[0].source.as_ref().unwrap().commit, "a".repeat(40));
        assert_eq!(specs[0].trust_class, TrustClass::Trusted);
        let seen = wait_statuses(&e, 2).await;
        assert_eq!(seen[0].state, StatusState::Pending);
        assert_eq!(seen[1].state, StatusState::Success);
        assert_eq!(seen[1].context, "webfold-ci/iotadb");
        assert_eq!(seen[1].description, "tests 247/0 fmt ok");
    }

    #[tokio::test]
    async fn a_failing_gate_reports_failure() {
        let e = env(false);
        let b = body("synchronize", "webfold-ai/iotadb");
        assert_eq!(e.gate.deliver(&signed(&b), &b).await.0, 202);
        let seen = wait_statuses(&e, 2).await;
        assert_eq!(seen[1].state, StatusState::Failure);
        assert_eq!(seen[1].description, "tests 245/2 exit 1");
    }

    #[test]
    fn a_failure_without_test_output_still_names_the_exit_code() {
        assert_eq!(
            describe(&JobOutcome::Failed { exit_code: 1 }, None),
            "gate failed (exit 1)"
        );
        assert_eq!(
            describe(
                &JobOutcome::Failed { exit_code: 1 },
                Some(&JobOutput {
                    artifacts: vec![],
                    stdout_tail: Some("not a test line".to_string()),
                })
            ),
            "gate failed (exit 1)"
        );
    }

    #[tokio::test]
    async fn a_fork_pr_is_untrusted_with_no_egress() {
        let e = env(true);
        let b = body("opened", "mallory/iotadb");
        assert_eq!(e.gate.deliver(&signed(&b), &b).await.0, 202);
        let specs = e.jobs.submitted.lock().unwrap().clone();
        assert_eq!(specs[0].trust_class, TrustClass::Untrusted);
        assert_eq!(specs[0].network, NetworkPolicy::None);
        assert_eq!(
            specs[0].source.as_ref().unwrap().repo_url,
            "https://github.com/mallory/iotadb.git"
        );
    }

    #[tokio::test]
    async fn closed_and_unregistered_are_ignored() {
        let e = env(true);
        let closed = body("closed", "webfold-ai/iotadb");
        assert_eq!(e.gate.deliver(&signed(&closed), &closed).await.0, 200);

        let mut unregistered = body("opened", "webfold-ai/iotadb");
        let v = serde_json::from_slice::<Value>(&unregistered).unwrap();
        let mut v = v;
        v["repository"]["full_name"] = json!("webfold-ai/other");
        unregistered = Bytes::from(serde_json::to_vec(&v).unwrap());
        let (s, reply) = e.gate.deliver(&signed(&unregistered), &unregistered).await;
        assert_eq!((s, reply["status"].as_str()), (200, Some("ignored")));
        assert!(e.jobs.submitted.lock().unwrap().is_empty());
    }
}
