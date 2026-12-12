//! End-to-end flow tests: a signed GitHub webhook in, a live release on a fake edge out, with
//! fakes standing in for the job queue, the edge and the workload deployer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::Request;
use chrono::Utc;
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use pipeline_intake::driver::{Driver, DriverConfig};
use pipeline_intake::ports::{
    DeployRequest, Deployer, EdgePort, EdgeResponse, Environment, JobPort, NoRunners, Status,
    StatusPort, StatusState,
};
use pipeline_intake::server::{router, AppState};
use runner_protocol::{JobOutcome, JobOutput, JobResult, JobSpec, LeaseId, OutputArtifact};
use saga_pipeline::build::{Egress, PublishPolicy, RecipeRef};
use saga_pipeline::edge::{EdgeRequest, Method};
use saga_pipeline::intake::{IntakeConfig, ProjectConfig};
use saga_pipeline::lane::{ArtifactKind, Lane};
use saga_pipeline::runner::PoolLimits;
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::sync::Notify;
use tower::ServiceExt;

const SECRET: &[u8] = b"hook-secret";
const TOKEN: &str = "api-token";
const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const EV: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

// ── fakes ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Build {
    FullEvidence,
    NoEvidence,
    Fails,
    LocalOnly,
}

struct FakeJobs {
    submitted: Mutex<Vec<JobSpec>>,
    build: Build,
    tests_pass: bool,
    submit_fails: AtomicBool,
    /// Make `submit` slow, so concurrent deliveries overlap.
    submit_delay: Duration,
    /// When set, `await_result` for the build blocks until notified.
    gate: Option<Arc<Notify>>,
}

impl FakeJobs {
    fn new(build: Build) -> Self {
        Self {
            submitted: Mutex::new(Vec::new()),
            build,
            tests_pass: true,
            submit_fails: AtomicBool::new(false),
            submit_delay: Duration::ZERO,
            gate: None,
        }
    }
    fn executors(&self) -> Vec<String> {
        self.submitted
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.executor.clone())
            .collect()
    }
}

fn artifact(kind: &str, digest: &str, uri: &str) -> OutputArtifact {
    OutputArtifact {
        kind: kind.to_string(),
        uri: uri.to_string(),
        digest: digest.to_string(),
    }
}

#[async_trait]
impl JobPort for FakeJobs {
    async fn submit(&self, spec: &JobSpec) -> Result<(), String> {
        if !self.submit_delay.is_zero() {
            tokio::time::sleep(self.submit_delay).await;
        }
        if self.submit_fails.load(Ordering::SeqCst) {
            return Err("iotadb unreachable".to_string());
        }
        self.submitted.lock().unwrap().push(spec.clone());
        Ok(())
    }

    async fn await_result(&self, job_id: &str, _timeout: Duration) -> Result<JobResult, String> {
        let spec = self
            .submitted
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.job_id.to_string() == job_id)
            .cloned()
            .ok_or_else(|| format!("no such job {job_id}"))?;
        let (outcome, output) = if spec.executor == "buildkit" {
            if let Some(g) = &self.gate {
                g.notified().await;
            }
            match self.build {
                Build::Fails => (JobOutcome::Failed { exit_code: 1 }, None),
                Build::LocalOnly => (
                    JobOutcome::Succeeded,
                    Some(JobOutput {
                        artifacts: vec![artifact("oci-image-local", DIGEST, &spec.image)],
                        ..JobOutput::default()
                    }),
                ),
                b => {
                    let uri = format!("registry.example/tenants/site@{DIGEST}");
                    let mut arts = vec![artifact("oci-image", DIGEST, &uri)];
                    if b == Build::FullEvidence {
                        arts.push(artifact("sbom", EV, "oci://sbom"));
                        arts.push(artifact("provenance", EV, "oci://prov"));
                        arts.push(artifact("signature", EV, "oci://sig"));
                    }
                    (
                        JobOutcome::Succeeded,
                        Some(JobOutput {
                            artifacts: arts,
                            ..JobOutput::default()
                        }),
                    )
                }
            }
        } else if self.tests_pass {
            (JobOutcome::Succeeded, None)
        } else {
            (JobOutcome::Failed { exit_code: 2 }, None)
        };
        Ok(JobResult {
            job_id: spec.job_id,
            lease_id: LeaseId::new(),
            outcome,
            started_at: Utc::now(),
            finished_at: Utc::now(),
            output,
        })
    }
}

/// A miniature edge-lb control API: staged and live tables, readiness controlled by a flag.
struct FakeEdge {
    requests: Mutex<Vec<EdgeRequest>>,
    staged: Mutex<BTreeMap<String, (String, String)>>,
    live: Mutex<BTreeMap<String, (String, String)>>,
    ready: AtomicBool,
    probes: AtomicUsize,
    /// When non-zero, every probe answers with this status (a broken edge).
    probe_status: AtomicU16,
}

impl FakeEdge {
    fn new(ready: bool) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            staged: Mutex::new(BTreeMap::new()),
            live: Mutex::new(BTreeMap::new()),
            ready: AtomicBool::new(ready),
            probes: AtomicUsize::new(0),
            probe_status: AtomicU16::new(0),
        }
    }
    fn paths(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| format!("{} {}", method(r.method), r.path))
            .collect()
    }
    fn live_unit(&self, host: &str) -> Option<String> {
        self.live.lock().unwrap().get(host).map(|(u, _)| u.clone())
    }
}

fn method(m: Method) -> &'static str {
    match m {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Delete => "DELETE",
    }
}

fn resp(status: u16, body: Value) -> Result<EdgeResponse, String> {
    Ok(EdgeResponse {
        status,
        body: body.to_string(),
    })
}

#[async_trait]
impl EdgePort for FakeEdge {
    async fn send(&self, req: &EdgeRequest) -> Result<EdgeResponse, String> {
        self.requests.lock().unwrap().push(req.clone());
        let p = req.path.as_str();
        match (req.method, p) {
            (Method::Post, "/control/releases") => {
                let b = req.body.clone().unwrap();
                self.staged.lock().unwrap().insert(
                    b["hostname"].as_str().unwrap().to_string(),
                    (
                        b["unit_id"].as_str().unwrap().to_string(),
                        b["target"].as_str().unwrap().to_string(),
                    ),
                );
                resp(201, json!({"status": "staged"}))
            }
            (Method::Get, "/control/releases") => {
                let live = self.live.lock().unwrap();
                let releases: Vec<Value> = live
                    .iter()
                    .map(|(h, (u, t))| json!({"hostname": h, "state": "live", "unit": {"id": u, "target": t}}))
                    .collect();
                resp(200, json!({"releases": releases}))
            }
            (Method::Post, p) if p.ends_with("/probe") => {
                self.probes.fetch_add(1, Ordering::SeqCst);
                let forced = self.probe_status.load(Ordering::SeqCst);
                if forced != 0 {
                    return Ok(EdgeResponse {
                        status: forced,
                        body: "edge exploded".to_string(),
                    });
                }
                let host = p
                    .trim_start_matches("/control/releases/")
                    .trim_end_matches("/probe")
                    .to_string();
                let staged = self.staged.lock().unwrap().get(&host).cloned();
                match staged {
                    None => resp(404, json!("no staged release for this alias")),
                    Some(unit) if self.ready.load(Ordering::SeqCst) => {
                        if self
                            .live
                            .lock()
                            .unwrap()
                            .get(&host)
                            .is_some_and(|(u, _)| *u == unit.0)
                        {
                            return Ok(EdgeResponse {
                                status: 409,
                                body: "alias is already live; nothing to probe".to_string(),
                            });
                        }
                        self.staged.lock().unwrap().remove(&host);
                        self.live.lock().unwrap().insert(host.clone(), unit);
                        resp(200, json!({"hostname": host, "status": "live"}))
                    }
                    Some(_) => resp(200, json!({"hostname": host, "status": "not_ready"})),
                }
            }
            (Method::Post, p) if p.ends_with("/retire") => {
                let host = p
                    .trim_start_matches("/control/releases/")
                    .trim_end_matches("/retire");
                match self.live.lock().unwrap().remove(host) {
                    Some(_) => resp(200, json!({"status": "retired"})),
                    None => Ok(EdgeResponse {
                        status: 404,
                        body: "no live release to retire".to_string(),
                    }),
                }
            }
            (Method::Post, p) if p.ends_with("/rollback") => {
                resp(200, json!({"status": "rolled_back"}))
            }
            (Method::Delete, p) => {
                let host = p.trim_start_matches("/control/releases/");
                self.staged.lock().unwrap().remove(host);
                resp(200, json!({"status": "cancelled"}))
            }
            _ => resp(400, json!("unexpected request")),
        }
    }
}

struct FakeDeployer {
    requests: Mutex<Vec<DeployRequest>>,
    retired: Mutex<Vec<String>>,
    fails: bool,
}
#[async_trait]
impl Deployer for FakeDeployer {
    async fn deploy(&self, req: &DeployRequest) -> Result<String, String> {
        self.requests.lock().unwrap().push(req.clone());
        if self.fails {
            return Err("no capacity".to_string());
        }
        Ok("http://10.0.0.9:8080".to_string())
    }

    async fn retire(&self, hostname: &str) -> Result<(), String> {
        self.retired.lock().unwrap().push(hostname.to_string());
        Ok(())
    }
}

// ── harness ─────────────────────────────────────────────────────────────

#[derive(Default)]
struct FakeStatus {
    seen: Mutex<Vec<Status>>,
    fails: AtomicBool,
}

#[async_trait]
impl StatusPort for FakeStatus {
    async fn set(&self, status: &Status) -> Result<(), String> {
        self.seen.lock().unwrap().push(status.clone());
        if self.fails.load(Ordering::SeqCst) {
            return Err("github is down".to_string());
        }
        Ok(())
    }
}

struct Env {
    app: axum::Router,
    state: AppState,
    jobs: Arc<FakeJobs>,
    edge: Arc<FakeEdge>,
    deployer: Arc<FakeDeployer>,
    status: Arc<FakeStatus>,
}

fn project(policy: PublishPolicy, test: &[&str]) -> ProjectConfig {
    ProjectConfig {
        slug: "site".into(),
        repo_url: "https://github.com/acme/site.git".into(),
        subdir: String::new(),
        production_hostname: "site.example.com".into(),
        recipe: RecipeRef {
            id: "static-site".into(),
            version: "1.0.0".into(),
        },
        toolchain: "builder@sha256:1".into(),
        artifact: ArtifactKind::OciImage,
        lane: None,
        env_snapshot_ref: None,
        egress: Egress::Allowlist(vec!["registry.npmjs.org".into()]),
        approvals_required: 1,
        test_command: test.iter().map(|s| (*s).to_string()).collect(),
        health_path: "/healthz".into(),
        publish_policy: policy,
    }
}

fn env_with(
    jobs: FakeJobs,
    edge_ready: bool,
    deployer_fails: bool,
    policy: PublishPolicy,
    test: &[&str],
    token: Option<&str>,
) -> Env {
    let jobs = Arc::new(jobs);
    let edge = Arc::new(FakeEdge::new(edge_ready));
    let deployer = Arc::new(FakeDeployer {
        requests: Mutex::new(Vec::new()),
        retired: Mutex::new(Vec::new()),
        fails: deployer_fails,
    });
    let mut cfg = DriverConfig::new(
        "registry.example/tenants",
        "tascloud.dev",
        vec![Lane::OciDocker],
    );
    cfg.probe_attempts = 3;
    cfg.probe_interval = Duration::from_millis(1);
    cfg.build_wait = Duration::from_secs(5);
    let driver = Driver::new(cfg, jobs.clone(), edge.clone(), deployer.clone());
    let status = Arc::new(FakeStatus::default());
    let driver = Arc::new(driver.with_status(status.clone(), "webfold-ci", None));
    let mut projects = BTreeMap::new();
    projects.insert("acme/site".to_string(), project(policy, test));
    let icfg = IntakeConfig {
        webhook_secret: SECRET.to_vec(),
        preview_domain: "tascloud.dev".into(),
        projects,
        pool: PoolLimits {
            max_cpu: 16,
            max_mem_gb: 64,
            max_disk_gb: 200,
        },
    };
    let state = AppState::new(icfg, driver, Arc::new(NoRunners), token.map(str::to_string));
    Env {
        app: router(state.clone()),
        state,
        jobs,
        edge,
        deployer,
        status,
    }
}

fn happy() -> Env {
    env_with(
        FakeJobs::new(Build::FullEvidence),
        true,
        false,
        PublishPolicy::PRODUCTION,
        &["npm", "test"],
        Some(TOKEN),
    )
}

fn sign(body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn call(app: &axum::Router, req: Request<Body>) -> (u16, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn webhook(app: &axum::Router, event: &str, delivery: &str, body: &Value) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("/webhooks/github")
        .header("x-github-event", event)
        .header("x-github-delivery", delivery)
        .header("x-hub-signature-256", sign(&bytes))
        .body(Body::from(bytes))
        .unwrap();
    call(app, req).await
}

fn repo(full: &str) -> Value {
    json!({"full_name": full, "clone_url": format!("https://github.com/{full}.git"), "default_branch": "main"})
}

fn push(branch: &str, sha: char) -> Value {
    json!({"ref": format!("refs/heads/{branch}"), "after": sha.to_string().repeat(40), "repository": repo("acme/site"), "sender": {"login": "alice"}})
}

async fn api(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    actor: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    if let Some(a) = actor {
        b = b.header("x-actor", a);
    }
    let body = body.map_or_else(Body::empty, |v| Body::from(serde_json::to_vec(&v).unwrap()));
    call(app, b.body(body).unwrap()).await
}

/// Poll a run until its status matches, or fail the test after ~3s.
async fn wait_for(app: &axum::Router, run_id: &str, want: &str) -> Value {
    for _ in 0..300 {
        let (_, v) = api(app, "GET", &format!("/runs/{run_id}"), None, None, None).await;
        if v["status"]["state"] == want {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (_, v) = api(app, "GET", &format!("/runs/{run_id}"), None, None, None).await;
    panic!("run never reached {want}: {v:#}");
}

// ── tests ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_branch_push_builds_tests_deploys_and_goes_live_on_a_preview_hostname() {
    let e = happy();
    let (status, v) = webhook(&e.app, "push", "d1", &push("feat/login", 'a')).await;
    assert_eq!(status, 202, "{v}");
    assert_eq!(v["status"], "build_submitted");
    let host = v["hostname"].as_str().unwrap().to_string();
    assert!(
        host.starts_with("site--feat-login-") && host.ends_with(".tascloud.dev"),
        "{host}"
    );

    let done = wait_for(&e.app, v["run_id"].as_str().unwrap(), "succeeded").await;
    assert_eq!(done["digest"], DIGEST);

    // The build was a buildkit job on the pinned commit; the test ran in the built image.
    assert_eq!(e.jobs.executors(), vec!["buildkit", "oci"]);
    let specs = e.jobs.submitted.lock().unwrap().clone();
    assert_eq!(specs[0].source.as_ref().unwrap().commit, "a".repeat(40));
    assert_eq!(
        specs[1].image,
        format!("registry.example/tenants/site@{DIGEST}")
    );
    assert_eq!(
        specs[1].command,
        vec!["npm".to_string(), "test".to_string()]
    );

    // The edge serves exactly that digest on that hostname.
    assert_eq!(e.edge.live_unit(&host).as_deref(), Some(DIGEST));
    let d = e.deployer.requests.lock().unwrap().clone();
    assert_eq!((d.len(), d[0].environment), (1, Environment::Preview));
    assert!(
        d[0].image.ends_with(DIGEST),
        "deploys are by digest, never a tag"
    );
}

#[tokio::test]
async fn production_waits_for_a_different_person_then_promotes_the_same_digest() {
    let e = happy();
    let (status, v) = webhook(&e.app, "push", "d1", &push("main", 'b')).await;
    assert_eq!(status, 202, "{v}");
    let run = v["run_id"].as_str().unwrap().to_string();
    assert_eq!(v["hostname"], "site.example.com");

    let waiting = wait_for(&e.app, &run, "awaiting_approval").await;
    assert_eq!(waiting["digest"], DIGEST);
    // Staging is live on the digest; production is not touched yet.
    assert_eq!(
        e.edge.live_unit("site--staging.tascloud.dev").as_deref(),
        Some(DIGEST)
    );
    assert_eq!(e.edge.live_unit("site.example.com"), None);

    // The API demands a token and an actor.
    let p = format!("/runs/{run}/approve");
    assert_eq!(
        api(&e.app, "POST", &p, None, Some("bob"), None).await.0,
        401
    );
    assert_eq!(
        api(&e.app, "POST", &p, Some("wrong"), Some("bob"), None)
            .await
            .0,
        401
    );
    assert_eq!(
        api(&e.app, "POST", &p, Some(TOKEN), None, None).await.0,
        400
    );
    // The pusher cannot approve their own run.
    let (s, body) = api(&e.app, "POST", &p, Some(TOKEN), Some("alice"), None).await;
    assert_eq!(s, 409, "{body}");
    assert_eq!(e.edge.live_unit("site.example.com"), None);

    let (s, body) = api(&e.app, "POST", &p, Some(TOKEN), Some("bob"), None).await;
    assert_eq!(
        (s, body["status"].as_str()),
        (200, Some("approved_promoting"))
    );
    wait_for(&e.app, &run, "succeeded").await;

    // Production serves the very digest that was built and verified in staging; nothing rebuilt.
    assert_eq!(
        e.edge.live_unit("site.example.com").as_deref(),
        Some(DIGEST)
    );
    assert_eq!(
        e.jobs.executors(),
        vec!["buildkit", "oci"],
        "one build, one test, no second build"
    );
    let deploys = e.deployer.requests.lock().unwrap().clone();
    let envs: Vec<_> = deploys.iter().map(|d| d.environment).collect();
    assert_eq!(envs, vec![Environment::Staging, Environment::Production]);
    for d in &deploys {
        assert!(
            d.image.ends_with(&format!("@{DIGEST}")),
            "{:?} deploys {} instead of the pinned digest",
            d.environment,
            d.image
        );
    }
}

#[tokio::test]
async fn a_rejection_stops_production_and_nothing_goes_live() {
    let e = happy();
    let (_, v) = webhook(&e.app, "push", "d1", &push("main", 'b')).await;
    let run = v["run_id"].as_str().unwrap().to_string();
    wait_for(&e.app, &run, "awaiting_approval").await;
    let (s, _) = api(
        &e.app,
        "POST",
        &format!("/runs/{run}/reject"),
        Some(TOKEN),
        Some("bob"),
        Some(json!({"reason": "not today"})),
    )
    .await;
    assert_eq!(s, 200);
    let st = wait_for(&e.app, &run, "failed").await;
    assert!(st["status"]["reason"]
        .as_str()
        .unwrap()
        .contains("not today"));
    assert_eq!(e.edge.live_unit("site.example.com"), None);
}

#[tokio::test]
async fn production_refuses_an_artifact_without_the_evidence_its_policy_demands() {
    let e = env_with(
        FakeJobs::new(Build::NoEvidence),
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "d1", &push("main", 'b')).await;
    let st = wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;
    assert_eq!(st["status"]["stage"], "build");
    assert!(
        st["status"]["reason"]
            .as_str()
            .unwrap()
            .contains("evidence"),
        "{st}"
    );
    assert!(
        e.deployer.requests.lock().unwrap().is_empty(),
        "nothing deployed"
    );
    assert!(e.edge.paths().is_empty(), "the edge was never touched");
}

#[tokio::test]
async fn a_project_can_opt_out_of_evidence_explicitly() {
    let lax = PublishPolicy {
        require_sbom: false,
        require_provenance: false,
        require_signature: false,
    };
    let e = env_with(
        FakeJobs::new(Build::NoEvidence),
        true,
        false,
        lax,
        &[],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "d1", &push("main", 'b')).await;
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "awaiting_approval").await;
}

#[tokio::test]
async fn a_local_only_image_can_never_be_deployed() {
    let e = env_with(
        FakeJobs::new(Build::LocalOnly),
        true,
        false,
        PublishPolicy::PREVIEW,
        &[],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    let st = wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;
    assert!(
        st["status"]["reason"]
            .as_str()
            .unwrap()
            .contains("registry image"),
        "{st}"
    );
    assert!(e.deployer.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_build_and_a_failed_test_each_stop_the_run_at_their_stage() {
    let e = env_with(
        FakeJobs::new(Build::Fails),
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    let st = wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;
    assert_eq!(st["status"]["stage"], "build");

    let mut jobs = FakeJobs::new(Build::FullEvidence);
    jobs.tests_pass = false;
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &["npm", "test"],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    let st = wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;
    assert_eq!(st["status"]["stage"], "test");
    assert!(
        e.deployer.requests.lock().unwrap().is_empty(),
        "failing tests never reach a deploy"
    );
    assert!(e.edge.paths().is_empty());
}

#[tokio::test]
async fn a_unit_that_never_becomes_ready_is_dropped_from_the_edge_and_fails_the_deploy() {
    let e = env_with(
        FakeJobs::new(Build::FullEvidence),
        false,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    let host = v["hostname"].as_str().unwrap().to_string();
    let st = wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;
    assert_eq!(st["status"]["stage"], "deploy_preview");
    assert!(
        st["status"]["reason"]
            .as_str()
            .unwrap()
            .contains("not ready"),
        "{st}"
    );
    assert_eq!(
        e.edge.probes.load(Ordering::SeqCst),
        3,
        "it asked the edge to probe three times"
    );
    assert!(
        e.edge.paths().last().unwrap().starts_with("DELETE "),
        "the staged unit was cancelled"
    );
    assert_eq!(e.edge.live_unit(&host), None);
}

#[tokio::test]
async fn a_missing_workload_backend_fails_loudly_instead_of_pretending() {
    let e = env_with(
        FakeJobs::new(Build::FullEvidence),
        true,
        true,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    let st = wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;
    assert!(
        st["status"]["reason"]
            .as_str()
            .unwrap()
            .contains("deploy failed"),
        "{st}"
    );
    assert!(e.edge.paths().is_empty());
}

#[tokio::test]
async fn redelivered_webhooks_and_the_same_commit_in_flight_build_once() {
    let gate = Arc::new(Notify::new());
    let mut jobs = FakeJobs::new(Build::FullEvidence);
    jobs.gate = Some(gate.clone());
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );

    let (s, first) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    assert_eq!(s, 202);
    // GitHub redelivers the same delivery id.
    let (s, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    assert_eq!((s, v["status"].as_str()), (200, Some("duplicate_delivery")));
    // A different delivery for the same commit while the first build is still running.
    let (s, v) = webhook(&e.app, "push", "d2", &push("feat/x", 'c')).await;
    assert_eq!((s, v["status"].as_str()), (200, Some("already_building")));
    assert_eq!(v["run_id"], first["run_id"]);
    assert_eq!(
        e.jobs.executors(),
        vec!["buildkit"],
        "exactly one build job"
    );

    gate.notify_waiters();
    gate.notify_one();
    wait_for(&e.app, first["run_id"].as_str().unwrap(), "succeeded").await;
}

#[tokio::test]
async fn closing_a_pr_takes_its_preview_out_of_service_and_a_repeat_is_harmless() {
    let e = happy();
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/login", 'a')).await;
    let host = v["hostname"].as_str().unwrap().to_string();
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "succeeded").await;
    assert!(e.edge.live_unit(&host).is_some());

    let closed = json!({
        "action": "closed", "number": 3,
        "pull_request": {"head": {"sha": "d".repeat(40), "ref": "feat/login", "repo": repo("acme/site")}},
        "repository": repo("acme/site"), "sender": {"login": "alice"},
    });
    let (s, v) = webhook(&e.app, "pull_request", "d2", &closed).await;
    assert_eq!(
        (s, v["status"].as_str(), v["hostname"].as_str()),
        (200, Some("torn_down"), Some(host.as_str()))
    );
    assert_eq!(e.edge.live_unit(&host), None);
    assert_eq!(
        e.deployer.retired.lock().unwrap().clone(),
        vec![host.clone()],
        "the workload is removed after traffic is cut"
    );

    let (s, v) = webhook(&e.app, "pull_request", "d3", &closed).await;
    assert_eq!((s, v["status"].as_str()), (200, Some("nothing_live")));
}

#[tokio::test]
async fn untrusted_fork_code_is_refused_a_build_lane_it_cannot_safely_use() {
    let e = happy();
    let fork = json!({
        "action": "opened", "number": 7,
        "pull_request": {"head": {"sha": "c".repeat(40), "ref": "patch-1", "repo": repo("mallory/site")}},
        "repository": repo("acme/site"), "sender": {"login": "mallory"},
    });
    let (s, v) = webhook(&e.app, "pull_request", "d1", &fork).await;
    assert_eq!(s, 422, "{v}");
    assert!(
        e.jobs.executors().is_empty(),
        "nothing was submitted for untrusted code on the shared daemon"
    );
}

#[tokio::test]
async fn authentication_and_registration_come_first() {
    let e = happy();
    let body = serde_json::to_vec(&push("main", 'a')).unwrap();
    let bad = Request::builder()
        .method("POST")
        .uri("/webhooks/github")
        .header("x-github-event", "push")
        .header("x-hub-signature-256", "sha256=00")
        .body(Body::from(body))
        .unwrap();
    assert_eq!(call(&e.app, bad).await.0, 401);

    let stranger = json!({"ref": "refs/heads/main", "after": "a".repeat(40), "repository": repo("mallory/evil"), "sender": {"login": "m"}});
    let (s, v) = webhook(&e.app, "push", "d9", &stranger).await;
    assert_eq!((s, v["status"].as_str()), (200, Some("ignored")));
    assert!(e.jobs.executors().is_empty());
}

#[tokio::test]
async fn the_run_api_is_closed_when_no_token_is_configured() {
    let e = env_with(
        FakeJobs::new(Build::FullEvidence),
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        None,
    );
    let (s, _) = api(
        &e.app,
        "POST",
        "/runs/x/approve",
        Some("anything"),
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(s, 503);
}

#[tokio::test]
async fn a_submit_failure_is_a_502_and_leaves_no_run_behind() {
    let mut jobs = FakeJobs::new(Build::FullEvidence);
    jobs.submit_fails = AtomicBool::new(true);
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );
    let (s, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    assert_eq!(s, 502, "{v}");
    assert!(e.state.driver().store.is_empty());
}

#[tokio::test]
async fn rollback_flips_the_production_hostname_back_through_the_edge() {
    let e = happy();
    let (_, v) = webhook(&e.app, "push", "d1", &push("main", 'b')).await;
    let run = v["run_id"].as_str().unwrap().to_string();
    wait_for(&e.app, &run, "awaiting_approval").await;
    api(
        &e.app,
        "POST",
        &format!("/runs/{run}/approve"),
        Some(TOKEN),
        Some("bob"),
        None,
    )
    .await;
    wait_for(&e.app, &run, "succeeded").await;
    let (s, _) = api(
        &e.app,
        "POST",
        &format!("/runs/{run}/rollback"),
        Some(TOKEN),
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(
        e.edge.paths().last().unwrap(),
        "POST /control/releases/site.example.com/rollback"
    );
    assert_eq!(
        api(
            &e.app,
            "POST",
            "/runs/nope/rollback",
            Some(TOKEN),
            Some("bob"),
            None
        )
        .await
        .0,
        404
    );
}

// ── regressions from review ─────────────────────────────────────────────

#[tokio::test]
async fn a_delivery_that_failed_transiently_is_processed_again_when_redelivered() {
    let jobs = FakeJobs::new(Build::FullEvidence);
    jobs.submit_fails.store(true, Ordering::SeqCst);
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );

    let (s, _) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    assert_eq!(s, 502, "the queue is down");
    e.jobs.submit_fails.store(false, Ordering::SeqCst);

    // GitHub redelivers the same delivery id: it must run, not be swallowed as a duplicate.
    let (s, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    assert_eq!(
        (s, v["status"].as_str()),
        (202, Some("build_submitted")),
        "{v}"
    );
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "succeeded").await;

    // Once it has been accepted, a further redelivery is a duplicate.
    let (s, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    assert_eq!((s, v["status"].as_str()), (200, Some("duplicate_delivery")));
}

#[tokio::test]
async fn concurrent_deliveries_for_one_commit_submit_exactly_one_build() {
    let mut jobs = FakeJobs::new(Build::FullEvidence);
    jobs.submit_delay = Duration::from_millis(150);
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );

    let body = push("feat/x", 'c');
    let (a, b) = tokio::join!(
        webhook(&e.app, "push", "d1", &body),
        webhook(&e.app, "push", "d2", &body)
    );
    let mut statuses = vec![
        a.1["status"].as_str().unwrap().to_string(),
        b.1["status"].as_str().unwrap().to_string(),
    ];
    statuses.sort();
    assert_eq!(
        statuses,
        vec!["already_building", "build_submitted"],
        "{a:?} {b:?}"
    );
    assert_eq!(
        e.jobs.executors(),
        vec!["buildkit"],
        "one build job, not two"
    );
}

#[tokio::test]
async fn a_failed_submission_does_not_leave_the_commit_reserved() {
    let jobs = FakeJobs::new(Build::FullEvidence);
    jobs.submit_fails.store(true, Ordering::SeqCst);
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );
    assert_eq!(
        webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await.0,
        502
    );
    assert_eq!(e.state.building_len(), 0, "the reservation was released");
    e.jobs.submit_fails.store(false, Ordering::SeqCst);
    // A different delivery of the same commit is not told it is already building.
    let (s, v) = webhook(&e.app, "push", "d2", &push("feat/x", 'c')).await;
    assert_eq!(
        (s, v["status"].as_str()),
        (202, Some("build_submitted")),
        "{v}"
    );
}

#[tokio::test]
async fn closing_a_pr_while_it_is_still_building_cancels_the_run_and_nothing_is_ever_deployed() {
    let gate = Arc::new(Notify::new());
    let mut jobs = FakeJobs::new(Build::FullEvidence);
    jobs.gate = Some(gate.clone());
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );

    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/login", 'a')).await;
    let run = v["run_id"].as_str().unwrap().to_string();
    let host = v["hostname"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(30)).await; // the driver is waiting on the build

    let closed = json!({
        "action": "closed", "number": 3,
        "pull_request": {"head": {"sha": "d".repeat(40), "ref": "feat/login", "repo": repo("acme/site")}},
        "repository": repo("acme/site"), "sender": {"login": "alice"},
    });
    let (s, v) = webhook(&e.app, "pull_request", "d2", &closed).await;
    assert_eq!(s, 200, "{v}");

    // The build finishes after the PR was closed.
    gate.notify_waiters();
    gate.notify_one();
    wait_for(&e.app, &run, "cancelled").await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(
        e.deployer.requests.lock().unwrap().is_empty(),
        "no workload was started for a closed PR"
    );
    assert_eq!(e.edge.live_unit(&host), None, "and nothing is served");
    assert!(
        !e.edge.paths().iter().any(|p| p == "POST /control/releases"),
        "the edge was never asked to stage: {:?}",
        e.edge.paths()
    );
}

#[tokio::test]
async fn a_newer_commit_supersedes_an_older_run_for_the_same_hostname() {
    let gate = Arc::new(Notify::new());
    let mut jobs = FakeJobs::new(Build::FullEvidence);
    jobs.gate = Some(gate.clone());
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &[],
        Some(TOKEN),
    );

    let (_, first) = webhook(&e.app, "push", "d1", &push("feat/x", 'a')).await;
    let (s, second) = webhook(&e.app, "push", "d2", &push("feat/x", 'b')).await;
    assert_eq!(s, 202, "{second}");
    assert_eq!(first["hostname"], second["hostname"]);
    let (run_a, run_b) = (
        first["run_id"].as_str().unwrap(),
        second["run_id"].as_str().unwrap(),
    );

    // The older run is cancelled the moment the newer one is admitted.
    let (_, a) = api(&e.app, "GET", &format!("/runs/{run_a}"), None, None, None).await;
    assert_eq!(a["status"]["state"], "cancelled", "{a:#}");
    assert!(a["log"].to_string().contains("superseded"), "{a:#}");

    // Let both drivers reach the gate before opening it.
    tokio::time::sleep(Duration::from_millis(100)).await;
    gate.notify_waiters();
    wait_for(&e.app, run_b, "succeeded").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        e.deployer.requests.lock().unwrap().len(),
        1,
        "only the newest commit was deployed"
    );
    assert!(e
        .edge
        .live_unit(second["hostname"].as_str().unwrap())
        .is_some());
}

#[tokio::test]
async fn a_staged_unit_is_dropped_on_every_failed_probe_not_only_when_it_never_became_ready() {
    let e = happy();
    e.edge.probe_status.store(500, Ordering::SeqCst);
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'c')).await;
    let st = wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;
    assert!(
        st["status"]["reason"]
            .as_str()
            .unwrap()
            .contains("probe failed"),
        "{st}"
    );
    let paths = e.edge.paths();
    assert!(
        paths.last().unwrap().starts_with("DELETE "),
        "the staged unit was cancelled: {paths:?}"
    );
}

#[tokio::test]
async fn re_releasing_a_digest_that_is_already_live_leaves_no_staged_copy_behind() {
    let e = happy();
    let (_, first) = webhook(&e.app, "push", "d1", &push("main", 'b')).await;
    wait_for(
        &e.app,
        first["run_id"].as_str().unwrap(),
        "awaiting_approval",
    )
    .await;
    // The next commit builds to the same digest (the fake build is content-identical).
    let (_, second) = webhook(&e.app, "push", "d2", &push("main", 'c')).await;
    wait_for(
        &e.app,
        second["run_id"].as_str().unwrap(),
        "awaiting_approval",
    )
    .await;
    let paths = e.edge.paths();
    let last_stage = paths
        .iter()
        .rposition(|p| p == "POST /control/releases")
        .unwrap();
    assert!(
        paths[last_stage..].iter().any(|p| p.starts_with("DELETE ")),
        "the 'already live' copy was cancelled, not left pending: {paths:?}"
    );
}

#[tokio::test]
async fn the_in_flight_build_map_does_not_grow_with_finished_runs() {
    let e = happy();
    let (_, v) = webhook(&e.app, "push", "d1", &push("feat/x", 'a')).await;
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "succeeded").await;
    assert_eq!(e.state.building_len(), 1);
    let (_, v) = webhook(&e.app, "push", "d2", &push("feat/x", 'b')).await;
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "succeeded").await;
    assert_eq!(
        e.state.building_len(),
        1,
        "the finished run's entry was pruned"
    );
}

// ── commit status ──────────────────────────────────────────────────────

async fn wait_for_statuses(e: &Env, n: usize) -> Vec<Status> {
    for _ in 0..300 {
        let seen = e.status.seen.lock().unwrap().clone();
        if seen.len() >= n {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "only {} status(es) were written: {:?}",
        e.status.seen.lock().unwrap().len(),
        *e.status.seen.lock().unwrap()
    );
}

#[tokio::test]
async fn a_successful_preview_publishes_pending_then_success_for_the_head_sha() {
    let e = happy();
    let (s, v) = webhook(&e.app, "push", "st1", &push("feat/login", 'a')).await;
    assert_eq!(s, 202, "{v}");
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "succeeded").await;

    let seen = wait_for_statuses(&e, 2).await;
    assert_eq!(seen[0].state, StatusState::Pending);
    assert_eq!(seen[1].state, StatusState::Success);
    for st in &seen {
        assert_eq!(st.repo, "acme/site");
        assert_eq!(st.sha, "a".repeat(40));
        assert_eq!(st.context, "webfold-ci/site");
    }
}

#[tokio::test]
async fn a_failing_gate_publishes_a_failure_naming_the_stage() {
    let mut jobs = FakeJobs::new(Build::FullEvidence);
    jobs.tests_pass = false;
    let e = env_with(
        jobs,
        true,
        false,
        PublishPolicy::PRODUCTION,
        &["cargo", "test"],
        Some(TOKEN),
    );
    let (_, v) = webhook(&e.app, "push", "st2", &push("feat/x", 'b')).await;
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "failed").await;

    let seen = wait_for_statuses(&e, 2).await;
    assert_eq!(seen[1].state, StatusState::Failure);
    assert!(
        seen[1].description.contains("Test"),
        "the failing stage is named: {}",
        seen[1].description
    );
}

#[tokio::test]
async fn a_bad_signature_publishes_no_status_and_submits_nothing() {
    let e = happy();
    let body = serde_json::to_vec(&push("feat/x", 'a')).unwrap();
    let bad = Request::builder()
        .method("POST")
        .uri("/webhooks/github")
        .header("x-github-event", "push")
        .header("x-hub-signature-256", "sha256=00")
        .body(Body::from(body))
        .unwrap();
    assert_eq!(call(&e.app, bad).await.0, 401);
    assert!(e.status.seen.lock().unwrap().is_empty());
    assert!(e.jobs.executors().is_empty());
}

#[tokio::test]
async fn a_forge_outage_does_not_fail_the_run() {
    let e = happy();
    e.status.fails.store(true, Ordering::SeqCst);
    let (_, v) = webhook(&e.app, "push", "st3", &push("feat/x", 'c')).await;
    wait_for(&e.app, v["run_id"].as_str().unwrap(), "succeeded").await;
    let seen = wait_for_statuses(&e, 2).await;
    assert_eq!(seen[1].state, StatusState::Success);
}
