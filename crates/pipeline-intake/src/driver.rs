//! Drives one pipeline run: build -> test -> publish -> deploy -> verify -> (approve) -> promote.
//!
//! The decisions (what a stage means, what may follow what, who may approve) live in
//! `saga_pipeline::run::PipelineRun`; this module performs the side effects each stage needs and
//! reports the outcome back to the machine. A stage that fails stops the run and says why;
//! nothing is retried here except the edge readiness probe (a unit needs a moment to come up).
//!
//! What a production promote does: the artifact that was built, tested and verified in staging
//! is deployed to the production target and the production hostname is flipped to **that
//! digest**. There is no rebuild between staging and production.

use std::sync::Arc;
use std::time::Duration;

use runner_protocol::{JobOutcome, JobSpec};
use saga_pipeline::build::{BuildOutput, EvidenceRef};
use saga_pipeline::edge;
use saga_pipeline::intake::RunRequest;
use saga_pipeline::jobs::{destination_ref, plan_build_job, plan_test_job, JobError, PlannedJob};
use saga_pipeline::lane::Lane;
use saga_pipeline::preview;
use saga_pipeline::run::{PipelineRun, RunError, RunState, Stage};

use crate::ports::{
    DeployRequest, Deployer, EdgePort, Environment, JobPort, Status, StatusPort, StatusState,
};
use crate::store::{RunRecord, RunStore};

#[derive(Debug, Clone)]
pub struct DriverConfig {
    /// Registry (and namespace) images are pushed to, e.g. `registry.example/tenants`.
    pub registry: String,
    /// Lanes the runner pool offers.
    pub lanes: Vec<Lane>,
    /// Base domain for preview and staging hostnames.
    pub preview_domain: String,
    pub build_wait: Duration,
    pub test_wait: Duration,
    /// How many times to ask the edge to probe a freshly staged unit, and how long between.
    pub probe_attempts: u32,
    pub probe_interval: Duration,
}

impl DriverConfig {
    #[must_use]
    pub fn new(
        registry: impl Into<String>,
        preview_domain: impl Into<String>,
        lanes: Vec<Lane>,
    ) -> Self {
        Self {
            registry: registry.into(),
            lanes,
            preview_domain: preview_domain.into(),
            build_wait: Duration::from_secs(3600),
            test_wait: Duration::from_secs(1200),
            probe_attempts: 20,
            probe_interval: Duration::from_secs(3),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    #[error("cannot plan the build: {0}")]
    Plan(JobError),
    #[error("planned job is not a valid lore-runner job: {0}")]
    Spec(String),
    #[error("could not submit the build: {0}")]
    Submit(String),
}

impl StartError {
    /// 422 for a request we will never be able to run, 502 for a backend that may recover.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Plan(_) | Self::Spec(_) => 422,
            Self::Submit(_) => 502,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DriverError {
    #[error("unknown run")]
    UnknownRun,
    #[error("{0}")]
    Run(RunError),
    #[error("{0}")]
    Edge(String),
    #[error("{0}")]
    Other(String),
}

/// What a run started: its id (the build job's id) and the planned lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    pub run_id: String,
    pub lane: Lane,
}

pub struct Driver {
    pub cfg: DriverConfig,
    pub jobs: Arc<dyn JobPort>,
    pub edge: Arc<dyn EdgePort>,
    pub deployer: Arc<dyn Deployer>,
    pub store: RunStore,
    /// Where commit statuses go. `None` means the deployment has no forge token: runs still run.
    status: Option<Arc<dyn StatusPort>>,
    /// Prefix of the status context: the check is `<prefix>/<repo name>`.
    status_context: String,
    /// Base for a run's `target_url`; `{base}/runs/{id}` when set.
    status_target_base: Option<String>,
    /// One lock per hostname. Everything that changes what a hostname serves (a release, a
    /// promote, a teardown) holds it, so a stale run can never land after a newer one or after a
    /// teardown.
    locks: std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

fn new_job_id() -> String {
    runner_protocol::JobId::new().to_string()
}

fn parse_spec(job: serde_json::Value) -> Result<JobSpec, StartError> {
    let spec: JobSpec = serde_json::from_value(job).map_err(|e| StartError::Spec(e.to_string()))?;
    spec.validate()
        .map_err(|e| StartError::Spec(e.to_string()))?;
    Ok(spec)
}

impl Driver {
    #[must_use]
    pub fn new(
        cfg: DriverConfig,
        jobs: Arc<dyn JobPort>,
        edge: Arc<dyn EdgePort>,
        deployer: Arc<dyn Deployer>,
    ) -> Self {
        Self {
            cfg,
            jobs,
            edge,
            deployer,
            store: RunStore::new(),
            status: None,
            status_context: "webfold-ci".to_string(),
            status_target_base: None,
            locks: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Report commit statuses (context `<prefix>/<repo name>`) with an optional target URL base.
    #[must_use]
    pub fn with_status(
        mut self,
        status: Arc<dyn StatusPort>,
        context_prefix: impl Into<String>,
        target_base: Option<String>,
    ) -> Self {
        self.status = Some(status);
        self.status_context = context_prefix.into();
        self.status_target_base = target_base;
        self
    }

    /// Write one commit status for run `id`. A missing port, or a forge that refuses, is a
    /// warning: the run's own result is not changed by whether the status could be published.
    async fn report(&self, id: &str, state: StatusState, description: impl Into<String>) {
        let Some(port) = &self.status else {
            return;
        };
        let Some(rec) = self.store.get(id) else {
            return;
        };
        let repo = rec.req.build.project.clone();
        let sha = rec.req.build.source.commit.clone();
        let name = repo.rsplit('/').next().unwrap_or(repo.as_str()).to_string();
        let status = Status {
            repo,
            sha,
            context: format!("{}/{name}", self.status_context),
            state,
            description: description.into(),
            target_url: self
                .status_target_base
                .as_ref()
                .map(|b| format!("{}/runs/{id}", b.trim_end_matches('/'))),
        };
        if let Err(e) = port.set(&status).await {
            tracing::warn!(run_id = %id, error = %e, "could not write the forge status");
        }
    }

    /// Report the final state of a finished run, if it has one. Pending/running runs write nothing.
    pub async fn report_final(&self, id: &str) {
        let Some(rec) = self.store.get(id) else {
            return;
        };
        let (state, description) = match rec.run.state() {
            RunState::Succeeded => (StatusState::Success, "gate passed".to_string()),
            RunState::Failed { stage, reason } => (
                StatusState::Failure,
                format!("failed at {stage:?}: {reason}"),
            ),
            RunState::Cancelled => (StatusState::Error, "run cancelled".to_string()),
            _ => return,
        };
        self.report(id, state, description).await;
    }

    fn staging_hostname(&self, req: &RunRequest) -> String {
        preview::hostname(&req.slug, "b:staging", &self.cfg.preview_domain)
    }

    /// Plan and submit the build, and record the run. The caller then spawns [`Self::drive`].
    pub async fn start(&self, req: RunRequest) -> Result<Started, StartError> {
        let job_id = new_job_id();
        let destination = destination_ref(&self.cfg.registry, &req.slug, &req.build.source.commit);
        let PlannedJob { lane, job } = plan_build_job(&req, &self.cfg.lanes, &job_id, &destination)
            .map_err(StartError::Plan)?;
        let spec = parse_spec(job)?;
        self.jobs.submit(&spec).await.map_err(StartError::Submit)?;

        let run = PipelineRun::new(req.kind, &req.actor, req.approvals_required)
            .with_policy(req.publish_policy);
        let staging_hostname = self.staging_hostname(&req);
        let hostname = req.hostname.clone();
        self.store.insert(RunRecord {
            id: job_id.clone(),
            req,
            run,
            log: Vec::new(),
            image: None,
            staging_hostname,
        });
        self.store.log(
            &job_id,
            Some(Stage::Build),
            format!("build submitted to lane {}", lane.wire_name()),
        );
        // Newest commit wins: an older run for the same hostname, whatever stage it is in, must
        // not land after this one. (Its in-flight stages notice before touching the edge.)
        let superseded = self.store.cancel_where(
            |r| r.req.hostname == hostname && r.id != job_id,
            &format!("superseded by run {job_id}"),
        );
        if !superseded.is_empty() {
            tracing::info!(%hostname, ?superseded, "older runs for this hostname were superseded");
        }
        // A required check must appear as pending as soon as the run exists, before the build
        // can take minutes: otherwise a PR shows no check at all while it waits.
        self.report(&job_id, StatusState::Pending, "gate queued")
            .await;
        Ok(Started {
            run_id: job_id,
            lane,
        })
    }

    /// Take the lock for `hostname`. Locks nobody holds are dropped from the map on the way in, so
    /// it does not grow with every preview ever created.
    async fn lock_hostname(&self, hostname: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut g = self
                .locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.retain(|_, m| Arc::strong_count(m) > 1);
            g.entry(hostname.to_string()).or_default().clone()
        };
        m.lock_owned().await
    }

    /// The run was cancelled (superseded, its preview closed) or is gone: it must not touch the
    /// edge or start a workload any more.
    fn halted(&self, id: &str) -> bool {
        self.store.get(id).is_none_or(|r| r.run.is_finished())
    }

    fn fail(&self, id: &str, stage: Stage, why: impl Into<String>) {
        let why = why.into();
        self.store.update(id, |r| {
            let _ = r.run.fail(stage, &why);
        });
        self.store.log(id, Some(stage), format!("failed: {why}"));
    }

    fn complete(&self, id: &str, stage: Stage, note: impl Into<String>) -> bool {
        let res = self.store.update(id, |r| r.run.complete(stage));
        match res {
            Some(Ok(())) => {
                self.store.log(id, Some(stage), note);
                true
            }
            Some(Err(e)) => {
                self.store.log(id, Some(stage), format!("internal: {e}"));
                false
            }
            None => false,
        }
    }

    /// Run the stages and then publish the run's final state as a commit status.
    pub async fn drive(&self, run_id: &str, lane: Lane) {
        self.drive_stages(run_id, lane).await;
        self.report_final(run_id).await;
    }

    /// The stages themselves. Never panics and never returns an error: every failure is
    /// recorded on the run.
    async fn drive_stages(&self, run_id: &str, lane: Lane) {
        if !self.stage_build(run_id, lane).await {
            return;
        }
        if !self.stage_test(run_id).await {
            return;
        }
        if !self.complete(
            run_id,
            Stage::Publish,
            "image is in the registry, addressed by digest",
        ) {
            return;
        }
        let Some(rec) = self.store.get(run_id) else {
            return;
        };
        let (deploy_stage, verify_stage, env, hostname) = match rec.req.kind {
            saga_pipeline::run::RunKind::Production => (
                Stage::DeployStaging,
                Stage::VerifyStaging,
                Environment::Staging,
                rec.staging_hostname.clone(),
            ),
            saga_pipeline::run::RunKind::Preview => (
                Stage::DeployPreview,
                Stage::VerifyPreview,
                Environment::Preview,
                rec.req.hostname.clone(),
            ),
        };
        if !self
            .stage_deploy(run_id, deploy_stage, env, &hostname)
            .await
        {
            return;
        }
        self.stage_verify(run_id, verify_stage, &hostname).await;
        // For production the machine is now AwaitingApproval; the approve endpoint continues.
    }

    async fn stage_build(&self, id: &str, lane: Lane) -> bool {
        let awaited = self.jobs.await_result(id, self.cfg.build_wait).await;
        if self.halted(id) {
            return false;
        }
        let result = match awaited {
            Ok(r) => r,
            Err(e) => {
                self.fail(id, Stage::Build, format!("no build result: {e}"));
                return false;
            }
        };
        if result.outcome != JobOutcome::Succeeded {
            self.fail(
                id,
                Stage::Build,
                format!("build did not succeed: {:?}", result.outcome),
            );
            return false;
        }
        let artifacts = result.output.map(|o| o.artifacts).unwrap_or_default();
        let find = |kind: &str| {
            artifacts
                .iter()
                .find(|a| a.kind == kind)
                .map(|a| EvidenceRef {
                    digest: a.digest.clone(),
                    uri: a.uri.clone(),
                })
        };
        let Some(image) = artifacts.iter().find(|a| a.kind == "oci-image") else {
            self.fail(
                id,
                Stage::Build,
                "the build reported no registry image (a local-only image cannot be published)",
            );
            return false;
        };
        let output = BuildOutput {
            digest: image.digest.clone(),
            size_bytes: 0,
            lane,
            sbom: find("sbom"),
            provenance: find("provenance"),
            signature: find("signature"),
        };
        let image_ref = image.uri.clone();
        let outcome = self.store.update(id, |r| {
            let res = r.run.complete_build(&output);
            if res.is_ok() {
                r.image = Some(image_ref.clone());
            }
            res
        });
        match outcome {
            Some(Ok(())) => {
                self.store
                    .log(id, Some(Stage::Build), format!("built {}", output.digest));
                true
            }
            Some(Err(e)) => {
                self.fail(id, Stage::Build, e.to_string());
                false
            }
            None => false,
        }
    }

    async fn stage_test(&self, id: &str) -> bool {
        let Some(rec) = self.store.get(id) else {
            return false;
        };
        if self.halted(id) {
            return false;
        }
        if rec.req.test_command.is_empty() {
            return self.complete(id, Stage::Test, "no test command configured");
        }
        let Some(image) = rec.image.clone() else {
            self.fail(id, Stage::Test, "no image to test");
            return false;
        };
        let test_id = new_job_id();
        let planned = match plan_test_job(&rec.req, &self.cfg.lanes, &test_id, &image) {
            Ok(p) => p,
            Err(e) => {
                self.fail(id, Stage::Test, format!("cannot plan the test job: {e}"));
                return false;
            }
        };
        let spec = match parse_spec(planned.job) {
            Ok(s) => s,
            Err(e) => {
                self.fail(id, Stage::Test, e.to_string());
                return false;
            }
        };
        if let Err(e) = self.jobs.submit(&spec).await {
            self.fail(
                id,
                Stage::Test,
                format!("could not submit the test job: {e}"),
            );
            return false;
        }
        match self.jobs.await_result(&test_id, self.cfg.test_wait).await {
            Ok(r) if r.outcome == JobOutcome::Succeeded => {
                self.complete(id, Stage::Test, "tests passed in the built image")
            }
            Ok(r) => {
                self.fail(
                    id,
                    Stage::Test,
                    format!("tests did not pass: {:?}", r.outcome),
                );
                false
            }
            Err(e) => {
                self.fail(id, Stage::Test, format!("no test result: {e}"));
                false
            }
        }
    }

    async fn stage_deploy(&self, id: &str, stage: Stage, env: Environment, hostname: &str) -> bool {
        let Some(rec) = self.store.get(id) else {
            return false;
        };
        if self.halted(id) {
            return false;
        }
        let (Some(image), Some(digest)) = (rec.image.clone(), rec.run.digest().map(str::to_string))
        else {
            self.fail(id, stage, "no pinned image to deploy");
            return false;
        };
        let dreq = DeployRequest {
            project: rec.req.build.project.clone(),
            slug: rec.req.slug.clone(),
            environment: env,
            hostname: hostname.to_string(),
            image,
        };
        let target = match self.deployer.deploy(&dreq).await {
            Ok(t) => t,
            Err(e) => {
                self.fail(id, stage, format!("deploy failed: {e}"));
                return false;
            }
        };
        match self
            .release_for_run(id, hostname, &digest, &target, &rec.req.health_path)
            .await
        {
            Ok(true) => self.complete(id, stage, format!("{hostname} is live on {digest}")),
            // Cancelled or superseded before it reached the edge: nothing was released.
            Ok(false) => false,
            Err(e) => {
                self.fail(id, stage, e);
                false
            }
        }
    }

    async fn stage_verify(&self, id: &str, stage: Stage, hostname: &str) -> bool {
        let Some(digest) = self
            .store
            .get(id)
            .and_then(|r| r.run.digest().map(str::to_string))
        else {
            return false;
        };
        match self.verify_serving(hostname, &digest).await {
            Ok(()) => self.complete(
                id,
                stage,
                format!("the edge is serving {digest} at {hostname}"),
            ),
            Err(e) => {
                self.fail(id, stage, e);
                false
            }
        }
    }

    /// Stage `digest` at `hostname` and have the edge probe it until it is ready (or give up
    /// and drop the staged unit).
    /// Release `digest` at `hostname` for run `id`, serialised per hostname. `Ok(false)` means
    /// the run was cancelled or superseded before it got to the edge, so nothing was released.
    async fn release_for_run(
        &self,
        id: &str,
        hostname: &str,
        digest: &str,
        target: &str,
        health_path: &str,
    ) -> Result<bool, String> {
        let _guard = self.lock_hostname(hostname).await;
        // Checked under the lock: whoever got here first has already finished, so "newest wins"
        // holds even when two runs race to the same hostname.
        if self.halted(id) {
            self.store.log(
                id,
                None,
                "cancelled or superseded before reaching the edge; nothing was released",
            );
            return Ok(false);
        }
        self.release(hostname, digest, target, health_path)
            .await
            .map(|()| true)
    }

    /// Stage `digest` at `hostname` and have the edge probe it until it is ready. A staged unit
    /// is dropped from the edge on **every** path that does not end with it live, not only when
    /// it never became ready.
    async fn release(
        &self,
        hostname: &str,
        digest: &str,
        target: &str,
        health_path: &str,
    ) -> Result<(), String> {
        let stage = edge::stage(hostname, digest, target).map_err(|e| e.to_string())?;
        let r = self.edge.send(&stage).await?;
        if r.status != 201 {
            return Err(format!("edge refused to stage ({}): {}", r.status, r.body));
        }
        let outcome = self.probe_until_live(hostname, health_path).await;
        // Live means the staged unit became the release and there is nothing to clean up.
        // Anything else (not ready, an error, or "already live", which leaves the re-staged
        // copy pending) must not leave a staged unit behind.
        if !matches!(outcome, Ok(false)) {
            if let Ok(cancel) = edge::cancel(hostname) {
                let _ = self.edge.send(&cancel).await;
            }
        }
        outcome.map(|_| ())
    }

    /// Probe until the edge flips the alias. `Ok(false)` = it went live; `Ok(true)` = the digest
    /// was already live (a no-op).
    async fn probe_until_live(&self, hostname: &str, health_path: &str) -> Result<bool, String> {
        let probe = edge::probe(hostname, health_path).map_err(|e| e.to_string())?;
        for attempt in 1..=self.cfg.probe_attempts.max(1) {
            let r = self.edge.send(&probe).await?;
            match r.status {
                200 => match edge::parse_probe_outcome(&r.body) {
                    Some(edge::ProbeOutcome::Live) => return Ok(false),
                    Some(edge::ProbeOutcome::NotReady) => {}
                    None => {
                        return Err(format!(
                            "edge answered the probe with an unreadable body: {}",
                            r.body
                        ))
                    }
                },
                // Re-releasing a digest that is already live is a no-op, not a failure.
                409 if r.body.contains("already live") => return Ok(true),
                s => return Err(format!("edge probe failed ({s}): {}", r.body)),
            }
            if attempt < self.cfg.probe_attempts {
                tokio::time::sleep(self.cfg.probe_interval).await;
            }
        }
        Err(format!(
            "{hostname} was not ready after {} probes of {health_path}",
            self.cfg.probe_attempts
        ))
    }

    /// Check the edge's own table: `hostname` is live on exactly `digest`.
    async fn verify_serving(&self, hostname: &str, digest: &str) -> Result<(), String> {
        let r = self.edge.send(&edge::list()).await?;
        if r.status != 200 {
            return Err(format!("edge list failed ({}): {}", r.status, r.body));
        }
        let v: serde_json::Value =
            serde_json::from_str(&r.body).map_err(|e| format!("edge list is not JSON: {e}"))?;
        let live_unit = v
            .get("releases")
            .and_then(|x| x.as_array())
            .into_iter()
            .flatten()
            .find(|e| {
                e.get("hostname").and_then(|h| h.as_str()) == Some(hostname)
                    && e.get("state").and_then(|s| s.as_str()) == Some("live")
            })
            .and_then(|e| e.get("unit")?.get("id")?.as_str().map(str::to_string));
        match live_unit {
            Some(u) if u == digest => Ok(()),
            Some(u) => Err(format!(
                "{hostname} is live on {u}, not the pinned {digest}"
            )),
            None => Err(format!("{hostname} is not live on the edge")),
        }
    }

    // ── gates and later operations ──────────────────────────────────────

    /// Record an approval. Returns `true` when this approval opened the promote stage and the
    /// caller should now run [`Self::promote`].
    pub fn approve(&self, run_id: &str, approver: &str) -> Result<bool, DriverError> {
        let res = self
            .store
            .update(run_id, |r| {
                r.run.approve(approver, chrono::Utc::now())?;
                Ok::<bool, RunError>(
                    r.run.state()
                        == &RunState::Running {
                            stage: Stage::Promote,
                        },
                )
            })
            .ok_or(DriverError::UnknownRun)?
            .map_err(DriverError::Run)?;
        self.store.log(
            run_id,
            Some(Stage::Approve),
            format!("approved by {approver}"),
        );
        Ok(res)
    }

    pub fn reject(&self, run_id: &str, approver: &str, reason: &str) -> Result<(), DriverError> {
        self.store
            .update(run_id, |r| r.run.reject(approver, reason))
            .ok_or(DriverError::UnknownRun)?
            .map_err(DriverError::Run)?;
        self.store.log(
            run_id,
            Some(Stage::Approve),
            format!("rejected by {approver}: {reason}"),
        );
        Ok(())
    }

    /// Deploy the pinned digest to the production target and flip the production hostname to it,
    /// then publish the final status.
    pub async fn promote(&self, run_id: &str) {
        self.promote_stages(run_id).await;
        self.report_final(run_id).await;
    }

    async fn promote_stages(&self, run_id: &str) {
        let Some(rec) = self.store.get(run_id) else {
            return;
        };
        if rec.run.state()
            != &(RunState::Running {
                stage: Stage::Promote,
            })
        {
            return;
        }
        if self.stage_deploy_production(run_id, &rec).await {
            self.complete(
                run_id,
                Stage::Promote,
                format!("{} now serves the pinned digest", rec.req.hostname),
            );
        }
    }

    async fn stage_deploy_production(&self, id: &str, rec: &RunRecord) -> bool {
        let (Some(image), Some(digest)) = (rec.image.clone(), rec.run.digest().map(str::to_string))
        else {
            self.fail(id, Stage::Promote, "no pinned image to promote");
            return false;
        };
        let dreq = DeployRequest {
            project: rec.req.build.project.clone(),
            slug: rec.req.slug.clone(),
            environment: Environment::Production,
            hostname: rec.req.hostname.clone(),
            image,
        };
        let target = match self.deployer.deploy(&dreq).await {
            Ok(t) => t,
            Err(e) => {
                self.fail(id, Stage::Promote, format!("production deploy failed: {e}"));
                return false;
            }
        };
        match self
            .release_for_run(
                id,
                &rec.req.hostname,
                &digest,
                &target,
                &rec.req.health_path,
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => return false,
            Err(e) => {
                self.fail(id, Stage::Promote, e);
                return false;
            }
        }
        match self.verify_serving(&rec.req.hostname, &digest).await {
            Ok(()) => true,
            Err(e) => {
                self.fail(id, Stage::Promote, e);
                false
            }
        }
    }

    /// Flip a run's production hostname back to the previous release: a pointer flip.
    pub async fn rollback(&self, run_id: &str) -> Result<(), DriverError> {
        let rec = self.store.get(run_id).ok_or(DriverError::UnknownRun)?;
        let req =
            edge::rollback(&rec.req.hostname).map_err(|e| DriverError::Other(e.to_string()))?;
        let r = self.edge.send(&req).await.map_err(DriverError::Edge)?;
        if r.status == 200 {
            self.store
                .log(run_id, None, format!("rolled {} back", rec.req.hostname));
            Ok(())
        } else {
            Err(DriverError::Edge(format!(
                "rollback refused ({}): {}",
                r.status, r.body
            )))
        }
    }

    /// Take a preview hostname out of service. Idempotent: nothing live is not an error.
    pub async fn teardown_preview(&self, hostname: &str) -> Result<bool, String> {
        // A run still building this preview must not deploy it after the teardown, so cancel it
        // first; then take the hostname lock so an in-flight release finishes before we retire.
        let cancelled = self.store.cancel_where(
            |r| r.req.hostname == hostname,
            "its preview was closed; run cancelled",
        );
        if !cancelled.is_empty() {
            tracing::info!(%hostname, ?cancelled, "in-flight runs cancelled by teardown");
        }
        let _guard = self.lock_hostname(hostname).await;
        let req = edge::retire(hostname).map_err(|e| e.to_string())?;
        let r = self.edge.send(&req).await?;
        let was_live = match r.status {
            200 => true,
            404 => false,
            s => {
                return Err(format!(
                    "edge refused to retire {hostname} ({s}): {}",
                    r.body
                ))
            }
        };
        // Traffic is already cut; now stop what was running for it. A failure here leaves an
        // orphan workload, which is reported rather than hidden.
        self.deployer.retire(hostname).await.map_err(|e| {
            format!("{hostname} is out of service but its workload was not removed: {e}")
        })?;
        Ok(was_live)
    }
}
