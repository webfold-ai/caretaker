//! The `pipeline-intake` service.
//!
//! | Var | Default | Required? |
//! |---|---|---|
//! | `INTAKE_BIND` | `0.0.0.0:8088` | no |
//! | `INTAKE_WEBHOOK_SECRET` / `_FILE` | — | **yes** — the GitHub webhook secret (`_FILE` wins) |
//! | `INTAKE_PROJECTS_FILE` | — | **yes** — JSON object of registered projects keyed `owner/repo` (see `saga_pipeline::intake::ProjectConfig`). Repositories not listed never build |
//! | `INTAKE_PREVIEW_DOMAIN` | — | **yes** — base domain for preview/staging hostnames, e.g. `tascloud.dev` |
//! | `INTAKE_REGISTRY` | — | **yes** — registry namespace images are pushed to |
//! | `INTAKE_LANES` | `oci` | no — comma list of lanes the runner pool offers (`oci`,`youki`,`kata`,`firecracker`,…) |
//! | `INTAKE_API_TOKEN` / `_FILE` | — | no — bearer token for the approve/reject/rollback API; unset ⇒ those endpoints answer 503 |
//! | `INTAKE_GITHUB_STATUS_TOKEN` / `_FILE` | — | no — forge token that writes commit statuses (needs only `statuses:write`); unset ⇒ runs still run but no status is published |
//! | `INTAKE_STATUS_CONTEXT` | `webfold-ci` | no — the status context is `<this>/<repo name>`; branch protection requires that exact check |
//! | `INTAKE_STATUS_TARGET_URL` | — | no — base URL for a run's `target_url` (`<base>/runs/<id>`) |
//! | `INTAKE_GATE_PROJECTS_FILE` | — | no — JSON object `owner/repo -> {image, command, egress, env, subdir, timeout_secs, memory_limit_bytes, cpu_limit}`; set ⇒ `/webhooks/github/gate` serves the PR gate |
//! | `INTAKE_GATE_WAIT_SECS` | 3600 | no — how long a PR gate may run before its status is written as a failure |
//! | `INTAKE_EDGE_URL`, `INTAKE_EDGE_SECRET` / `_FILE` | — | no — `edge-lb` control API; unset ⇒ every edge call fails loudly |
//! | `INTAKE_DOCKER_ADVERTISE_HOST` | — | no — set ⇒ deploy by running the pinned image on **this host's Docker** (hardened, loopback-bound), reachable by the edge at this address. Also `INTAKE_DOCKER_BIND` (default `127.0.0.1`), `INTAKE_DOCKER_PORT` (container port, default 8080), `INTAKE_DOCKER_MEMORY` (`512m`), `INTAKE_DOCKER_CPUS` (`1.0`) |
//! | `INTAKE_STATIC_TARGETS_FILE` | — | no — JSON `[["owner/repo","preview|staging|production","http://host:port"],…]` of out-of-band workload targets; unset ⇒ deploys fail loudly |
//! | `INTAKE_EXECUTOR_QUEUES` | — | no — `executor=queue,…` (e.g. `buildkit=tq-build`). Jobs for an executor go to that task queue; only point runners that can run it at that queue, so a runner without `docker buildx` never claims a build. Unlisted executors use `LORE_TASK_QUEUE` |
//! | `LORE_IOTADB_ADDR` / `LORE_TASK_QUEUE` / `LORE_SIGNING_KEY` | `127.0.0.1:6390` / `tq` / — | the last is **required** and must match the runners' |
//! | `INTAKE_MAX_CPU` / `_MEM_GB` / `_DISK_GB` | 16 / 64 / 200 | no — pool ceilings for runner labels |

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use pipeline_intake::docker_deployer::{DockerDeployer, DockerDeployerConfig, SystemDocker};
use pipeline_intake::driver::{Driver, DriverConfig};
use pipeline_intake::edge_http::{HttpEdge, NoEdge};
use pipeline_intake::iotadb::IotadbJobs;
use pipeline_intake::ports::{
    Deployer, EdgePort, JobPort, NoDeployer, NoRunners, QueueMap, StaticDeployer, StatusPort,
};
use pipeline_intake::pr_gate::{GateConfig, GateProject, GateService};
use pipeline_intake::server::{router, AppState};
use pipeline_intake::status_github::GithubStatus;
use saga_pipeline::intake::{IntakeConfig, ProjectConfig};
use saga_pipeline::lane::Lane;
use saga_pipeline::runner::PoolLimits;
use tracing::{info, warn};

fn secret(name: &str) -> Option<String> {
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        return std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn required(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("{name} is required"))
}

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn build() -> Result<(String, AppState), String> {
    let bind = std::env::var("INTAKE_BIND").unwrap_or_else(|_| "0.0.0.0:8088".to_string());
    let webhook_secret =
        secret("INTAKE_WEBHOOK_SECRET").ok_or("INTAKE_WEBHOOK_SECRET[_FILE] is required")?;
    let signing_key = secret("LORE_SIGNING_KEY")
        .ok_or("LORE_SIGNING_KEY is required (it must match the runners')")?;

    let projects_path = required("INTAKE_PROJECTS_FILE")?;
    let projects: BTreeMap<String, ProjectConfig> = serde_json::from_str(
        &std::fs::read_to_string(&projects_path)
            .map_err(|e| format!("read {projects_path}: {e}"))?,
    )
    .map_err(|e| format!("parse {projects_path}: {e}"))?;
    if projects.is_empty() {
        return Err("INTAKE_PROJECTS_FILE registers no projects".to_string());
    }

    let lanes: Vec<Lane> = std::env::var("INTAKE_LANES")
        .unwrap_or_else(|_| "oci".to_string())
        .split(',')
        .map(|l| {
            Lane::from_wire(l.trim()).ok_or_else(|| format!("unknown lane {l:?} in INTAKE_LANES"))
        })
        .collect::<Result<_, _>>()?;

    let preview_domain = required("INTAKE_PREVIEW_DOMAIN")?;
    let registry = required("INTAKE_REGISTRY")?;
    let pool = PoolLimits {
        max_cpu: env_u32("INTAKE_MAX_CPU", 16),
        max_mem_gb: env_u32("INTAKE_MAX_MEM_GB", 64),
        max_disk_gb: env_u32("INTAKE_MAX_DISK_GB", 200),
    };

    let edge: Arc<dyn EdgePort> = match (
        std::env::var("INTAKE_EDGE_URL")
            .ok()
            .filter(|u| !u.is_empty()),
        secret("INTAKE_EDGE_SECRET"),
    ) {
        (Some(url), Some(s)) => Arc::new(HttpEdge::new(&url, &s)?),
        (None, None) => {
            warn!("INTAKE_EDGE_URL/SECRET unset: builds will run but nothing can reach the edge");
            Arc::new(NoEdge)
        }
        _ => return Err("INTAKE_EDGE_URL and INTAKE_EDGE_SECRET must be set together".to_string()),
    };

    let deployer: Arc<dyn Deployer> = if let Some(host) =
        std::env::var("INTAKE_DOCKER_ADVERTISE_HOST")
            .ok()
            .filter(|h| !h.is_empty())
    {
        let mut cfg = DockerDeployerConfig::new(host);
        if let Ok(b) = std::env::var("INTAKE_DOCKER_BIND") {
            cfg.bind_addr = b;
        }
        cfg.container_port = u16::try_from(env_u32("INTAKE_DOCKER_PORT", 8080))
            .map_err(|_| "INTAKE_DOCKER_PORT is out of range".to_string())?;
        if let Ok(m) = std::env::var("INTAKE_DOCKER_MEMORY") {
            cfg.memory = m;
        }
        if let Ok(c) = std::env::var("INTAKE_DOCKER_CPUS") {
            cfg.cpus = c;
        }
        info!(advertise = %cfg.advertise_host, bind = %cfg.bind_addr, "deploying onto this host's Docker");
        Arc::new(DockerDeployer::new(cfg, Arc::new(SystemDocker)))
    } else {
        match std::env::var("INTAKE_STATIC_TARGETS_FILE")
            .ok()
            .filter(|p| !p.is_empty())
        {
            Some(path) => {
                let entries: Vec<(String, String, String)> = serde_json::from_str(
                    &std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?,
                )
                .map_err(|e| format!("parse {path}: {e}"))?;
                Arc::new(StaticDeployer::new(entries))
            }
            None => {
                warn!("no workload deployer configured (INTAKE_DOCKER_ADVERTISE_HOST / INTAKE_STATIC_TARGETS_FILE): deploy stages will fail");
                Arc::new(NoDeployer)
            }
        }
    };

    let queues = QueueMap::parse(
        &std::env::var("INTAKE_EXECUTOR_QUEUES").unwrap_or_default(),
        &std::env::var("LORE_TASK_QUEUE").unwrap_or_else(|_| "tq".to_string()),
    )?;
    info!(queues = ?queues.all_queues(), "job queues");
    // The iotadb key comes from the file named by IOTADB_KEY_FILE; a named-but-unreadable file stops startup.
    let iotadb_key = lease_client_iotadb::key_from_env()?;
    let jobs = Arc::new(IotadbJobs::with_iotadb_key(
        &std::env::var("LORE_IOTADB_ADDR").unwrap_or_else(|_| "127.0.0.1:6390".to_string()),
        queues,
        signing_key.as_bytes(),
        iotadb_key,
    ));

    let driver = Driver::new(
        DriverConfig::new(registry, preview_domain.clone(), lanes),
        jobs.clone(),
        edge,
        deployer,
    );
    let status_context = std::env::var("INTAKE_STATUS_CONTEXT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "webfold-ci".to_string());
    let status_target = std::env::var("INTAKE_STATUS_TARGET_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let status: Option<Arc<dyn StatusPort>> = match secret("INTAKE_GITHUB_STATUS_TOKEN") {
        Some(token) => {
            let status = GithubStatus::new(token)?;
            info!(context = %status_context, target_url = status_target.as_deref().unwrap_or("none"), "writing commit statuses");
            Some(Arc::new(status))
        }
        None => {
            warn!("INTAKE_GITHUB_STATUS_TOKEN unset: runs will not publish a commit status");
            None
        }
    };
    let driver = match &status {
        Some(s) => driver.with_status(s.clone(), status_context.clone(), status_target.clone()),
        None => driver,
    };
    let driver = Arc::new(driver);

    // The PR gate is served only when a projects file is configured; it shares the webhook
    // secret, the job queue and the status token with the deploy intake.
    let gate = match std::env::var("INTAKE_GATE_PROJECTS_FILE")
        .ok()
        .filter(|p| !p.is_empty())
    {
        Some(path) => {
            let text = std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
            let projects: BTreeMap<String, GateProject> =
                serde_json::from_str(&text).map_err(|e| format!("parse {path}: {e}"))?;
            if projects.is_empty() {
                warn!(%path, "INTAKE_GATE_PROJECTS_FILE registers no projects");
            }
            let gate_jobs: Arc<dyn JobPort> = jobs;
            Some(Arc::new(GateService::new(
                GateConfig {
                    webhook_secret: webhook_secret.clone().into_bytes(),
                    projects,
                    context_prefix: status_context.clone(),
                    target_url_base: status_target.clone(),
                    wait: Duration::from_secs(u64::from(env_u32("INTAKE_GATE_WAIT_SECS", 3600))),
                },
                gate_jobs,
                status.clone(),
            )))
        }
        None => None,
    };
    let cfg = IntakeConfig {
        webhook_secret: webhook_secret.into_bytes(),
        preview_domain,
        projects,
        pool,
    };
    let api_token = secret("INTAKE_API_TOKEN");
    if api_token.is_none() {
        warn!("INTAKE_API_TOKEN unset: approve/reject/rollback answer 503");
    }
    let state = match gate {
        Some(g) => AppState::with_gate(cfg, driver, Arc::new(NoRunners), api_token, g),
        None => AppState::new(cfg, driver, Arc::new(NoRunners), api_token),
    };
    Ok((bind, state))
}

#[tokio::main]
async fn main() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let (bind, state) = match build() {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("pipeline-intake: {e}");
            std::process::exit(1);
        }
    };

    // An iotadb that requires a key we do not have (or refuses ours) is a startup failure, not a retry loop.
    let probe_cfg = lease_client_iotadb::IotadbConfig::new(
        std::env::var("LORE_IOTADB_ADDR").unwrap_or_else(|_| "127.0.0.1:6390".to_string()),
        "probe",
        Vec::new(),
    );
    let probe_cfg = match probe_cfg.with_key_from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("pipeline-intake: {e}");
            std::process::exit(1);
        }
    };
    match lease_client_iotadb::IotadbLeaseClient::new(probe_cfg)
        .check_access()
        .await
    {
        Err(
            e @ (lease_client_iotadb::AccessError::AuthRequired(_)
            | lease_client_iotadb::AccessError::AuthRejected(_)),
        ) => {
            tracing::error!(error = ?e, "pipeline-intake: iotadb authentication failed at startup: set IOTADB_KEY_FILE to a file holding an iotadb key with scope iotadb:access");
            std::process::exit(1);
        }
        Err(e) => tracing::warn!(error = ?e, "iotadb is not reachable yet; continuing"),
        Ok(()) => {}
    }

    // Reap runner leases whose job finished or whose TTL passed.
    let sweeper = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            sweeper.sweep_runners().await;
        }
    });

    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("pipeline-intake: cannot bind {bind}: {e}");
            std::process::exit(1);
        }
    };
    info!("pipeline-intake listening on {bind}");
    if let Err(e) = axum::serve(listener, router(state)).await {
        tracing::error!("pipeline-intake: server error: {e}");
        std::process::exit(1);
    }
}
