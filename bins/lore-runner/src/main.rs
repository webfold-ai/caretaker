//! `lore-runner` — the persistent runner daemon.
//!
//! Wires the real, tested pieces: persistent identity ([`runner_core::load_or_create_runner_id`]),
//! host capability probe ([`runner_core::host_capabilities`]), the [`executor_oci::OciExecutor`]
//! registered under `"oci"`, and a [`lease_client_sangdb::SangdbLeaseClient`] acting as a
//! Temporal-style worker against sangdb's real workflow engine (`WF*` RESP commands — see
//! `lease-client-sangdb`'s crate doc for the full model: one job is one Workflow scheduling one
//! Activity, and the engine's own task-queue dispatch is the claim arbiter, not a client-side
//! lease TTL).
//!
//! Configuration is environment-variable only for now — no config file format has been chosen
//! yet, and inventing one wasn't in scope for wiring the daemon loop up for the first time.
//!
//! This binary only runs the worker side. Starting the sangdb server itself needs
//! `sangdb::resp::new_state_with_workflow(path)` (not plain `new_state()`) for `WF*` commands to
//! be enabled at all — see `examples/local_sangdb.rs` in `lease-client-sangdb` for a real,
//! runnable instance.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use lease_client_sangdb::{SangdbConfig, SangdbLeaseClient};
use runner_core::{Daemon, ExecutorRegistry, host_capabilities, load_or_create_runner_id};

#[tokio::main]
async fn main() {
    tracing_subscriber_init();

    let id_path = runner_id_path();
    let runner_id = match load_or_create_runner_id(&id_path) {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, path = %id_path.display(), "failed to load or create runner id");
            std::process::exit(1);
        }
    };
    tracing::info!(runner_id = %runner_id, "runner identity loaded");

    let mut registry = ExecutorRegistry::new();
    registry.register(Arc::new(executor_oci::OciExecutor::new()));
    // Advertise `buildkit` only where `docker buildx` actually works, so the control plane never
    // leases a build to a runner that cannot run it.
    if buildx_available() {
        registry.register(Arc::new(executor_buildkit::BuildkitExecutor::new()));
    } else {
        tracing::warn!("`docker buildx` is not available; this runner will not accept buildkit jobs");
    }

    let capabilities = host_capabilities::probe(runner_id, registry.kinds());
    tracing::info!(
        os = %capabilities.os,
        arch = %capabilities.arch,
        cpu_cores = capabilities.cpu_cores,
        memory_gb = capabilities.memory_gb,
        executors = ?capabilities.executors,
        "host capabilities probed"
    );

    let signing_key = match std::env::var("LORE_SIGNING_KEY") {
        Ok(k) if !k.is_empty() => k.into_bytes(),
        _ => {
            tracing::error!("LORE_SIGNING_KEY is required and must not be empty -- it's the HMAC key job leases and results are signed/verified with");
            std::process::exit(1);
        }
    };
    let sangdb_addr = std::env::var("LORE_SANGDB_ADDR").unwrap_or_else(|_| "127.0.0.1:6390".to_string());
    let task_queue = std::env::var("LORE_TASK_QUEUE").unwrap_or_else(|_| "tq".to_string());
    let max_concurrent_jobs: usize = std::env::var("LORE_MAX_CONCURRENT_JOBS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);

    tracing::info!(
        sangdb_addr = %sangdb_addr,
        task_queue = %task_queue,
        max_concurrent_jobs,
        "daemon config resolved"
    );

    let lease_client = Arc::new(SangdbLeaseClient::new(SangdbConfig::new(
        sangdb_addr,
        task_queue,
        signing_key,
    )));

    let daemon = Daemon::new(capabilities, Arc::new(registry), lease_client, max_concurrent_jobs);

    // SangdbLeaseClient::poll_lease already blocks internally for up to
    // SangdbConfig::poll_timeout per BRPOP attempt (times max_claim_attempts), which is the real
    // pacing mechanism -- this outer sleep is just a small buffer between ticks so a tick that
    // dispatched work doesn't immediately re-poll before drain_completed has anything to drain.
    daemon.run(Duration::from_millis(200)).await;
}

fn runner_id_path() -> PathBuf {
    std::env::var_os("LORE_RUNNER_ID_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".lore_runner_id"))
}

fn tracing_subscriber_init() {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
    let _ = tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .finish(),
    );
}

fn buildx_available() -> bool {
    std::process::Command::new("docker")
        .args(["buildx", "version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
