//! `lore-runner` — the persistent runner daemon.
//!
//! Wires the real, tested pieces: persistent identity ([`runner_core::load_or_create_runner_id`]),
//! host capability probe ([`runner_core::host_capabilities`]), the [`executor_oci::OciExecutor`]
//! registered under `"oci"`, and a [`lease_client_iotadb::IotadbLeaseClient`] polling a queue kept in
//! iotadb with plain RESP commands (`BLPOP` claim, signed spec and result keys; see that crate's doc
//! for the at-most-once delivery guarantee).
//!
//! Configuration is environment-variable only for now — no config file format has been chosen
//! yet, and inventing one wasn't in scope for wiring the daemon loop up for the first time.
//!
//! This binary only runs the worker side. Point it at any iotadb RESP server.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use lease_client_iotadb::{IotadbConfig, IotadbLeaseClient};
use runner_core::{host_capabilities, load_or_create_runner_id, Daemon, ExecutorRegistry};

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
    // Egress for `NetworkPolicy::Allowlist` jobs: public destinations only unless the operator opts in
    // (a registry on the LAN), via LORE_EGRESS_ALLOW_PRIVATE=1.
    let allow_private = std::env::var("LORE_EGRESS_ALLOW_PRIVATE").is_ok_and(|v| v == "1");
    registry.register(Arc::new(executor_oci::OciExecutor::new().with_egress(
        executor_oci::EgressConfig {
            allow_private,
            log: None,
        },
    )));
    // The box lane: cargo-slot runs the gate on the host, so it is advertised only where the
    // box's slot binary actually exists.
    let box_slot_cfg = executor_box_slot::BoxSlotConfig::from_env();
    if box_slot_cfg.available() {
        registry.register(Arc::new(executor_box_slot::BoxSlotExecutor::new(
            box_slot_cfg,
        )));
    } else {
        tracing::warn!("cargo-slot is not on PATH; this runner will not accept box-slot jobs");
    }
    // Advertise `buildkit` only where `docker buildx` actually works, so the control plane never
    // leases a build to a runner that cannot run it.
    if buildx_available() {
        registry.register(Arc::new(executor_buildkit::BuildkitExecutor::new()));
    } else {
        tracing::warn!(
            "`docker buildx` is not available; this runner will not accept buildkit jobs"
        );
    }

    // Advertise `microvm` only where Firecracker + /dev/kvm exist (deploy/proxmox/MICROVM-CONTRACT.md).
    let microvm_cfg = executor_microvm::MicrovmConfig::from_env();
    if executor_microvm::MicrovmExecutor::available(&microvm_cfg) {
        registry.register(Arc::new(executor_microvm::MicrovmExecutor::new(
            microvm_cfg,
        )));
    } else {
        tracing::warn!(
            "firecracker or /dev/kvm is not available; this runner will not accept microvm jobs"
        );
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
    let iotadb_addr =
        std::env::var("LORE_IOTADB_ADDR").unwrap_or_else(|_| "127.0.0.1:6390".to_string());
    let task_queue = std::env::var("LORE_TASK_QUEUE").unwrap_or_else(|_| "tq".to_string());
    let max_concurrent_jobs: usize = std::env::var("LORE_MAX_CONCURRENT_JOBS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);

    tracing::info!(
        iotadb_addr = %iotadb_addr,
        task_queue = %task_queue,
        max_concurrent_jobs,
        "daemon config resolved"
    );

    // The iotadb key comes from the file named by IOTADB_KEY_FILE; a named-but-unreadable file stops startup.
    let iotadb_cfg =
        match IotadbConfig::new(iotadb_addr, task_queue, signing_key).with_key_from_env() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("{e}");
                std::process::exit(1);
            }
        };
    let lease_client = Arc::new(IotadbLeaseClient::new(iotadb_cfg));
    // An iotadb that requires a key we do not have (or refuses ours) is a startup failure, not a retry loop.
    match lease_client.check_access().await {
        Err(
            e @ (lease_client_iotadb::AccessError::AuthRequired(_)
            | lease_client_iotadb::AccessError::AuthRejected(_)),
        ) => {
            tracing::error!(error = ?e, "iotadb authentication failed at startup: set IOTADB_KEY_FILE to a file holding an iotadb key with scope iotadb:access");
            std::process::exit(1);
        }
        Err(e) => tracing::warn!(error = ?e, "iotadb is not reachable yet; continuing"),
        Ok(()) => {}
    }

    let daemon = Daemon::new(
        capabilities,
        Arc::new(registry),
        lease_client,
        max_concurrent_jobs,
    );

    // IotadbLeaseClient::poll_lease already blocks internally for up to
    // IotadbConfig::poll_timeout per BRPOP attempt (times max_claim_attempts), which is the real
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
