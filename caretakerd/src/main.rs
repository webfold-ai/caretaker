//! `caretakerd` — the daemon binary.
//!
//! This is the entry point that wires every crate together:
//!
//! - Loads policy bundles.
//! - Starts the dashboard HTTP server.
//! - Schedules the reconciliation loop on a timer.
//! - Stays ready to handle CLI subcommands from `caretakerctl`.
//!
//! Phase 1 default mode is `observe` + `assist`: events are ingested
//! and inventory is built; bot PRs are **not** created automatically.
//! Promotion to `authoritative` mode is per-repo and gated by tenant
//! policy.

use anyhow::{Context, Result};
use axum::serve;
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use caretaker_dashboard::{router as dashboard_router, DashboardState};
use caretaker_domain::TenantId;

mod webhook;
use webhook::{router as webhook_router, WebhookState};

#[derive(Debug, Parser)]
#[command(name = "caretakerd", about = "caretaker maintenance daemon", version)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run the daemon with the dashboard.
    Run {
        /// Bind address for the dashboard + admin API.
        #[arg(long, env = "CARETAKER_BIND", default_value = "127.0.0.1:7878")]
        bind: String,
        /// Reconciliation interval in seconds.
        #[arg(long, env = "CARETAKER_RECONCILE_INTERVAL", default_value_t = 300)]
        reconcile_interval_seconds: u64,
    },
    /// Validate the embedded policy bundle and print its digest, then exit.
    ValidatePolicy,
    /// Print build metadata + policy digest, then exit.
    Info,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    match args.cmd {
        Cmd::Run {
            bind,
            reconcile_interval_seconds,
        } => run(bind, reconcile_interval_seconds).await,
        Cmd::ValidatePolicy => validate_policy(),
        Cmd::Info => print_info(),
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,caretaker=debug,caretaker_daemon=debug"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_target(true).with_ansi(false))
        .try_init();
}

async fn run(bind: String, reconcile_interval_seconds: u64) -> Result<()> {
    let dashboard_state = DashboardState::new();
    dashboard_state.mark_policy_loaded();
    let dashboard_state = std::sync::Arc::new(dashboard_state);

    let webhook_state = WebhookState::new();

    let app = dashboard_router((*dashboard_state).clone()).merge(webhook_router(webhook_state.clone()));

    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("binding to {bind}"))?;
    info!(bind = %bind, "caretakerd listening (dashboard + webhooks)");

    let reconcile_handle = {
        let state = dashboard_state.clone();
        tokio::spawn(async move {
            run_reconciliation(state, reconcile_interval_seconds).await;
        })
    };

    let server = serve(listener, app).with_graceful_shutdown(shutdown_signal());
    let result = server.await;

    reconcile_handle.abort();
    result.context("server exited with an error")?;
    Ok(())
}

async fn run_reconciliation(state: std::sync::Arc<DashboardState>, interval_seconds: u64) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_seconds.max(1)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    info!(interval_seconds, "starting reconciliation loop");
    loop {
        interval.tick().await;
        // Phase 1: a no-op tick. Phase 2 walks the inventory, pulls
        // native snapshots, and emits `ReconciliationFoundDrift`
        // events for any drift.
        let count = state.repositories.read().len();
        if count > 0 {
            info!(count, "reconciliation tick");
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "ctrl-c handler install failed");
        }
    };
    let terminate = async {
        #[cfg(unix)]
        {
            if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                s.recv().await;
            }
        }
    };
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received");
}

fn validate_policy() -> Result<()> {
    use caretaker_policy::PolicyLoader;
    let loader = PolicyLoader::with_defaults();
    let bundle = loader.load_embedded().context("loading embedded policy bundle")?;
    println!("{}", bundle.digest);
    Ok(())
}

fn print_info() -> Result<()> {
    println!("caretakerd {}", env!("CARGO_PKG_VERSION"));
    println!("tenant-id (default): {}", TenantId::generate());
    println!("git: https://github.com/Ptyktos/caretaker (branch caretaker/init)");
    Ok(())
}
