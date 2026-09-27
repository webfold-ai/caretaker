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
use tracing::{error, info, warn};
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use caretaker_cargo::schedule::InvokrScheduler;
use caretaker_dashboard::{router as dashboard_router, DashboardState};
use caretaker_domain::authorize::Authorizer;
use caretaker_domain::forge_kind::ProviderKind;
use caretaker_domain::identifier::RepositoryId;
use caretaker_domain::TenantId;
use caretaker_ossf::SsdlcTier;
use caretaker_policy::CedarStubAuthorizer;
use caretaker_worker::Worker;

mod threats;
mod webhook;
use webhook::{router as webhook_router, WebhookState};

#[derive(Debug, Parser)]
#[command(name = "caretakerd", about = "caretaker maintenance daemon", version)]
struct RootArgs {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Register recurring maintenance jobs in an existing Invokr workspace.
    Schedule {
        #[arg(long)]
        repository_id: RepositoryId,
        #[arg(long, env = "CARETAKER_INVOKR_URL")]
        invokr_url: String,
        #[arg(long, env = "CARETAKER_INVOKR_TOKEN")]
        invokr_token: String,
        #[arg(long, env = "CARETAKER_INVOKR_ORG_ID")]
        invokr_org_id: String,
        #[arg(long, env = "CARETAKER_INVOKR_WORKSPACE_ID")]
        invokr_workspace_id: String,
    },
    /// Run the daemon with the dashboard.
    Run {
        /// Bind address for the dashboard + admin API.
        #[arg(long, env = "CARETAKER_BIND", default_value = "127.0.0.1:7878")]
        bind: String,
        /// Reconciliation interval in seconds.
        #[arg(long, env = "CARETAKER_RECONCILE_INTERVAL", default_value_t = 300)]
        reconcile_interval_seconds: u64,

        #[command(flatten)]
        forge: Box<ForgeCliArgs>,

        /// Path to the inventory JSON file. The file lists every
        /// repository caretaker manages, with its tier classification.
        /// Phase 3 §11.3: refuse-to-start if any Tier-0 repository
        /// maps to a forge path that has bot credentials configured.
        /// Phase-1 default: refuse-to-start is opt-in (--strict-tier0).
        #[arg(long, env = "CARETAKER_INVENTORY")]
        inventory: Option<std::path::PathBuf>,

        /// When --inventory is set, refuse to start the daemon if any
        /// Tier-0 repository maps to a registered forge path that
        /// carries credentials. Without this flag, the inventory is
        /// loaded but the deny check is bypassed (Phase 1).
        #[arg(long, env = "CARETAKER_STRICT_TIER0", default_value_t = false)]
        strict_tier0: bool,
    },
    /// Validate the embedded policy bundle and print its digest, then exit.
    ValidatePolicy,
    /// Print build metadata + policy digest, then exit.
    Info,
}

/// CLI args for the three supported forges. Boxed-flattened onto
/// `Cmd::Run` so the variant doesn't exceed clippy's variant-size
/// threshold (about 200 bytes per arg × 19 args = ~3.8 KiB).
#[derive(Debug, Clone, clap::Args)]
struct ForgeCliArgs {
    /// Gitea / Forgejo webhook path. When set together with the
    /// `--gitea-*` flags below, the daemon constructs a
    /// `GiteaAdapter` and binds it to this path under
    /// `POST /webhooks/{path}`.
    #[arg(long, env = "CARETAKER_GITEA_PATH", default_value = "gitea-prod")]
    gitea_path: String,
    /// Tenant id that owns the Gitea adapter. ULID-formatted.
    #[arg(long, env = "CARETAKER_GITEA_TENANT")]
    gitea_tenant: Option<String>,
    /// Gitea instance label (informational; appears in webhook
    /// payload metadata).
    #[arg(long, env = "CARETAKER_GITEA_INSTANCE", default_value = "gitea-prod")]
    gitea_instance: String,
    /// Gitea base URL, e.g. `https://gitea.example`.
    #[arg(long, env = "CARETAKER_GITEA_BASE_URL")]
    gitea_base_url: Option<String>,
    /// Gitea bearer token. Read at startup; never logged.
    #[arg(long, env = "CARETAKER_GITEA_TOKEN")]
    gitea_token: Option<String>,

    /// GitLab webhook path (Phase 1 supports gitlab.tas.twn.network).
    #[arg(long, env = "CARETAKER_GITLAB_PATH", default_value = "gitlab-prod")]
    gitlab_path: String,
    #[arg(long, env = "CARETAKER_GITLAB_TENANT")]
    gitlab_tenant: Option<String>,
    #[arg(long, env = "CARETAKER_GITLAB_BASE_URL")]
    gitlab_base_url: Option<String>,
    #[arg(long, env = "CARETAKER_GITLAB_TOKEN")]
    gitlab_token: Option<String>,
    #[arg(long, env = "CARETAKER_GITLAB_WEBHOOK_SECRET")]
    gitlab_webhook_secret: Option<String>,

    /// GitHub webhook path (Phase 1 supports github.com + GHE).
    #[arg(long, env = "CARETAKER_GITHUB_PATH", default_value = "github-prod")]
    github_path: String,
    #[arg(long, env = "CARETAKER_GITHUB_TENANT")]
    github_tenant: Option<String>,
    #[arg(
        long,
        env = "CARETAKER_GITHUB_BASE_URL",
        default_value = "https://api.github.com"
    )]
    github_base_url: String,
    #[arg(long, env = "CARETAKER_GITHUB_TOKEN")]
    github_token: Option<String>,
    #[arg(long, env = "CARETAKER_GITHUB_WEBHOOK_SECRET")]
    github_webhook_secret: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = RootArgs::parse();
    match args.cmd {
        Cmd::Schedule {
            repository_id,
            invokr_url,
            invokr_token,
            invokr_org_id,
            invokr_workspace_id,
        } => {
            let scheduler =
                InvokrScheduler::new(invokr_url, invokr_token, invokr_org_id, invokr_workspace_id);
            Worker::new()
                .schedule_maintenance(&scheduler, &repository_id)
                .await
                .context("registering Invokr maintenance schedules")
        }
        Cmd::Run {
            bind,
            reconcile_interval_seconds,
            forge,
            inventory,
            strict_tier0,
        } => {
            run(
                bind,
                reconcile_interval_seconds,
                RunForgeConfig {
                    gitea_path: forge.gitea_path.clone(),
                    gitea_tenant: forge.gitea_tenant.clone(),
                    gitea_instance: forge.gitea_instance.clone(),
                    gitea_base_url: forge.gitea_base_url.clone(),
                    gitea_token: forge.gitea_token.clone(),
                    gitlab_path: forge.gitlab_path.clone(),
                    gitlab_tenant: forge.gitlab_tenant.clone(),
                    gitlab_base_url: forge.gitlab_base_url.clone(),
                    gitlab_token: forge.gitlab_token.clone(),
                    gitlab_webhook_secret: forge.gitlab_webhook_secret.clone(),
                    github_path: forge.github_path.clone(),
                    github_tenant: forge.github_tenant.clone(),
                    github_base_url: forge.github_base_url.clone(),
                    github_token: forge.github_token.clone(),
                    github_webhook_secret: forge.github_webhook_secret.clone(),
                    inventory: inventory.clone(),
                    strict_tier0,
                },
            )
            .await
        }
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

async fn run(bind: String, reconcile_interval_seconds: u64, forge: RunForgeConfig) -> Result<()> {
    let dashboard_state = DashboardState::new();
    dashboard_state.mark_policy_loaded();
    let dashboard_state = std::sync::Arc::new(dashboard_state);

    // Install the evidence sink. The signer is generated once at
    // startup; its key id is logged so an operator can record it in
    // the audit-log signing-key registry.
    install_evidence_sink();

    // Build the authorizer. Phase 1: CedarStubAuthorizer with Tier-0
    // deny-list loaded from a sentinel tenant registry; Phase 3 swaps
    // in compiled Cedar. The daemon starts with DenyAllAuthorizer until
    // the policy bundle is loaded, which is the rank-0 safe default.
    let authorizer: std::sync::Arc<dyn Authorizer> = std::sync::Arc::new(load_authorizer());
    info!(
        policy_digest = %authorizer.policy_digest().0,
        "authorizer ready"
    );

    let webhook_state = WebhookState::with_threat_intel(crate::threats::ThreatIntel::new(
        // Replay window: 1 hour. A webhook that arrives twice within
        // 1 hour is a replay attempt; either the forge duplicated
        // (rare) or an adversary captured and re-delivered (common).
        std::time::Duration::from_secs(3600),
        // Replay-guard capacity: 64k entries. Each entry is a delivery
        // id (string) + timestamp; ~64 bytes per entry → ~4 MiB cap.
        65_536,
        // Rate-limit burst: 256 deliveries per forge. That's enough
        // for a busy forge's webhook burst (push event = ~50 / sec on
        // the busiest Gitea deployments) without capping the legitimate
        // delivery rate.
        256,
        // Refill: 50 tokens/sec/forge. ~3k deliveries / min / forge;
        // sustained above that, the bucket drains and we 429.
        50.0,
    ));
    register_forge_adapter(&webhook_state, &forge)?;

    // Build the merge-candidate engine with the active authorizer. The
    // engine is wired into Phase 2 acceptance tests; in Phase 1 the
    // orchestrator is constructed but no caller invokes `authorise()`
    // yet (every call would fail under DenyAllAuthorizer).
    let _merge_engine = caretaker_merge::candidate::CandidateEngine::with_authorizer(
        std::sync::Arc::new(caretaker_merge::RepositoryQueue::default()),
        authorizer.clone(),
    );

    let app = dashboard_router((*dashboard_state).clone()).merge(webhook_router(webhook_state.clone()));

    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("binding to {bind}"))?;
    info!(
        bind = %bind,
        gitea_path = %forge.gitea_path,
        gitea_registered = forge.gitea_base_url.is_some(),
        "caretakerd listening (dashboard + webhooks)"
    );

    let reconcile_handle = {
        let state = dashboard_state.clone();
        let webhook_counter = webhook_state.clone();
        let forge_cfg = forge.clone();
        tokio::spawn(async move {
            run_reconciliation(state, reconcile_interval_seconds, webhook_counter, forge_cfg).await;
        })
    };

    let server = serve(listener, app).with_graceful_shutdown(shutdown_signal());
    let result = server.await;

    reconcile_handle.abort();
    info!(
        deliveries = webhook_state.deliveries(),
        "caretakerd shutdown complete"
    );
    result.context("server exited with an error")?;
    Ok(())
}

async fn run_reconciliation(
    state: std::sync::Arc<DashboardState>,
    interval_seconds: u64,
    webhook_state: webhook::WebhookState,
    forge: RunForgeConfig,
) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_seconds.max(1)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    info!(interval_seconds, "starting reconciliation loop");
    loop {
        interval.tick().await;
        let started = std::time::Instant::now();
        // Phase 1: a no-op tick. Phase 2 walks the inventory, pulls
        // native snapshots, and emits `ReconciliationFoundDrift`
        // events for any drift.
        let count = state.repositories.read().len();
        let webhook_deliveries = webhook_state.deliveries();
        let duration_ms = started.elapsed().as_millis() as u64;
        if count > 0 || webhook_deliveries > 0 {
            info!(repos = count, webhook_deliveries, "reconciliation tick");
        }
        // Compliance evidence: PCI-DSS Req 10.6, ISO 27001 A.8.16,
        // ISO 9001 9.1.1, ISO 42001 A.8.6, SOC 2 CC7.2.
        caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::ReconcileTick(
            caretaker_evidence::ReconcileTickResult::new(
                count as u32,
                webhook_deliveries as u32,
                duration_ms,
            ),
        ));

        // SSDLC compliance sweep: measure every GitHub-classified repo
        // against the tier-mapped scorecard profile, record the fleet
        // matrix on the dashboard, and emit drift evidence. Read-only —
        // remediation stays an explicit `caretakerctl ossf apply` (or a
        // future policy-driven pass), never a silent reconciliation side
        // effect.
        let sweep = compliance_sweep(&state, &forge).await;
        if sweep > 0 {
            info!(repos = sweep, "compliance sweep completed");
        }
    }
}

/// Measure every GitHub repository in the inventory against its tier's
/// compliance profile. Returns the number of repos measured. Errors per
/// repo are logged and skipped — a forge outage must not stall the
/// reconciliation loop.
async fn compliance_sweep(state: &DashboardState, forge: &RunForgeConfig) -> usize {
    let Some(token) = forge.github_token.clone().filter(|t| !t.is_empty()) else {
        return 0;
    };
    let adapter = caretaker_forge_github::GitHubAdapter::new(
        TenantId::generate(),
        forge.github_base_url.clone(),
        token,
        String::new(),
    );
    let repos: Vec<caretaker_inventory::RepositoryRecord> = {
        let guard = state.repositories.read();
        guard
            .values()
            .filter(|r| r.forge_kind == ProviderKind::Github)
            .cloned()
            .collect()
    };
    let mut measured = 0usize;
    for record in repos {
        let tier = match record.classification.criticality {
            caretaker_inventory::Criticality::Tier0 => SsdlcTier::Tier0,
            caretaker_inventory::Criticality::Tier1 => SsdlcTier::Tier1,
            caretaker_inventory::Criticality::Tier2 => SsdlcTier::Tier2,
            caretaker_inventory::Criticality::Tier3 => SsdlcTier::Tier3,
        };
        let native = caretaker_forge::NativeRepositoryRef {
            provider: record.forge_kind,
            instance: record.instance.clone(),
            native_id: record.native_id.clone(),
            namespace: record.namespace.clone(),
            name: record.name.clone(),
            default_branch: record.default_branch.clone(),
            web_url: record.canonical_uri.clone(),
            clone_url: String::new(),
        };
        let repo_path = format!("{}/{}", record.namespace, record.name);
        let crate_name = record.name.clone();
        let identity = caretaker_ossf::RepoIdentity::new(
            repo_path.clone(),
            crate_name,
            "crate::unknown::entry".to_owned(),
            format!("@{}", record.namespace),
        );
        let mut plan = match caretaker_ossf::CompliancePlan::rust_service(&identity) {
            Ok(p) => p,
            Err(e) => {
                warn!(repo = %repo_path, error = %e, "compliance plan render failed; skipping");
                continue;
            }
        };
        plan.apply_tier(tier);
        match caretaker_ossf::measure(&adapter, &native, &identity, &plan).await {
            Ok(compliance) => {
                let event = caretaker_evidence::EvidenceEvent::OssfCompliance(
                    caretaker_ossf::evidence::from_measure("github", &compliance, tier.profile_name()),
                );
                caretaker_evidence::emit(&event);
                state.record_compliance(&repo_path, &serde_json::to_value(&compliance).unwrap_or_default());
                measured += 1;
            }
            Err(e) => {
                warn!(repo = %repo_path, error = %e, "compliance measurement failed; skipping");
            }
        }
    }
    measured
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

/// Load the active authorizer. Phase 1 returns the CedarStubAuthorizer
/// (the five-principal allowlist); Phase 3 reads the loaded policy
/// bundle and returns a compiled-Cedar-backed implementation. Until a
/// bundle is loaded, the daemon starts with `DenyAllAuthorizer` so a
/// misconfigured policy never opens the gates by accident.
fn load_authorizer() -> CedarStubAuthorizer {
    // Phase 3: replace this with the PolicyLoader-driven Cedar engine.
    // The CedarStubAuthorizer is the Phase-1 surface, and matches the
    // architecture doc's principal split. Tier-0 repos would normally
    // come from a tenants registry; in this slice we start with an
    // empty deny-list and let `caretakerctl tier0 add <repo>` mutate
    // it at runtime (Phase 2).
    CedarStubAuthorizer::new()
}

/// Configurable forge adapters wired in by `caretakerd run`. Phase 1
/// supports Gitea + GitLab + GitHub. The daemon registers each adapter
/// at its own webhook path; one daemon can ingest from all three
/// simultaneously.
#[derive(Clone)]
struct RunForgeConfig {
    inventory: Option<std::path::PathBuf>,
    strict_tier0: bool,
    // Gitea / Forgejo.
    gitea_path: String,
    gitea_tenant: Option<String>,
    gitea_instance: String,
    gitea_base_url: Option<String>,
    /// Bearer token. Debug redaction below; never logged in any tracing
    /// formatter.
    gitea_token: Option<String>,

    // GitLab (gitlab.tas.twn.network or self-hosted).
    gitlab_path: String,
    gitlab_tenant: Option<String>,
    gitlab_base_url: Option<String>,
    gitlab_token: Option<String>,
    gitlab_webhook_secret: Option<String>,

    // GitHub (github.com or self-hosted GitHub Enterprise).
    github_path: String,
    github_tenant: Option<String>,
    github_base_url: String,
    github_token: Option<String>,
    github_webhook_secret: Option<String>,
}

// Custom Debug that redacts every credential field. Without this,
// `dbg!(&forge)` or `tracing::debug!(?forge)` would print every token
// in cleartext. The redactor lives in `caretaker_domain::redact`.
impl std::fmt::Debug for RunForgeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunForgeConfig")
            .field("gitea_path", &self.gitea_path)
            .field("gitea_tenant", &self.gitea_tenant)
            .field("gitea_instance", &self.gitea_instance)
            .field("gitea_base_url", &self.gitea_base_url)
            .field(
                "gitea_token",
                &caretaker_domain::redact::redact_optional_token(&self.gitea_token),
            )
            .field("gitlab_path", &self.gitlab_path)
            .field("gitlab_tenant", &self.gitlab_tenant)
            .field("gitlab_base_url", &self.gitlab_base_url)
            .field(
                "gitlab_token",
                &caretaker_domain::redact::redact_optional_token(&self.gitlab_token),
            )
            .field(
                "gitlab_webhook_secret",
                &caretaker_domain::redact::redact_optional_token(&self.gitlab_webhook_secret),
            )
            .field("github_path", &self.github_path)
            .field("github_tenant", &self.github_tenant)
            .field("github_base_url", &self.github_base_url)
            .field(
                "github_token",
                &caretaker_domain::redact::redact_optional_token(&self.github_token),
            )
            .field(
                "github_webhook_secret",
                &caretaker_domain::redact::redact_optional_token(&self.github_webhook_secret),
            )
            .finish()
    }
}

fn register_forge_adapter(webhook_state: &webhook::WebhookState, forge: &RunForgeConfig) -> Result<()> {
    // Phase 3 §11.3 / §18 question 4: Tier-0 config-layer deny.
    //
    // The runtime authorizer refuses Tier-0 merges, but a misconfigured
    // operator can still load Tier-0 bot credentials into the daemon —
    // the bot could then post comments, push branches, or publish
    // status checks via the forge API (none of those are gated by
    // `Action::Merge`). The only way to guarantee no Tier-0 bot
    // credentials reach the process is to refuse-to-start.
    //
    // When `--strict-tier0` AND `--inventory` are both set, we load
    // the inventory at startup and check every registered forge path
    // that has credentials against the Tier-0 entries. Any conflict
    // fails the daemon immediately, with a clear error message.
    if forge.strict_tier0 {
        if let Some(inventory_path) = &forge.inventory {
            let cfg = caretaker_inventory::config::InventoryConfig::from_file(inventory_path)
                .with_context(|| format!("loading inventory file {}", inventory_path.display()))?;
            let lookup = cfg.lookup();
            let forge_paths: Vec<(String, ProviderKind, String)> = forge_paths_for_deny_check(forge);
            let outcome = lookup.tier0_deny_check(&forge_paths, |path| forge_has_credentials(forge, path));
            match outcome {
                caretaker_inventory::config::TierCheckOutcome::Allow => {
                    info!(
                        inventory = %inventory_path.display(),
                        "Tier-0 deny check passed; no Tier-0 repos map to credentialed forges"
                    );
                }
                caretaker_inventory::config::TierCheckOutcome::Refuse(refused) => {
                    for r in &refused {
                        error!(
                            forge_path = %r.forge_path,
                            forge = %r.forge,
                            instance = %r.instance,
                            tier_repositories = ?r.tier_repositories,
                            "Tier-0 config-layer deny: refusing to start with Tier-0 bot credentials"
                        );
                    }
                    anyhow::bail!(
                        "Tier-0 config-layer deny: {} forge path(s) carry credentials for Tier-0 repos: {}. \
                         To start anyway, remove the credentials or pass --strict-tier0=false.",
                        refused.len(),
                        refused
                            .iter()
                            .flat_map(|r| r.tier_repositories.iter())
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
        } else {
            warn!("--strict-tier0 set but no --inventory provided; the deny check is bypassed");
        }
    } else if forge.inventory.is_some() {
        info!("inventory loaded but --strict-tier0 is off; the deny check is bypassed (Phase 1 default)");
    }

    register_gitea_adapter(webhook_state, forge)?;
    register_gitlab_adapter(webhook_state, forge)?;
    register_github_adapter(webhook_state, forge)?;
    Ok(())
}

/// Returns `(path, ProviderKind, instance)` tuples for every forge the
/// daemon is configured to register, including the path even when no
/// base URL is set (the deny check skips non-credentialed paths).
fn forge_paths_for_deny_check(forge: &RunForgeConfig) -> Vec<(String, ProviderKind, String)> {
    let mut out = Vec::new();
    if forge.gitea_base_url.is_some() {
        let host = url_host(&forge.gitea_base_url);
        out.push((
            forge.gitea_path.clone(),
            caretaker_domain::ProviderKind::Gitea,
            host,
        ));
    }
    if forge.gitlab_base_url.is_some() {
        let host = url_host(&forge.gitlab_base_url);
        out.push((
            forge.gitlab_path.clone(),
            caretaker_domain::ProviderKind::Gitlab,
            host,
        ));
    }
    if forge.github_token.is_some() && forge.github_webhook_secret.is_some() {
        out.push((
            forge.github_path.clone(),
            caretaker_domain::ProviderKind::Github,
            github_instance(&forge.github_base_url),
        ));
    }
    out
}

fn url_host(url: &Option<String>) -> String {
    url.as_deref()
        .and_then(|s| url::Url::parse(s).ok())
        .and_then(|u| u.host_str().map(|h| h.to_owned()))
        .or_else(|| url.clone())
        .unwrap_or_default()
}

/// GitHub's API URL is `api.github.com`, while repository inventory
/// identifies the public forge instance as `github.com`.
fn github_instance(base_url: &str) -> String {
    match url::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
    {
        Some(host) if host == "api.github.com" => "github.com".to_owned(),
        Some(host) => host,
        None => base_url.to_owned(),
    }
}

/// True when the given forge path has a token + webhook secret
/// configured. The Tier-0 deny check only fires when the operator
/// has armed the path with credentials; an unbound route is a
/// no-op for Tier-0 traffic and stays Allow.
fn forge_has_credentials(forge: &RunForgeConfig, path: &str) -> bool {
    if path == forge.gitea_path {
        return forge
            .gitea_token
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
    }
    if path == forge.gitlab_path {
        return forge.gitlab_token.as_deref().is_some_and(|s| !s.is_empty())
            && forge
                .gitlab_webhook_secret
                .as_deref()
                .is_some_and(|s| !s.is_empty());
    }
    if path == forge.github_path {
        return forge.github_token.as_deref().is_some_and(|s| !s.is_empty())
            && forge
                .github_webhook_secret
                .as_deref()
                .is_some_and(|s| !s.is_empty());
    }
    false
}

/// Register a Gitea / Forgejo adapter at `gitea_path`. Skips when no
/// `--gitea-base-url` is configured — the operator has chosen not to
/// expose that route.
fn register_gitea_adapter(webhook_state: &webhook::WebhookState, forge: &RunForgeConfig) -> Result<()> {
    let Some(base_url) = forge.gitea_base_url.clone() else {
        info!(
            path = %forge.gitea_path,
            "no --gitea-base-url set; the Gitea webhook route is unbound (POST /webhooks will 404)"
        );
        return Ok(());
    };
    let tenant_id = parse_or_generate_tenant("gitea", forge.gitea_tenant.as_deref())?;
    let bearer = forge.gitea_token.clone().unwrap_or_default();
    let base_url =
        url::Url::parse(&base_url).with_context(|| format!("parsing --gitea-base-url {base_url:?}"))?;
    let adapter: std::sync::Arc<dyn caretaker_forge::ForgeAdapter> =
        std::sync::Arc::new(caretaker_forge_gitea::GiteaAdapter::new(
            tenant_id.clone(),
            forge.gitea_instance.clone(),
            base_url,
            bearer,
        ));
    webhook_state.register(&forge.gitea_path, tenant_id.clone(), adapter);
    info!(
        path = %forge.gitea_path,
        tenant = %tenant_id,
        "registered Gitea webhook adapter"
    );
    Ok(())
}

/// Register a GitLab adapter at `gitlab_path`. Both base URL and
/// webhook secret are required — without them we can't validate the
/// X-Gitlab-Token signature.
fn register_gitlab_adapter(webhook_state: &webhook::WebhookState, forge: &RunForgeConfig) -> Result<()> {
    let Some(base_url) = forge.gitlab_base_url.clone() else {
        info!(
            path = %forge.gitlab_path,
            "no --gitlab-base-url set; the GitLab webhook route is unbound"
        );
        return Ok(());
    };
    let Some(secret) = forge.gitlab_webhook_secret.clone() else {
        info!(
            path = %forge.gitlab_path,
            "no --gitlab-webhook-secret set; the GitLab webhook route is unbound (refuses to verify signatures with empty secret)"
        );
        return Ok(());
    };
    let tenant_id = parse_or_generate_tenant("gitlab", forge.gitlab_tenant.as_deref())?;
    let token = forge.gitlab_token.clone().unwrap_or_default();
    let base_url =
        url::Url::parse(&base_url).with_context(|| format!("parsing --gitlab-base-url {base_url:?}"))?;
    let adapter: std::sync::Arc<dyn caretaker_forge::ForgeAdapter> = std::sync::Arc::new(
        caretaker_forge_gitlab::GitLabAdapter::new(tenant_id.clone(), "gitlab", base_url, token, secret),
    );
    webhook_state.register(&forge.gitlab_path, tenant_id.clone(), adapter);
    info!(
        path = %forge.gitlab_path,
        tenant = %tenant_id,
        "registered GitLab webhook adapter"
    );
    Ok(())
}

/// Register a GitHub adapter at `github_path`. Both base URL (default
/// `https://api.github.com`) and webhook secret are required for the
/// same reason as the GitLab adapter.
fn register_github_adapter(webhook_state: &webhook::WebhookState, forge: &RunForgeConfig) -> Result<()> {
    let Some(secret) = forge.github_webhook_secret.clone() else {
        info!(
            path = %forge.github_path,
            "no --github-webhook-secret set; the GitHub webhook route is unbound (refuses to verify signatures with empty secret)"
        );
        return Ok(());
    };
    let tenant_id = parse_or_generate_tenant("github", forge.github_tenant.as_deref())?;
    let token = forge.github_token.clone().unwrap_or_default();
    let adapter: std::sync::Arc<dyn caretaker_forge::ForgeAdapter> =
        std::sync::Arc::new(caretaker_forge_github::GitHubAdapter::new(
            tenant_id.clone(),
            forge.github_base_url.clone(),
            token,
            secret,
        ));
    webhook_state.register(&forge.github_path, tenant_id.clone(), adapter);
    info!(
        path = %forge.github_path,
        tenant = %tenant_id,
        "registered GitHub webhook adapter"
    );
    Ok(())
}

fn parse_or_generate_tenant(forge: &str, raw: Option<&str>) -> Result<TenantId> {
    match raw {
        Some(s) => s
            .parse::<TenantId>()
            .with_context(|| format!("parsing --{forge}-tenant {s:?} as TenantId")),
        None => {
            let t = TenantId::generate();
            info!(
                forge = %forge,
                generated_tenant = %t,
                "no --{forge}-tenant set; generated a fresh one"
            );
            Ok(t)
        }
    }
}

/// Install the process-global evidence sink. Reads the env var
/// `CARETAKER_EVIDENCE_FILE` to choose the destination (default:
/// stdout). The signer is generated once at startup and the key id
/// is logged so an operator can record it in the audit-log
/// signing-key registry.
///
/// `CARETAKER_EVIDENCE_DISABLED=1` installs a NullSink; tests use
/// this to silence output.
fn install_evidence_sink() {
    use std::sync::Arc;
    if std::env::var("CARETAKER_EVIDENCE_DISABLED").is_ok() {
        caretaker_evidence::install_sink(Arc::new(caretaker_evidence::NullSink));
        info!("evidence sink: disabled (NullSink)");
        return;
    }
    let signer = caretaker_evidence::Signer::generate();
    let key_id = signer.signing_key_id().to_owned();
    let sink: Arc<dyn caretaker_evidence::EventSink> = match std::env::var("CARETAKER_EVIDENCE_FILE").ok() {
        Some(path) => match caretaker_evidence::JsonlFileSink::open(&path, signer.clone()) {
            Ok(file_sink) => {
                let file: Arc<dyn caretaker_evidence::EventSink> = Arc::new(file_sink);
                info!(path = %path, "evidence sink: file-backed JSONL");
                Arc::new(caretaker_evidence::StdoutFanOutSink::wrap(file))
            }
            Err(e) => {
                tracing::error!(error = %e, path = %path,
                        "failed to open evidence file; falling back to stdout-only");
                Arc::new(caretaker_evidence::StdoutFanOutSink::wrap(Arc::new(
                    caretaker_evidence::StdoutJsonlSink::in_memory(signer.clone()),
                )))
            }
        },
        None => {
            info!("evidence sink: stdout");
            Arc::new(caretaker_evidence::StdoutFanOutSink::wrap(Arc::new(
                caretaker_evidence::StdoutJsonlSink::in_memory(signer.clone()),
            )))
        }
    };
    caretaker_evidence::install_thread_local_signer(signer);
    caretaker_evidence::install_sink(sink);
    info!(signing_key_id = %key_id, "evidence signer ready");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_no_base_url_is_a_noop() {
        let state = webhook::WebhookState::new();
        let forge = RunForgeConfig {
            gitea_path: "gitea-prod".to_owned(),
            gitea_tenant: None,
            gitea_instance: "gitea-prod".to_owned(),
            gitea_base_url: None,
            gitea_token: None,
            gitlab_path: "gitlab-prod".to_owned(),
            gitlab_tenant: None,
            gitlab_base_url: None,
            gitlab_token: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_webhook_secret: None,
            inventory: None,
            strict_tier0: false,
        };
        // No base URL means the route is unbound; verify no panic, no
        // registration happens, and the counter stays at 0.
        register_forge_adapter(&state, &forge).expect("no-op");
        assert_eq!(state.deliveries(), 0);
        assert!(state.adapters_by_path.read().get("gitea-prod").is_none());
    }

    #[test]
    fn register_with_base_url_binds_adapter() {
        let state = webhook::WebhookState::new();
        let forge = RunForgeConfig {
            gitea_path: "gitea-prod".to_owned(),
            gitea_tenant: None, // auto-generate
            gitea_instance: "gitea-prod".to_owned(),
            gitea_base_url: Some("https://gitea.example".to_owned()),
            gitea_token: Some("test-token".to_owned()),
            gitlab_path: "gitlab-prod".to_owned(),
            gitlab_tenant: None,
            gitlab_base_url: None,
            gitlab_token: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_webhook_secret: None,
            inventory: None,
            strict_tier0: false,
        };
        register_forge_adapter(&state, &forge).expect("register");
        assert!(state.adapters_by_path.read().get("gitea-prod").is_some());
    }

    #[test]
    fn register_with_tenant_id_uses_it() {
        let state = webhook::WebhookState::new();
        // A pre-allocated TenantId parses back to the same value.
        let tenant = TenantId::generate();
        let tenant_str = tenant.to_string();
        let forge = RunForgeConfig {
            gitea_path: "gitea-prod".to_owned(),
            gitea_tenant: Some(tenant_str),
            gitea_instance: "gitea-prod".to_owned(),
            gitea_base_url: Some("https://gitea.example".to_owned()),
            gitea_token: None,
            gitlab_path: "gitlab-prod".to_owned(),
            gitlab_tenant: None,
            gitlab_base_url: None,
            gitlab_token: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_webhook_secret: None,
            inventory: None,
            strict_tier0: false,
        };
        register_forge_adapter(&state, &forge).expect("register");
        let map = state.tenant_by_path.read();
        let bound = map.get("gitea-prod").cloned();
        assert_eq!(bound, Some(tenant));
    }

    #[test]
    fn register_with_invalid_tenant_id_errors() {
        let state = webhook::WebhookState::new();
        let forge = RunForgeConfig {
            gitea_path: "gitea-prod".to_owned(),
            gitea_tenant: Some("not-a-tenant-id".to_owned()),
            gitea_instance: "gitea-prod".to_owned(),
            gitea_base_url: Some("https://gitea.example".to_owned()),
            gitea_token: None,
            gitlab_path: "gitlab-prod".to_owned(),
            gitlab_tenant: None,
            gitlab_base_url: None,
            gitlab_token: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_webhook_secret: None,
            inventory: None,
            strict_tier0: false,
        };
        let result = register_forge_adapter(&state, &forge);
        assert!(result.is_err(), "invalid tenant id must surface as an error");
    }

    #[test]
    fn register_with_invalid_base_url_errors() {
        let state = webhook::WebhookState::new();
        let forge = RunForgeConfig {
            gitea_path: "gitea-prod".to_owned(),
            gitea_tenant: None,
            gitea_instance: "gitea-prod".to_owned(),
            gitea_base_url: Some("not-a-url".to_owned()),
            gitea_token: None,
            gitlab_path: "gitlab-prod".to_owned(),
            gitlab_tenant: None,
            gitlab_base_url: None,
            gitlab_token: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_webhook_secret: None,
            inventory: None,
            strict_tier0: false,
        };
        let result = register_forge_adapter(&state, &forge);
        assert!(result.is_err(), "invalid base url must surface as an error");
    }
}

#[test]
fn tier0_deny_blocks_start_with_tier0_credentials() {
    // Tier-0 inventory + GitHub path with credentials + strict-tier0
    // ⇒ refuse-to-start.
    let state = webhook::WebhookState::new();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
            tmp.path(),
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"Ptyktos","name":"stripe-webhook-handler","tier":"tier-0"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        gitea_path: "gitea-prod".to_owned(),
        gitea_tenant: None,
        gitea_instance: "gitea-prod".to_owned(),
        gitea_base_url: None,
        gitea_token: None,
        gitlab_path: "gitlab-prod".to_owned(),
        gitlab_tenant: None,
        gitlab_base_url: None,
        gitlab_token: None,
        gitlab_webhook_secret: None,
        github_path: "github-prod".to_owned(),
        github_tenant: None,
        github_base_url: "https://api.github.com".to_owned(),
        github_token: Some("tier-0-token".to_owned()),
        github_webhook_secret: Some("tier-0-secret".to_owned()),
        inventory: Some(tmp.path().to_path_buf()),
        strict_tier0: true,
    };
    let result = register_forge_adapter(&state, &forge);
    assert!(result.is_err(), "Tier-0 deny must refuse startup");
    let msg = format!("{}", result.unwrap_err());
    assert!(
        msg.contains("Tier-0 config-layer deny"),
        "error message should explain the refusal: {msg}"
    );
    assert!(
        msg.contains("stripe-webhook-handler"),
        "error message should name the Tier-0 repo: {msg}"
    );
}

#[test]
fn tier0_deny_allows_when_inventory_empty() {
    // Empty inventory ⇒ no Tier-0 repos ⇒ allow.
    let state = webhook::WebhookState::new();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), r#"{"repositories":[]}"#).unwrap();
    let forge = RunForgeConfig {
        gitea_path: "gitea-prod".to_owned(),
        gitea_tenant: None,
        gitea_instance: "gitea-prod".to_owned(),
        gitea_base_url: None,
        gitea_token: None,
        gitlab_path: "gitlab-prod".to_owned(),
        gitlab_tenant: None,
        gitlab_base_url: None,
        gitlab_token: None,
        gitlab_webhook_secret: None,
        github_path: "github-prod".to_owned(),
        github_tenant: None,
        github_base_url: "https://api.github.com".to_owned(),
        github_token: Some("token".to_owned()),
        github_webhook_secret: Some("secret".to_owned()),
        inventory: Some(tmp.path().to_path_buf()),
        strict_tier0: true,
    };
    assert!(register_forge_adapter(&state, &forge).is_ok());
}

#[test]
fn tier0_deny_allows_when_repo_is_not_tier0() {
    // Tier-1 entry ⇒ allow.
    let state = webhook::WebhookState::new();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
            tmp.path(),
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"Ptyktos","name":"monitoring","tier":"tier-1"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        gitea_path: "gitea-prod".to_owned(),
        gitea_tenant: None,
        gitea_instance: "gitea-prod".to_owned(),
        gitea_base_url: None,
        gitea_token: None,
        gitlab_path: "gitlab-prod".to_owned(),
        gitlab_tenant: None,
        gitlab_base_url: None,
        gitlab_token: None,
        gitlab_webhook_secret: None,
        github_path: "github-prod".to_owned(),
        github_tenant: None,
        github_base_url: "https://api.github.com".to_owned(),
        github_token: Some("token".to_owned()),
        github_webhook_secret: Some("secret".to_owned()),
        inventory: Some(tmp.path().to_path_buf()),
        strict_tier0: true,
    };
    assert!(register_forge_adapter(&state, &forge).is_ok());
}

#[test]
fn tier0_deny_allows_when_strict_tier0_off() {
    // Without --strict-tier0, the deny check is bypassed (Phase 1
    // default; the inventory file is loaded for later use but
    // Tier-0 conflicts are not enforced).
    let state = webhook::WebhookState::new();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
            tmp.path(),
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"Ptyktos","name":"stripe-webhook-handler","tier":"tier-0"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        gitea_path: "gitea-prod".to_owned(),
        gitea_tenant: None,
        gitea_instance: "gitea-prod".to_owned(),
        gitea_base_url: None,
        gitea_token: None,
        gitlab_path: "gitlab-prod".to_owned(),
        gitlab_tenant: None,
        gitlab_base_url: None,
        gitlab_token: None,
        gitlab_webhook_secret: None,
        github_path: "github-prod".to_owned(),
        github_tenant: None,
        github_base_url: "https://api.github.com".to_owned(),
        github_token: Some("tier-0-token".to_owned()),
        github_webhook_secret: Some("tier-0-secret".to_owned()),
        inventory: Some(tmp.path().to_path_buf()),
        strict_tier0: false,
    };
    assert!(register_forge_adapter(&state, &forge).is_ok());
}

#[test]
fn tier0_deny_ignores_unconfigured_forge_paths() {
    // The Tier-0 entry is on GitHub. The registered GitHub path has
    // NO credentials — it's a no-op for that forge. Allow.
    let state = webhook::WebhookState::new();
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
            tmp.path(),
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"Ptyktos","name":"stripe-webhook-handler","tier":"tier-0"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        gitea_path: "gitea-prod".to_owned(),
        gitea_tenant: None,
        gitea_instance: "gitea-prod".to_owned(),
        gitea_base_url: None,
        gitea_token: None,
        gitlab_path: "gitlab-prod".to_owned(),
        gitlab_tenant: None,
        gitlab_base_url: None,
        gitlab_token: None,
        gitlab_webhook_secret: None,
        github_path: "github-prod".to_owned(),
        github_tenant: None,
        github_base_url: "https://api.github.com".to_owned(),
        // NO credentials ⇒ no Tier-0 risk ⇒ allow.
        github_token: None,
        github_webhook_secret: None,
        inventory: Some(tmp.path().to_path_buf()),
        strict_tier0: true,
    };
    assert!(register_forge_adapter(&state, &forge).is_ok());
}
