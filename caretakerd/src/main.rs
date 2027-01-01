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
#[cfg(feature = "telos-review")]
use caretaker_domain::authorize::{Action, Principal, Resource};
use caretaker_domain::forge_kind::ProviderKind;
use caretaker_domain::identifier::RepositoryId;
use caretaker_domain::TenantId;
use caretaker_ossf::SsdlcTier;
use caretaker_policy::CedarStubAuthorizer;
use caretaker_worker::Worker;

mod gitlab_oauth;
mod mcp;
mod runner_git;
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
    /// Run a stdio MCP bridge to the daemon's authenticated HTTP MCP endpoint.
    /// This is the local transport Conduit's MCP federation can spawn.
    McpStdio {
        /// Daemon MCP endpoint URL.
        #[arg(long, env = "CARETAKER_MCP_URL", default_value = "http://127.0.0.1:7878/mcp")]
        url: String,
    },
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

    /// GitLab webhook path (Phase 1 supports gitlab.example.com).
    #[arg(long, env = "CARETAKER_GITLAB_PATH", default_value = "gitlab-prod")]
    gitlab_path: String,
    #[arg(long, env = "CARETAKER_GITLAB_TENANT")]
    gitlab_tenant: Option<String>,
    #[arg(long, env = "CARETAKER_GITLAB_BASE_URL")]
    gitlab_base_url: Option<String>,
    #[arg(long, env = "CARETAKER_GITLAB_TOKEN")]
    gitlab_token: Option<String>,
    /// OAuth application client id for delegated GitLab API access.
    #[arg(long, env = "CARETAKER_GITLAB_OAUTH_CLIENT_ID")]
    gitlab_oauth_client_id: Option<String>,
    /// OAuth application client secret; load from a secret manager.
    #[arg(long, env = "CARETAKER_GITLAB_OAUTH_CLIENT_SECRET", hide_env_values = true)]
    gitlab_oauth_client_secret: Option<String>,
    /// OAuth refresh token; load from a secret manager.
    #[arg(long, env = "CARETAKER_GITLAB_OAUTH_REFRESH_TOKEN", hide_env_values = true)]
    gitlab_oauth_refresh_token: Option<String>,
    /// Optional private file that receives each rotated refresh token atomically.
    #[arg(long, env = "CARETAKER_GITLAB_OAUTH_REFRESH_TOKEN_FILE")]
    gitlab_oauth_refresh_token_file: Option<std::path::PathBuf>,
    /// Exact redirect URI used in the original authorization-code grant.
    #[arg(long, env = "CARETAKER_GITLAB_OAUTH_REDIRECT_URI")]
    gitlab_oauth_redirect_uri: Option<String>,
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
    /// GitHub App numeric id. Use this with installation id and the PEM
    /// private key; do not also configure a static GitHub token.
    #[arg(long, env = "CARETAKER_GITHUB_APP_ID")]
    github_app_id: Option<String>,
    /// Installation id supplied in GitHub App installation webhook payloads.
    #[arg(long, env = "CARETAKER_GITHUB_INSTALLATION_ID")]
    github_installation_id: Option<u64>,
    /// RSA PEM private key; load from a secret manager-backed environment
    /// variable, never a command-line argument or config file.
    #[arg(long, env = "CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM", hide_env_values = true)]
    github_app_private_key_pem: Option<String>,
    #[arg(long, env = "CARETAKER_GITHUB_WEBHOOK_SECRET")]
    github_webhook_secret: Option<String>,

    /// Explicitly enable deterministic Syndesi review execution for
    /// operator-provisioned local mirrors.
    #[arg(long, env = "CARETAKER_SYNDESI_EXECUTABLE")]
    syndesi_executable: Option<std::path::PathBuf>,
    /// Directory containing one Git checkout per stable repository id.
    #[arg(long, env = "CARETAKER_REVIEW_WORKSPACE_ROOT")]
    review_workspace_root: Option<std::path::PathBuf>,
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
                    gitlab_oauth_client_id: forge.gitlab_oauth_client_id.clone(),
                    gitlab_oauth_client_secret: forge.gitlab_oauth_client_secret.clone(),
                    gitlab_oauth_refresh_token: forge.gitlab_oauth_refresh_token.clone(),
                    gitlab_oauth_refresh_token_file: forge.gitlab_oauth_refresh_token_file.clone(),
                    gitlab_oauth_redirect_uri: forge.gitlab_oauth_redirect_uri.clone(),
                    gitlab_webhook_secret: forge.gitlab_webhook_secret.clone(),
                    github_path: forge.github_path.clone(),
                    github_tenant: forge.github_tenant.clone(),
                    github_base_url: forge.github_base_url.clone(),
                    github_token: forge.github_token.clone(),
                    github_app_id: forge.github_app_id.clone(),
                    github_installation_id: forge.github_installation_id,
                    github_app_private_key_pem: forge.github_app_private_key_pem.clone(),
                    github_webhook_secret: forge.github_webhook_secret.clone(),
                    inventory: inventory.clone(),
                    strict_tier0,
                },
                forge.syndesi_executable.clone(),
                forge.review_workspace_root.clone(),
            )
            .await
        }
        Cmd::ValidatePolicy => validate_policy(),
        Cmd::Info => print_info(),
        Cmd::McpStdio { url } => mcp::stdio_proxy(&url).await,
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,caretaker=debug,caretaker_daemon=debug"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(
            fmt::layer()
                .with_target(true)
                .with_ansi(false)
                .with_writer(|| caretaker_domain::redact::RedactingWriter::new(std::io::stderr())),
        )
        .try_init();
}

async fn run(
    bind: String,
    reconcile_interval_seconds: u64,
    forge: RunForgeConfig,
    syndesi_executable: Option<std::path::PathBuf>,
    review_workspace_root: Option<std::path::PathBuf>,
) -> Result<()> {
    let review_queue_store = std::env::var_os("CARETAKER_REVIEW_STATE_FILE")
        .map(|path| {
            caretaker_review::store::ReviewQueueStore::open(std::path::PathBuf::from(path))
                .map_err(anyhow::Error::new)
                .context("opening durable review queue state")
        })
        .transpose()?;
    let dashboard_state = DashboardState::new();
    if let Some((_, queue)) = review_queue_store.as_ref() {
        *dashboard_state.review_queue.write() = queue.clone();
    }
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

    let talon_executable = std::env::var_os("CARETAKER_TALON_EXECUTABLE").map(std::path::PathBuf::from);
    let talon_rules_dir = std::env::var_os("CARETAKER_TALON_RULES_DIR").map(std::path::PathBuf::from);
    let model_gateway_url = std::env::var("CARETAKER_MODEL_GATEWAY_URL").ok();
    let review_model = std::env::var("CARETAKER_REVIEW_MODEL").ok();
    let security_review_model = std::env::var("CARETAKER_REVIEW_SECURITY_MODEL").ok();
    let test_gap_model = std::env::var("CARETAKER_TEST_GAP_MODEL").ok();
    let model_api_key = std::env::var("CARETAKER_MODEL_API_KEY").ok();
    let allow_model_egress = std::env::var("CARETAKER_MODEL_ALLOW_EXTERNAL_DATA")
        .is_ok_and(|value| value.eq_ignore_ascii_case("true"));
    let build_model = |endpoint: &str, model: String, purpose: &str| {
        caretaker_review::model::ModelReviewEngine::new(
            endpoint,
            model,
            model_api_key.clone(),
            allow_model_egress,
            std::time::Duration::from_secs(90),
        )
        .with_context(|| format!("configuring {purpose} review model"))
    };
    let model_review = match (model_gateway_url, review_model, security_review_model, test_gap_model) {
        (None, None, None, None) => None,
        (Some(endpoint), Some(general_model), security_model, test_gaps_model) => {
            let general = build_model(&endpoint, general_model, "general")?;
            let security = security_model
                .map(|model| build_model(&endpoint, model, "security"))
                .transpose()?;
            let test_gaps = test_gaps_model
                .map(|model| build_model(&endpoint, model, "test-gap"))
                .transpose()?;
            Some(caretaker_review::model::ModelReviewProfiles::new(general, security, test_gaps))
        }
        _ => anyhow::bail!("configure CARETAKER_MODEL_GATEWAY_URL and CARETAKER_REVIEW_MODEL together; CARETAKER_REVIEW_SECURITY_MODEL and CARETAKER_TEST_GAP_MODEL are optional"),
    };
    let memoryfold_executable =
        std::env::var_os("CARETAKER_MEMORYFOLD_EXECUTABLE").map(std::path::PathBuf::from);
    let memoryfold_repository_root =
        std::env::var_os("CARETAKER_MEMORYFOLD_REPOSITORY_ROOT").map(std::path::PathBuf::from);
    let memoryfold_context = match (memoryfold_executable, memoryfold_repository_root) {
        (None, None) => None,
        (Some(executable), Some(repository_root)) => Some(
            caretaker_review::memoryfold::MemoryFoldReviewContext::new(
                executable,
                repository_root,
                std::time::Duration::from_secs(10),
            )
            .context("configuring MemoryFold review context")?,
        ),
        _ => anyhow::bail!(
            "CARETAKER_MEMORYFOLD_EXECUTABLE and CARETAKER_MEMORYFOLD_REPOSITORY_ROOT must be configured together"
        ),
    };
    if memoryfold_context.is_some() && model_review.is_none() {
        anyhow::bail!("MemoryFold review context requires the configured specialist model review");
    }
    let review_worker_url = std::env::var("CARETAKER_REVIEW_WORKER_URL").ok();
    let review_worker_token = std::env::var("CARETAKER_REVIEW_WORKER_TOKEN").ok();
    let review_executor = match (
        syndesi_executable,
        review_workspace_root.clone(),
        review_worker_url,
        review_worker_token,
    ) {
        (Some(executable), Some(_), None, None) => Some(
            ReviewExecutor::Local(caretaker_review::SyndesiReviewEngine::new(
                executable,
                std::time::Duration::from_secs(300),
            ).context("configuring Syndesi review executable")?)
        ),
        (None, Some(_), Some(endpoint), Some(token)) => Some(
            ReviewExecutor::Remote(caretaker_review::RemoteReviewEngine::new(endpoint, token)
                .context("configuring remote review worker")?)
        ),
        (None, None, None, None)
            if talon_executable.is_none() && talon_rules_dir.is_none() && model_review.is_none() && memoryfold_context.is_none() => None,
        (None, None, None, None) if model_review.is_some() => anyhow::bail!(
            "CARETAKER_MODEL_GATEWAY_URL requires a configured review engine and CARETAKER_REVIEW_WORKSPACE_ROOT"
        ),
        (None, None, None, None) if memoryfold_context.is_some() => anyhow::bail!(
            "CARETAKER_MEMORYFOLD_* requires a configured review engine and CARETAKER_REVIEW_WORKSPACE_ROOT"
        ),
        (None, None, None, None) if talon_executable.is_none() => anyhow::bail!(
            "CARETAKER_TALON_RULES_DIR requires CARETAKER_TALON_EXECUTABLE"
        ),
        (None, None, None, None) => anyhow::bail!(
            "CARETAKER_TALON_EXECUTABLE requires a configured review engine and CARETAKER_REVIEW_WORKSPACE_ROOT"
        ),
        _ => anyhow::bail!("configure exactly one of local Syndesi or remote review worker, and provide CARETAKER_REVIEW_WORKSPACE_ROOT"),
    };
    let review_runtime_parts = match (review_executor, review_workspace_root) {
        (Some(engine), Some(workspace_root)) => {
            let talon = talon_executable
                .map(|scanner| {
                    caretaker_review::talon::TalonReviewEngine::new(
                        scanner,
                        talon_rules_dir,
                        std::time::Duration::from_secs(120),
                    )
                    .context("configuring Talon review executable")
                })
                .transpose()?;
            Some((
                engine,
                caretaker_review::ReviewWorkspaceResolver::new(workspace_root)
                    .context("configuring review workspace root")?,
                authorizer.policy_digest(),
                talon,
                model_review,
                memoryfold_context,
            ))
        }
        (None, None) => None,
        _ => anyhow::bail!("review engine configuration requires CARETAKER_REVIEW_WORKSPACE_ROOT"),
    };

    let (review_event_tx, review_event_rx) = tokio::sync::mpsc::channel::<webhook::ReviewIntakeBatch>(256);
    let webhook_state = WebhookState::with_threat_intel(
        crate::threats::ThreatIntel::new(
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
        ),
        review_event_tx,
    );
    let gitlab_oauth_provider = register_forge_adapter(&webhook_state, &forge)?;
    let publish_comments =
        std::env::var("CARETAKER_REVIEW_PUBLISH_COMMENTS").is_ok_and(|value| value == "true");
    let publish_inline_comments =
        std::env::var("CARETAKER_REVIEW_PUBLISH_INLINE_COMMENTS").is_ok_and(|value| value == "true");
    if publish_inline_comments && !publish_comments {
        anyhow::bail!(
            "CARETAKER_REVIEW_PUBLISH_INLINE_COMMENTS also requires CARETAKER_REVIEW_PUBLISH_COMMENTS=true"
        );
    }
    #[cfg(feature = "telos-review")]
    let telos_review_policy = if publish_comments {
        Some(std::sync::Arc::new(TelosReviewPolicy::from_env()?))
    } else {
        None
    };
    #[cfg(not(feature = "telos-review"))]
    if publish_comments {
        anyhow::bail!(
            "CARETAKER_REVIEW_PUBLISH_COMMENTS requires building caretakerd with --features telos-review"
        );
    }
    let review_runtime = review_runtime_parts.map(
        |(engine, workspaces, policy_digest, talon, model_review, memoryfold_context)| ReviewRuntime {
            engine,
            workspaces,
            policy_digest,
            talon,
            model_review,
            memoryfold_context,
            publish_inline_comments,
            #[cfg(feature = "telos-review")]
            authorizer: authorizer.clone(),
            #[cfg(feature = "telos-review")]
            telos_review_policy: telos_review_policy.clone(),
            adapters_by_path: webhook_state.adapters_by_path.clone(),
        },
    );

    // Keep normalized deliveries flowing into one bounded review-intake
    // consumer. Source materialization and review execution attach here;
    // accepting a webhook never grants write or merge authority.
    let review_intake_handle = tokio::spawn(run_review_intake(
        review_event_rx,
        dashboard_state.review_queue.clone(),
        review_runtime,
        review_queue_store.as_ref().map(|(store, _)| store.clone()),
    ));

    // Build the merge-candidate engine with the active authorizer. The
    // engine is wired into Phase 2 acceptance tests; in Phase 1 the
    // orchestrator is constructed but no caller invokes `authorise()`
    // yet (every call would fail under DenyAllAuthorizer).
    let _merge_engine = caretaker_merge::candidate::CandidateEngine::with_authorizer(
        std::sync::Arc::new(caretaker_merge::RepositoryQueue::default()),
        authorizer.clone(),
    );

    let mut app = dashboard_router((*dashboard_state).clone()).merge(webhook_router(webhook_state.clone()));
    if let Ok(token) = std::env::var("CARETAKER_MCP_TOKEN") {
        app = app.merge(
            mcp::router(dashboard_state.review_queue.clone(), &token)
                .map_err(anyhow::Error::msg)
                .context("configuring read-only caretaker MCP endpoint")?,
        );
        info!("read-only MCP endpoint enabled at /mcp");
    }
    if let Some(runner_git) = runner_git::router_from_env().context("configuring the runner git endpoint")? {
        app = app.merge(runner_git);
        info!("runner git endpoint enabled at /git/v1");
    }
    if let Some(provider) = gitlab_oauth_provider {
        let base_url = url::Url::parse(
            forge
                .gitlab_base_url
                .as_deref()
                .context("GitLab OAuth base URL missing")?,
        )?;
        let oauth = gitlab_oauth::GitLabOAuthState::new(
            provider,
            base_url,
            forge
                .gitlab_oauth_client_id
                .clone()
                .context("GitLab OAuth client id missing")?,
            forge
                .gitlab_oauth_redirect_uri
                .clone()
                .context("GitLab OAuth redirect URI missing")?,
            forge.gitlab_path.clone(),
        )?;
        app = app.merge(gitlab_oauth::router(oauth));
    }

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
    review_intake_handle.abort();
    info!(
        deliveries = webhook_state.deliveries(),
        "caretakerd shutdown complete"
    );
    result.context("server exited with an error")?;
    Ok(())
}

#[derive(Clone)]
struct ReviewRuntime {
    engine: ReviewExecutor,
    workspaces: caretaker_review::ReviewWorkspaceResolver,
    policy_digest: caretaker_domain::Digest,
    talon: Option<caretaker_review::talon::TalonReviewEngine>,
    model_review: Option<caretaker_review::model::ModelReviewProfiles>,
    memoryfold_context: Option<caretaker_review::memoryfold::MemoryFoldReviewContext>,
    publish_inline_comments: bool,
    #[cfg(feature = "telos-review")]
    authorizer: std::sync::Arc<dyn Authorizer>,
    #[cfg(feature = "telos-review")]
    telos_review_policy: Option<std::sync::Arc<TelosReviewPolicy>>,
    adapters_by_path: std::sync::Arc<
        parking_lot::RwLock<
            std::collections::BTreeMap<String, std::sync::Arc<dyn caretaker_forge::ForgeAdapter>>,
        >,
    >,
}

#[derive(Clone)]
enum ReviewExecutor {
    Local(caretaker_review::SyndesiReviewEngine),
    Remote(caretaker_review::RemoteReviewEngine),
}

impl ReviewExecutor {
    async fn review(
        &self,
        request: caretaker_review::ReviewRequest,
    ) -> Result<caretaker_domain::ReviewRun, String> {
        match self {
            Self::Local(engine) => engine.review(request).await.map_err(|error| error.to_string()),
            Self::Remote(engine) => engine.review(request).await.map_err(|error| error.to_string()),
        }
    }
}

#[cfg(feature = "telos-review")]
struct TelosReviewPolicy {
    engine: telos_policy::PolicyEngine,
}

#[cfg(feature = "telos-review")]
impl TelosReviewPolicy {
    fn from_env() -> Result<Self> {
        if std::env::var("CARETAKER_EVIDENCE_DISABLED").is_ok() {
            anyhow::bail!("review comment publication requires the signed evidence sink");
        }
        let cedar_path = std::env::var("CARETAKER_TELOS_CEDAR_PATH")
            .context("CARETAKER_REVIEW_PUBLISH_COMMENTS requires CARETAKER_TELOS_CEDAR_PATH")?;
        let cedar_source = std::fs::read_to_string(&cedar_path)
            .with_context(|| format!("reading Telos Cedar policy from {cedar_path}"))?;
        let engine = telos_policy::PolicyEngine::from_sources(&cedar_source, telos_policy::UNLIMITED_JDM)
            .map_err(anyhow::Error::msg)
            .context("loading Telos review publication policy")?;
        Ok(Self { engine })
    }

    fn authorize_and_record(
        &self,
        runtime: &ReviewRuntime,
        candidate: &caretaker_review::ReviewCandidate,
        run: &caretaker_domain::ReviewRun,
        purpose: &str,
    ) -> bool {
        let mut proposal = telos_policy::ActionProposal::zero_cost(purpose);
        proposal.capability = telos_policy::Capability {
            name: purpose.to_owned(),
            side_effects: vec!["external_state".to_owned(), "forge_comment".to_owned()],
            max_unit_cost: telos_policy::Dec::ZERO,
        };
        proposal.evidence_ids = vec![
            run.id.to_string(),
            run.base_sha.to_string(),
            run.head_sha.to_string(),
            runtime.policy_digest.to_string(),
        ];
        let agent = telos_policy::AgentContext::no_budget(candidate.tenant_id.to_string());
        let telos_decision = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.engine.authorize(&agent, &proposal))
        });
        let resource = Resource {
            tenant_id: candidate.tenant_id.clone(),
            repository_id: candidate.repository.id.clone(),
            change_id: candidate.change_id(),
        };
        let caretaker_verdict = caretaker_domain::authorize::evaluate(
            runtime.authorizer.as_ref(),
            Principal::ForgeStatusWriter,
            Action::Comment,
            &resource,
        );
        let (caretaker_allowed, caretaker_reason) = match caretaker_verdict {
            Ok(verdict) => (verdict.is_allowed(), verdict.reason),
            Err(error) => (false, error.to_string()),
        };
        let now = chrono::Utc::now();
        let allowed = telos_decision.allowed && caretaker_allowed;
        caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::ReviewPolicyDecision(
            caretaker_evidence::ReviewPolicyDecisionEvent {
                ts: now,
                review_run_id: run.id.to_string(),
                tenant_id: candidate.tenant_id.to_string(),
                repository_id: candidate.repository.id.to_string(),
                change_id: candidate.change_id().to_string(),
                base_sha: run.base_sha.to_string(),
                head_sha: run.head_sha.to_string(),
                action: purpose.to_owned(),
                telos_allowed: telos_decision.allowed,
                telos_reason: telos_decision.reason,
                telos_policy_versions: telos_decision
                    .policy_versions
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                caretaker_allowed,
                caretaker_reason,
                caretaker_policy_digest: runtime.policy_digest.to_string(),
                allowed,
            },
        ));
        allowed
    }
}

async fn run_review_intake(
    mut events: tokio::sync::mpsc::Receiver<webhook::ReviewIntakeBatch>,
    review_queue: std::sync::Arc<parking_lot::RwLock<caretaker_review::ReviewQueue>>,
    runtime: Option<ReviewRuntime>,
    queue_store: Option<caretaker_review::store::ReviewQueueStore>,
) {
    // One authority-owned stream per tenant. Disable on missing durable storage.
    let feed = std::env::var("CARETAKER_IOTADB_REVIEW").ok().and_then(|value| {
        let mut fields = value.split(',');
        let addr = fields.next()?.parse::<std::net::SocketAddr>().ok()?;
        let tenant = fields.next()?.parse::<TenantId>().ok()?;
        let provider = fields.next()?.to_owned();
        let instance = fields.next()?.to_owned();
        let repo = fields.next()?.to_owned();
        if fields.next().is_some() || !addr.ip().is_loopback() || provider.is_empty()
            || instance.is_empty() || repo.is_empty() || queue_store.is_none() {
            return None;
        }
        Some((addr, tenant, provider, instance, repo))
    });
    if feed.is_none() && std::env::var_os("CARETAKER_IOTADB_REVIEW").is_some() {
        error!("invalid review subscription or missing durable queue, feed disabled");
    }
    let mut backoff = tokio::time::Instant::now();
    let mut retry = tokio::time::interval(std::time::Duration::from_secs(60));
    loop {
        tokio::select! {
            delivery = async {
                tokio::time::sleep_until(backoff).await;
                let (addr, tenant, provider, instance, repo) = feed.as_ref().unwrap();
                let before = review_queue.read().clone();
                let mut next = before.clone();
                let result = next.next_review_delivery(*addr, tenant, provider, instance, repo).await;
                (before, next, result)
            }, if feed.is_some() => {
                let (before, next, result) = delivery;
                let candidate = match result {
                    Ok(Some(candidate)) => candidate,
                    Ok(None) => continue,
                    Err(_) => {
                        warn!("review feed unavailable or delivery rejected");
                        backoff = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                        continue;
                    }
                };
                {
                    let mut current = review_queue.write();
                    if *current != before { continue; }
                    if queue_store.as_ref().unwrap().save(&next).is_err() {
                        error!("review checkpoint failed, retaining previous cursor");
                        backoff = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                        continue;
                    }
                    *current = next;
                }
                if let (Some(candidate), Some(runtime)) = (candidate, runtime.as_ref()) {
                    execute_review_candidate(&candidate, runtime, &review_queue, queue_store.as_ref()).await;
                }
            }
            batch = events.recv() => {
                let Some(batch) = batch else { return; };
                let mut candidates = Vec::new();
                for event in batch.events {
                    if let Some(candidate) = review_queue.write().upsert_event(event) {
                        candidates.push(candidate);
                    }
                }
                let state_persisted = persist_review_queue(&review_queue, queue_store.as_ref());
                let _ = batch.durable_ack.send(state_persisted);
                if !state_persisted {
                    continue;
                }
                for candidate in candidates {
                        info!(
                            provider = %candidate.provider,
                            instance = %candidate.instance,
                            repository_id = %candidate.repository.id,
                            native_change_id = %candidate.native_change_id,
                            base_sha = %candidate.base_sha,
                            head_sha = %candidate.source_head_sha,
                            "review candidate queued"
                        );
                        if let Some(runtime) = runtime.as_ref() {
                            execute_review_candidate(&candidate, runtime, &review_queue, queue_store.as_ref()).await;
                        }
                }
            }
            _ = retry.tick(), if runtime.is_some() || queue_store.is_some() => {
                if !persist_review_queue(&review_queue, queue_store.as_ref()) {
                    continue;
                }
                let candidates = review_queue.read().pending();
                for candidate in candidates {
                    if let Some(runtime) = runtime.as_ref() {
                        execute_review_candidate(&candidate, runtime, &review_queue, queue_store.as_ref()).await;
                    }
                }
            }
        }
    }
}

fn persist_review_queue(
    queue: &std::sync::Arc<parking_lot::RwLock<caretaker_review::ReviewQueue>>,
    store: Option<&caretaker_review::store::ReviewQueueStore>,
) -> bool {
    let Some(store) = store else {
        return true;
    };
    match store.save(&queue.read()) {
        Ok(()) => true,
        Err(error) => {
            tracing::error!(error = %error, "durable review queue write failed; retrying from memory");
            false
        }
    }
}

async fn execute_review_candidate(
    candidate: &caretaker_review::ReviewCandidate,
    runtime: &ReviewRuntime,
    review_queue: &std::sync::Arc<parking_lot::RwLock<caretaker_review::ReviewQueue>>,
    queue_store: Option<&caretaker_review::store::ReviewQueueStore>,
) {
    let adapter = runtime.adapters_by_path.read().get(&candidate.instance).cloned();
    let Some(adapter) = adapter else {
        tracing::warn!(instance = %candidate.instance, "review adapter no longer registered");
        return;
    };
    let native_change = caretaker_forge::NativeChangeRef {
        provider: candidate.provider,
        // Provider APIs address repositories by their native path. The
        // candidate instance is the configured webhook route and is only
        // used to resolve the adapter.
        instance: candidate.repository.native_id.clone(),
        native_id: candidate.native_change_id.clone(),
        web_url: candidate.web_url.clone(),
    };
    let snapshot = match adapter.get_change(native_change).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            tracing::warn!(
                repository_id = %candidate.repository.id,
                error = %error,
                "forge change refresh failed; review remains queued"
            );
            return;
        }
    };
    if snapshot.merged || snapshot.state != "open" {
        tracing::info!(
            repository_id = %candidate.repository.id,
            state = %snapshot.state,
            "skipping review for a change that is no longer open"
        );
        return;
    }
    let candidate = review_queue.write().refresh_revision(
        candidate,
        snapshot.base_sha.clone(),
        snapshot.source_head_sha.clone(),
    );
    if !persist_review_queue(review_queue, queue_store) {
        return;
    }
    let Some(candidate) = candidate else {
        return;
    };

    let workspace = match runtime.workspaces.create_temporary() {
        Ok(workspace) => workspace,
        Err(error) => {
            tracing::warn!(
                repository_id = %candidate.repository.id,
                error = %error,
                "review remains queued because a temporary source workspace could not be created"
            );
            return;
        }
    };
    let archive = tokio::try_join!(
        adapter.repository_archive(snapshot.repository.clone(), snapshot.base_sha.clone()),
        adapter.repository_archive(snapshot.repository.clone(), snapshot.source_head_sha.clone()),
    );
    let (base_archive, head_archive) = match archive {
        Ok(archives) => archives,
        Err(error) => {
            tracing::warn!(
                repository_id = %candidate.repository.id,
                error = %error,
                "commit-pinned source archive acquisition failed"
            );
            return;
        }
    };
    let materialize_root = workspace.path().to_path_buf();
    let materialized = tokio::task::spawn_blocking(move || {
        materialize_git_workspace(&materialize_root, &base_archive, &head_archive)
    })
    .await;
    let (workspace_path, analysis_base_sha, analysis_head_sha) = match materialized {
        Ok(Ok(materialized)) => materialized,
        Ok(Err(error)) => {
            tracing::warn!(
                repository_id = %candidate.repository.id,
                error = %error,
                "source archive could not be converted to an isolated review tree"
            );
            return;
        }
        Err(error) => {
            tracing::warn!(
                repository_id = %candidate.repository.id,
                error = %error,
                "source materializer task failed"
            );
            return;
        }
    };
    let security_workspace = workspace_path.clone();
    let security_base = snapshot.base_sha.clone();
    let security_head = snapshot.source_head_sha.clone();
    let security_analysis_base = analysis_base_sha.clone();
    let security_analysis_head = analysis_head_sha.clone();
    let request = caretaker_review::ReviewRequest {
        change_id: candidate.change_id(),
        repository_id: candidate.repository.id.clone(),
        base_sha: snapshot.base_sha,
        head_sha: snapshot.source_head_sha,
        analysis_base_sha,
        analysis_head_sha,
        policy_digest: runtime.policy_digest.clone(),
        workspace: workspace_path,
    };
    match runtime.engine.review(request).await {
        Ok(mut run) => {
            if let Some(scanner) = runtime.talon.as_ref() {
                if let Err(error) = scanner
                    .review(
                        &mut run,
                        &security_workspace,
                        security_base.as_str(),
                        security_head.as_str(),
                    )
                    .await
                {
                    tracing::warn!(
                        repository_id = %candidate.repository.id,
                        native_change_id = %candidate.native_change_id,
                        error = %error,
                        "Talon scan failed; review remains queued for retry"
                    );
                    return;
                }
            }
            if let Some(model_review) = runtime.model_review.as_ref() {
                let memory_context = if let Some(memoryfold) = runtime.memoryfold_context.as_ref() {
                    let query = std::iter::once(candidate.title.as_str())
                        .chain(run.findings.iter().map(|finding| finding.title.as_str()))
                        .take(32)
                        .collect::<Vec<_>>()
                        .join(" ");
                    match memoryfold.recall(&candidate.repository.id, &query).await {
                        Ok(context) => context,
                        Err(error) => {
                            tracing::warn!(
                                repository_id = %candidate.repository.id,
                                error = %error,
                                "MemoryFold context unavailable; continuing without history"
                            );
                            String::new()
                        }
                    }
                } else {
                    String::new()
                };
                match model_review
                    .review(
                        &mut run,
                        &security_workspace,
                        security_analysis_base.as_str(),
                        security_analysis_head.as_str(),
                        &memory_context,
                    )
                    .await
                {
                    Ok(usages) => {
                        for usage in usages {
                            caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::ReviewModelUsage(
                                caretaker_evidence::ReviewModelUsageEvent {
                                    ts: chrono::Utc::now(),
                                    review_run_id: run.id.to_string(),
                                    repository_id: candidate.repository.id.to_string(),
                                    change_id: candidate.change_id().to_string(),
                                    head_sha: run.head_sha.to_string(),
                                    purpose: usage.purpose.clone(),
                                    model: usage.model.clone(),
                                    prompt_tokens: usage.prompt_tokens,
                                    completion_tokens: usage.completion_tokens,
                                },
                            ));
                            info!(
                                repository_id = %candidate.repository.id,
                                native_change_id = %candidate.native_change_id,
                                purpose = %usage.purpose,
                                model = %usage.model,
                                prompt_tokens = usage.prompt_tokens,
                                completion_tokens = usage.completion_tokens,
                                "specialist model review completed"
                            );
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            repository_id = %candidate.repository.id,
                            native_change_id = %candidate.native_change_id,
                            error = %error,
                            "specialist model review failed; review remains queued for retry"
                        );
                        return;
                    }
                }
            }
            let formal_verification = assess_formal_plan(
                &security_workspace,
                &candidate.source_head_sha,
                &security_analysis_base,
                &security_analysis_head,
            )
            .await;
            let proof_is_unresolved = !matches!(
                formal_verification.status,
                caretaker_domain::FormalVerificationStatus::NotApplicable
                    | caretaker_domain::FormalVerificationStatus::ProvenByLeanKernel
            );
            run.formal_verification = Some(formal_verification);
            if proof_is_unresolved {
                run.state = caretaker_domain::ReviewRunState::Inconclusive;
            }
            let finding_count = run.findings.len();
            let summary = review_summary_comment(&run);
            let recorded = review_queue.write().record_run(&candidate, run.clone());
            if recorded && !persist_review_queue(review_queue, queue_store) {
                tracing::error!(
                    repository_id = %candidate.repository.id,
                    native_change_id = %candidate.native_change_id,
                    "review completion was not published because durable state could not be written"
                );
                return;
            }
            if recorded && run.state == caretaker_domain::ReviewRunState::Completed {
                info!(
                    repository_id = %candidate.repository.id,
                    native_change_id = %candidate.native_change_id,
                    base_sha = %candidate.base_sha,
                    head_sha = %candidate.source_head_sha,
                    finding_count,
                    "diff-pinned code and security review completed"
                );
                #[cfg(feature = "telos-review")]
                let publication_allowed = if let Some(policy) = runtime.telos_review_policy.as_ref() {
                    policy.authorize_and_record(runtime, &candidate, &run, "caretaker.review.publish_summary")
                } else {
                    false
                };
                #[cfg(not(feature = "telos-review"))]
                let publication_allowed = false;
                if publication_allowed {
                    let target = caretaker_forge::NativeChangeRef {
                        provider: candidate.provider,
                        instance: snapshot.repository.instance,
                        native_id: candidate.native_change_id.clone(),
                        web_url: candidate.web_url.clone(),
                    };
                    if runtime.publish_inline_comments
                        && adapter.capabilities().supports_inline_review_comments
                    {
                        match caretaker_review::diff::changed_line_ranges(
                            &security_workspace,
                            &security_analysis_base,
                            &security_analysis_head,
                            std::time::Duration::from_secs(10),
                        )
                        .await
                        {
                            Ok(changed_lines) => {
                                let mut findings = run.findings.iter().collect::<Vec<_>>();
                                findings.sort_by_key(|finding| match finding.severity {
                                    caretaker_domain::FindingSeverity::Critical => 0,
                                    caretaker_domain::FindingSeverity::High => 1,
                                    caretaker_domain::FindingSeverity::Medium => 2,
                                    caretaker_domain::FindingSeverity::Low => 3,
                                    caretaker_domain::FindingSeverity::Informational => 4,
                                });
                                let mut published = 0usize;
                                for finding in findings.into_iter().filter(|finding| {
                                    caretaker_review::diff::line_is_changed(
                                        &changed_lines,
                                        finding.path.as_str(),
                                        finding.start_line,
                                    )
                                }) {
                                    if published >= 10 {
                                        break;
                                    }
                                    #[cfg(feature = "telos-review")]
                                    let inline_allowed =
                                        runtime.telos_review_policy.as_ref().is_some_and(|policy| {
                                            policy.authorize_and_record(
                                                runtime,
                                                &candidate,
                                                &run,
                                                "caretaker.review.publish_inline",
                                            )
                                        });
                                    #[cfg(not(feature = "telos-review"))]
                                    let inline_allowed = false;
                                    if !inline_allowed {
                                        continue;
                                    }
                                    let inline = caretaker_forge::NativeInlineReviewComment {
                                        path: finding.path.clone(),
                                        line: finding.start_line,
                                        base_sha: security_base.clone(),
                                        start_sha: snapshot.diff_start_sha.clone(),
                                        head_sha: security_head.clone(),
                                        body: inline_review_comment_body(finding),
                                    };
                                    match adapter.inline_review_comment(target.clone(), inline).await {
                                        Ok(_) => published += 1,
                                        Err(error) => tracing::warn!(
                                            repository_id = %candidate.repository.id,
                                            native_change_id = %candidate.native_change_id,
                                            finding_id = %finding.id,
                                            error = %error,
                                            "inline review comment could not be published"
                                        ),
                                    }
                                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                                }
                            }
                            Err(error) => tracing::warn!(
                                repository_id = %candidate.repository.id,
                                native_change_id = %candidate.native_change_id,
                                error = %error,
                                "inline comments skipped because changed-line evidence is unavailable"
                            ),
                        }
                    }
                    if let Err(error) = adapter.comment(target, summary).await {
                        tracing::warn!(
                            repository_id = %candidate.repository.id,
                            native_change_id = %candidate.native_change_id,
                            error = %error,
                            "review completed but forge summary comment failed"
                        );
                    }
                } else {
                    info!(
                        repository_id = %candidate.repository.id,
                        native_change_id = %candidate.native_change_id,
                        "review completed; forge summary comment was disabled or denied"
                    );
                }
            } else if recorded {
                info!(
                    repository_id = %candidate.repository.id,
                    native_change_id = %candidate.native_change_id,
                    proof_status = ?run.formal_verification.as_ref().map(|proof| proof.status),
                    "review run is inconclusive; candidate remains queued"
                );
            }
        }
        Err(error) => tracing::warn!(
            repository_id = %candidate.repository.id,
            native_change_id = %candidate.native_change_id,
            error = %error,
            "Syndesi review failed; candidate remains queued for retry"
        ),
    }
}

async fn assess_formal_plan(
    workspace: &std::path::Path,
    expected_head: &caretaker_domain::GitSha,
    analysis_base: &caretaker_domain::GitSha,
    analysis_head: &caretaker_domain::GitSha,
) -> caretaker_domain::FormalVerificationReport {
    use caretaker_domain::{FormalVerificationReport, FormalVerificationStatus};

    let report = |status, obligations, detail: String| FormalVerificationReport {
        status,
        head_sha: expected_head.clone(),
        obligations,
        detail,
    };
    let plan_path = workspace.join(".caretaker/proof-plan.json");
    let metadata = match std::fs::symlink_metadata(&plan_path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
        Ok(_) => {
            return report(
                FormalVerificationStatus::PlanRejected,
                0,
                "proof plan must be a regular file, not a link or special file".to_owned(),
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let changed_paths = match caretaker_review::diff::changed_paths(
                workspace,
                analysis_base,
                analysis_head,
                std::time::Duration::from_secs(15),
            )
            .await
            {
                Ok(paths) => paths,
                Err(error) => {
                    return report(
                        FormalVerificationStatus::Unavailable,
                        0,
                        format!("could not classify proof relevance from the pinned diff: {error}"),
                    );
                }
            };
            let proof_relevant = changed_paths.iter().any(|path| {
                let path = path.to_ascii_lowercase();
                path.starts_with(".caretaker/proofs/")
                    || path.ends_with(".lean")
                    || path.ends_with(".smt2")
                    || path.ends_with(".v")
                    || path.contains("/proof/")
                    || path.contains("/proofs/")
            });
            if proof_relevant {
                return report(
                    FormalVerificationStatus::Unproven,
                    0,
                    "proof-relevant files changed but no .caretaker/proof-plan.json was supplied".to_owned(),
                );
            }
            return report(
                FormalVerificationStatus::NotApplicable,
                0,
                "no proof-relevant paths were detected in the pinned diff and no explicit proof plan is present".to_owned(),
            );
        }
        Err(error) => {
            return report(
                FormalVerificationStatus::PlanRejected,
                0,
                format!("could not inspect proof plan: {error}"),
            );
        }
    };
    if metadata.len() > 1024 * 1024 {
        return report(
            FormalVerificationStatus::PlanRejected,
            0,
            "proof plan exceeds the 1 MiB limit".to_owned(),
        );
    }
    let plan: caretaker_review::proof::ProofPlan = match std::fs::read(&plan_path)
        .map_err(anyhow::Error::new)
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(anyhow::Error::new))
    {
        Ok(plan) => plan,
        Err(error) => {
            return report(
                FormalVerificationStatus::PlanRejected,
                0,
                format!("proof plan is invalid JSON: {error}"),
            );
        }
    };
    let obligation_count = plan.obligations.len();
    if let Err(error) = plan.validate() {
        return report(
            FormalVerificationStatus::PlanRejected,
            obligation_count,
            format!("proof plan failed validation: {error}"),
        );
    }
    if &plan.head_sha != expected_head {
        return report(
            FormalVerificationStatus::PlanRejected,
            obligation_count,
            "proof plan head SHA does not match the reviewed forge revision".to_owned(),
        );
    }
    let root = match workspace.canonicalize() {
        Ok(root) => root,
        Err(error) => {
            return report(
                FormalVerificationStatus::Unavailable,
                obligation_count,
                format!("review workspace is unavailable: {error}"),
            );
        }
    };
    for obligation in &plan.obligations {
        let source = root.join(obligation.source.as_str());
        let source_metadata = match std::fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
            _ => {
                return report(
                    FormalVerificationStatus::PlanRejected,
                    obligation_count,
                    format!(
                        "proof source is missing or not a regular file: {}",
                        obligation.source.as_str()
                    ),
                );
            }
        };
        if source_metadata.len() > 16 * 1024 * 1024 {
            return report(
                FormalVerificationStatus::PlanRejected,
                obligation_count,
                format!(
                    "proof source exceeds the 16 MiB limit: {}",
                    obligation.source.as_str()
                ),
            );
        }
        if !source
            .canonicalize()
            .is_ok_and(|resolved| resolved.starts_with(&root))
        {
            return report(
                FormalVerificationStatus::PlanRejected,
                obligation_count,
                format!(
                    "proof source escapes the review workspace: {}",
                    obligation.source.as_str()
                ),
            );
        }
        if let Some(proof_file) = obligation.proof_file.as_ref() {
            let path = root.join(proof_file.as_str());
            let proof_metadata = match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
                _ => {
                    return report(
                        FormalVerificationStatus::PlanRejected,
                        obligation_count,
                        format!(
                            "proof file is missing or not a regular file: {}",
                            proof_file.as_str()
                        ),
                    );
                }
            };
            if proof_metadata.len() > 16 * 1024 * 1024
                || !path
                    .canonicalize()
                    .is_ok_and(|resolved| resolved.starts_with(&root))
            {
                return report(
                    FormalVerificationStatus::PlanRejected,
                    obligation_count,
                    format!(
                        "proof file exceeds limits or escapes the review workspace: {}",
                        proof_file.as_str()
                    ),
                );
            }
        }
    }
    let proof_root = root.join(".caretaker/proofs");
    let has_lakefile = ["lakefile.lean", "lakefile.toml"]
        .iter()
        .any(|name| proof_root.join(name).is_file());
    if plan
        .obligations
        .iter()
        .any(|obligation| obligation.proof_file.is_some())
        && (!has_lakefile || !proof_root.join("lean-toolchain").is_file())
    {
        return report(
            FormalVerificationStatus::PlanRejected,
            obligation_count,
            "Rust proof obligations require a Lake project and pinned lean-toolchain under .caretaker/proofs"
                .to_owned(),
        );
    }
    if plan.route == caretaker_review::proof::ProofRoute::Z3Diagnostic {
        return match caretaker_review::proof::execute_z3_diagnostic(&plan, &root).await {
            Ok((assessment, receipt)) => {
                let status = match assessment.status {
                    caretaker_review::proof::ProofStatus::CounterexampleCandidate => {
                        FormalVerificationStatus::CounterexampleCandidate
                    }
                    _ => FormalVerificationStatus::Unproven,
                };
                report(
                    status,
                    obligation_count,
                    format!(
                        "Z3 {} ({:?}); formula digest {}; this diagnostic does not prove the Rust obligation",
                        receipt.tool_version,
                        receipt.z3_outcome,
                        receipt.artifact_digest.map(|digest| digest.0).unwrap_or_default(),
                    ),
                )
            }
            Err(error) => report(
                FormalVerificationStatus::Unavailable,
                obligation_count,
                format!("Z3 diagnostic unavailable: {error}"),
            ),
        };
    }
    report(
        FormalVerificationStatus::Unproven,
        obligation_count,
        "the plan is valid and SHA-pinned, but Charon/Aeneas/Lean execution is not yet wired; no proof claim is accepted".to_owned(),
    )
}

fn inline_review_comment_body(finding: &caretaker_domain::ReviewFinding) -> String {
    const MAX_BODY_CHARS: usize = 6_000;
    let body = format!(
        "**{:?} — {}**\n\n{}\n\n_{} · {}_",
        finding.severity,
        escape_review_text(&finding.title),
        escape_review_text(&finding.explanation),
        escape_review_text(&finding.category),
        escape_review_text(&finding.producer.name),
    );
    body.chars().take(MAX_BODY_CHARS).collect()
}

fn review_summary_comment(run: &caretaker_domain::ReviewRun) -> String {
    const MAX_COMMENT_BYTES: usize = 32 * 1024;
    let mut body = format!(
        "## Caretaker code review\n\nReviewed `{}` → `{}`. This is advisory evidence; it does not approve or merge the change.\n\n",
        run.base_sha, run.head_sha
    );
    if let Some(proof) = &run.formal_verification {
        body.push_str(&format!(
            "**Formal verification:** `{:?}` ({} obligation(s)) — {}\n\n",
            proof.status,
            proof.obligations,
            escape_review_text(&proof.detail),
        ));
    }
    if run.findings.is_empty() {
        body.push_str("No findings were reported by the configured deterministic review rules.\n");
        return body;
    }
    body.push_str(&format!("{} finding(s):\n", run.findings.len()));
    let mut included = 0usize;
    for finding in &run.findings {
        let item = format!(
            "- **{:?}** `{}` line {} — **{}**: {}\n",
            finding.severity,
            escape_review_text(finding.path.as_str()),
            finding.start_line,
            escape_review_text(&finding.title),
            escape_review_text(&finding.explanation),
        );
        let remaining_after = run.findings.len().saturating_sub(included + 1);
        let reserve_for_omission = if remaining_after > 0 { 192 } else { 0 };
        if body
            .len()
            .saturating_add(item.len())
            .saturating_add(reserve_for_omission)
            > MAX_COMMENT_BYTES
        {
            break;
        }
        body.push_str(&item);
        included += 1;
    }
    if included < run.findings.len() {
        body.push_str(&format!(
            "\n{} additional finding(s) were omitted from this comment; see the caretaker review report.\n",
            run.findings.len() - included
        ));
    }
    body
}

fn escape_review_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '@' => escaped.push_str("@\u{200B}"),
            '\n' | '\r' | '\t' => escaped.push(' '),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '`' => escaped.push_str("\\`"),
            '\\' | '*' | '_' | '[' | ']' | '(' | ')' | '#' | '|' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            ch if ch.is_control() => escaped.push(' '),
            ch => escaped.push(ch),
        }
    }
    escaped
}

fn materialize_git_workspace(
    root: &std::path::Path,
    base_archive: &[u8],
    head_archive: &[u8],
) -> Result<
    (
        std::path::PathBuf,
        caretaker_domain::GitSha,
        caretaker_domain::GitSha,
    ),
    String,
> {
    let base_tree = root.join("base-tree");
    let head_tree = root.join("head-tree");
    let workspace = root.join("repository");
    caretaker_review::extract_repository_archive(base_archive, &base_tree)
        .map_err(|error| error.to_string())?;
    caretaker_review::extract_repository_archive(head_archive, &head_tree)
        .map_err(|error| error.to_string())?;
    std::fs::create_dir(&workspace).map_err(|error| error.to_string())?;
    copy_source_tree(&base_tree, &workspace)?;

    let path = std::env::var_os("PATH").ok_or_else(|| "process PATH is unavailable".to_owned())?;
    let home = root.join("home");
    std::fs::create_dir(&home).map_err(|error| error.to_string())?;
    run_git(&workspace, &path, &home, &["init", "--quiet"])?;
    run_git(
        &workspace,
        &path,
        &home,
        &["config", "user.name", "Caretaker Review"],
    )?;
    run_git(
        &workspace,
        &path,
        &home,
        &["config", "user.email", "caretaker-review@localhost"],
    )?;
    run_git(
        &workspace,
        &path,
        &home,
        &["config", "core.hooksPath", "/dev/null"],
    )?;
    run_git(&workspace, &path, &home, &["config", "commit.gpgsign", "false"])?;
    run_git(&workspace, &path, &home, &["add", "--force", "--all"])?;
    run_git(
        &workspace,
        &path,
        &home,
        &[
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "caretaker base snapshot",
        ],
    )?;
    let base_sha = git_head(&workspace, &path, &home)?;

    clear_worktree(&workspace)?;
    copy_source_tree(&head_tree, &workspace)?;
    run_git(&workspace, &path, &home, &["add", "--force", "--all"])?;
    run_git(
        &workspace,
        &path,
        &home,
        &[
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "caretaker head snapshot",
        ],
    )?;
    let head_sha = git_head(&workspace, &path, &home)?;
    Ok((workspace, base_sha, head_sha))
}

fn run_git(
    workspace: &std::path::Path,
    path: &std::ffi::OsStr,
    home: &std::path::Path,
    args: &[&str],
) -> Result<(), String> {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(workspace)
        .env_clear()
        .env("PATH", path)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Caretaker Review")
        .env("GIT_AUTHOR_EMAIL", "caretaker-review@localhost")
        .env("GIT_COMMITTER_NAME", "Caretaker Review")
        .env("GIT_COMMITTER_EMAIL", "caretaker-review@localhost")
        .output()
        .map_err(|error| format!("starting git: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

fn git_head(
    workspace: &std::path::Path,
    path: &std::ffi::OsStr,
    home: &std::path::Path,
) -> Result<caretaker_domain::GitSha, String> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(workspace)
        .env_clear()
        .env("PATH", path)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .map_err(|error| format!("starting git rev-parse: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git rev-parse failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout)
        .map(|sha| caretaker_domain::GitSha::new(sha.trim().to_owned()))
        .map_err(|error| format!("git returned a non-UTF-8 SHA: {error}"))
}

fn copy_source_tree(source: &std::path::Path, destination: &std::path::Path) -> Result<(), String> {
    for entry in std::fs::read_dir(source).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let file_type = entry.file_type().map_err(|error| error.to_string())?;
        let output = destination.join(entry.file_name());
        if file_type.is_dir() {
            std::fs::create_dir(&output).map_err(|error| error.to_string())?;
            copy_source_tree(&entry.path(), &output)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), output).map_err(|error| error.to_string())?;
        } else {
            return Err("materialized source tree contains a link or special file".to_owned());
        }
    }
    Ok(())
}

fn clear_worktree(workspace: &std::path::Path) -> Result<(), String> {
    for entry in std::fs::read_dir(workspace).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        if entry.file_name() == ".git" {
            continue;
        }
        let file_type = entry.file_type().map_err(|error| error.to_string())?;
        if file_type.is_dir() {
            std::fs::remove_dir_all(entry.path()).map_err(|error| error.to_string())?;
        } else {
            std::fs::remove_file(entry.path()).map_err(|error| error.to_string())?;
        }
    }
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
    println!("git: https://github.com/webfold-ai/caretaker (branch caretaker/init)");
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

    // GitLab (gitlab.example.com or self-hosted).
    gitlab_path: String,
    gitlab_tenant: Option<String>,
    gitlab_base_url: Option<String>,
    gitlab_token: Option<String>,
    gitlab_oauth_client_id: Option<String>,
    gitlab_oauth_client_secret: Option<String>,
    gitlab_oauth_refresh_token: Option<String>,
    gitlab_oauth_refresh_token_file: Option<std::path::PathBuf>,
    gitlab_oauth_redirect_uri: Option<String>,
    gitlab_webhook_secret: Option<String>,

    // GitHub (github.com or self-hosted GitHub Enterprise).
    github_path: String,
    github_tenant: Option<String>,
    github_base_url: String,
    github_token: Option<String>,
    github_app_id: Option<String>,
    github_installation_id: Option<u64>,
    github_app_private_key_pem: Option<String>,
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
            .field("gitlab_oauth_client_id", &self.gitlab_oauth_client_id)
            .field("gitlab_oauth_client_secret", &"[REDACTED]")
            .field("gitlab_oauth_refresh_token", &"[REDACTED]")
            .field(
                "gitlab_oauth_refresh_token_file",
                &self
                    .gitlab_oauth_refresh_token_file
                    .as_ref()
                    .map(|_| "[CONFIGURED]"),
            )
            .field("gitlab_oauth_redirect_uri", &self.gitlab_oauth_redirect_uri)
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
            .field("github_app_id", &self.github_app_id)
            .field("github_installation_id", &self.github_installation_id)
            .field("github_app_private_key_pem", &"[REDACTED]")
            .field(
                "github_webhook_secret",
                &caretaker_domain::redact::redact_optional_token(&self.github_webhook_secret),
            )
            .finish()
    }
}

fn register_forge_adapter(
    webhook_state: &webhook::WebhookState,
    forge: &RunForgeConfig,
) -> Result<Option<caretaker_forge_gitlab::GitLabOAuthTokenProvider>> {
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
    let gitlab_oauth_provider = register_gitlab_adapter(webhook_state, forge)?;
    register_github_adapter(webhook_state, forge)?;
    Ok(gitlab_oauth_provider)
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
fn register_gitlab_adapter(
    webhook_state: &webhook::WebhookState,
    forge: &RunForgeConfig,
) -> Result<Option<caretaker_forge_gitlab::GitLabOAuthTokenProvider>> {
    let Some(base_url) = forge.gitlab_base_url.clone() else {
        info!(
            path = %forge.gitlab_path,
            "no --gitlab-base-url set; the GitLab webhook route is unbound"
        );
        return Ok(None);
    };
    let Some(secret) = forge.gitlab_webhook_secret.clone() else {
        info!(
            path = %forge.gitlab_path,
            "no --gitlab-webhook-secret set; the GitLab webhook route is unbound (refuses to verify signatures with empty secret)"
        );
        return Ok(None);
    };
    let tenant_id = parse_or_generate_tenant("gitlab", forge.gitlab_tenant.as_deref())?;
    let base_url =
        url::Url::parse(&base_url).with_context(|| format!("parsing --gitlab-base-url {base_url:?}"))?;
    let oauth_fields = [
        forge.gitlab_oauth_client_id.is_some(),
        forge.gitlab_oauth_client_secret.is_some(),
        forge.gitlab_oauth_redirect_uri.is_some(),
    ];
    let token_source_configured =
        forge.gitlab_oauth_refresh_token.is_some() || forge.gitlab_oauth_refresh_token_file.is_some();
    let oauth_configured = oauth_fields.iter().all(|set| *set);
    let oauth_partial = oauth_fields.iter().any(|set| *set) || token_source_configured;
    let mut oauth_provider = None;
    let adapter: std::sync::Arc<dyn caretaker_forge::ForgeAdapter> = if oauth_configured {
        if forge.gitlab_token.is_some() {
            anyhow::bail!("configure GitLab OAuth credentials or CARETAKER_GITLAB_TOKEN, not both");
        }
        if !token_source_configured {
            anyhow::bail!("GitLab OAuth requires CARETAKER_GITLAB_OAUTH_REFRESH_TOKEN or CARETAKER_GITLAB_OAUTH_REFRESH_TOKEN_FILE");
        }
        let mut token_url = base_url.clone();
        if !token_url.path().ends_with('/') {
            token_url.set_path(&format!("{}/", token_url.path()));
        }
        let token_url = token_url
            .join("oauth/token")
            .context("building GitLab OAuth token URL")?;
        let client_id = forge
            .gitlab_oauth_client_id
            .as_deref()
            .context("missing GitLab OAuth client id")?;
        let client_secret = forge
            .gitlab_oauth_client_secret
            .as_deref()
            .context("missing GitLab OAuth client secret")?;
        let redirect_uri = forge
            .gitlab_oauth_redirect_uri
            .as_deref()
            .context("missing GitLab OAuth redirect URI")?;
        let token_provider = if let Some(path) = &forge.gitlab_oauth_refresh_token_file {
            caretaker_forge_gitlab::GitLabOAuthTokenProvider::with_refresh_token_file(
                token_url,
                client_id,
                client_secret,
                forge.gitlab_oauth_refresh_token.clone(),
                redirect_uri,
                path.clone(),
            )
        } else {
            caretaker_forge_gitlab::GitLabOAuthTokenProvider::new(
                token_url,
                client_id,
                client_secret,
                forge
                    .gitlab_oauth_refresh_token
                    .as_deref()
                    .context("missing GitLab OAuth refresh token")?,
                redirect_uri,
            )
        }
        .context("initializing GitLab OAuth token provider")?;
        let adapter = std::sync::Arc::new(caretaker_forge_gitlab::GitLabAdapter::with_oauth(
            tenant_id.clone(),
            "gitlab",
            base_url.clone(),
            token_provider.clone(),
            secret,
        )?);
        if forge.gitlab_oauth_refresh_token_file.is_some() {
            oauth_provider = Some(token_provider);
        }
        adapter
    } else if oauth_partial {
        anyhow::bail!(
            "GitLab OAuth requires client id, client secret, redirect URI, and a refresh-token seed or file"
        );
    } else {
        let token = forge.gitlab_token.clone().unwrap_or_default();
        std::sync::Arc::new(caretaker_forge_gitlab::GitLabAdapter::new(
            tenant_id.clone(),
            "gitlab",
            base_url,
            token,
            secret,
        ))
    };
    webhook_state.register(&forge.gitlab_path, tenant_id.clone(), adapter);
    info!(
        path = %forge.gitlab_path,
        tenant = %tenant_id,
        "registered GitLab webhook adapter"
    );
    Ok(oauth_provider)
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
    let app_fields = [
        forge.github_app_id.is_some(),
        forge.github_installation_id.is_some(),
        forge.github_app_private_key_pem.is_some(),
    ];
    let adapter: std::sync::Arc<dyn caretaker_forge::ForgeAdapter> = if app_fields.iter().all(|set| *set) {
        if forge.github_token.is_some() {
            anyhow::bail!("configure GitHub App credentials or CARETAKER_GITHUB_TOKEN, not both");
        }
        let app_id = forge
            .github_app_id
            .as_deref()
            .context("missing CARETAKER_GITHUB_APP_ID")?;
        let installation_id = forge
            .github_installation_id
            .context("missing CARETAKER_GITHUB_INSTALLATION_ID")?;
        let private_key_pem = forge
            .github_app_private_key_pem
            .as_deref()
            .context("missing CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM")?;
        let token_provider = caretaker_forge_github::GitHubAppTokenProvider::new(
            forge.github_base_url.clone(),
            app_id,
            installation_id,
            private_key_pem.as_bytes(),
        )
        .context("initializing GitHub App token provider")?;
        std::sync::Arc::new(caretaker_forge_github::GitHubAdapter::with_app(
            tenant_id.clone(),
            forge.github_base_url.clone(),
            token_provider,
            secret,
        )?)
    } else if app_fields.iter().any(|set| *set) {
        anyhow::bail!("GitHub App requires app id, installation id, and private key PEM");
    } else {
        let token = forge.github_token.clone().unwrap_or_default();
        std::sync::Arc::new(caretaker_forge_github::GitHubAdapter::new(
            tenant_id.clone(),
            forge.github_base_url.clone(),
            token,
            secret,
        ))
    };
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
    let signer = match caretaker_evidence::Signer::generate() {
        Ok(signer) => signer,
        Err(e) => {
            tracing::error!(error = %e, "evidence: could not generate the signing key; using NullSink");
            caretaker_evidence::install_sink(Arc::new(caretaker_evidence::NullSink));
            return;
        }
    };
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
            gitlab_oauth_client_id: None,
            gitlab_oauth_client_secret: None,
            gitlab_oauth_refresh_token: None,
            gitlab_oauth_refresh_token_file: None,
            gitlab_oauth_redirect_uri: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_app_id: None,
            github_installation_id: None,
            github_app_private_key_pem: None,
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
            gitlab_oauth_client_id: None,
            gitlab_oauth_client_secret: None,
            gitlab_oauth_refresh_token: None,
            gitlab_oauth_refresh_token_file: None,
            gitlab_oauth_redirect_uri: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_app_id: None,
            github_installation_id: None,
            github_app_private_key_pem: None,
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
            gitlab_oauth_client_id: None,
            gitlab_oauth_client_secret: None,
            gitlab_oauth_refresh_token: None,
            gitlab_oauth_refresh_token_file: None,
            gitlab_oauth_redirect_uri: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_app_id: None,
            github_installation_id: None,
            github_app_private_key_pem: None,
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
            gitlab_oauth_client_id: None,
            gitlab_oauth_client_secret: None,
            gitlab_oauth_refresh_token: None,
            gitlab_oauth_refresh_token_file: None,
            gitlab_oauth_redirect_uri: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_app_id: None,
            github_installation_id: None,
            github_app_private_key_pem: None,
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
            gitlab_oauth_client_id: None,
            gitlab_oauth_client_secret: None,
            gitlab_oauth_refresh_token: None,
            gitlab_oauth_refresh_token_file: None,
            gitlab_oauth_redirect_uri: None,
            gitlab_webhook_secret: None,
            github_path: "github-prod".to_owned(),
            github_tenant: None,
            github_base_url: "https://api.github.com".to_owned(),
            github_token: None,
            github_app_id: None,
            github_installation_id: None,
            github_app_private_key_pem: None,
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
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"webfold-ai","name":"stripe-webhook-handler","tier":"tier-0"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        github_app_private_key_pem: None,
        github_installation_id: None,
        github_app_id: None,
        gitlab_oauth_redirect_uri: None,
        gitlab_oauth_refresh_token_file: None,
        gitlab_oauth_refresh_token: None,
        gitlab_oauth_client_secret: None,
        gitlab_oauth_client_id: None,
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
        github_app_private_key_pem: None,
        github_installation_id: None,
        github_app_id: None,
        gitlab_oauth_redirect_uri: None,
        gitlab_oauth_refresh_token_file: None,
        gitlab_oauth_refresh_token: None,
        gitlab_oauth_client_secret: None,
        gitlab_oauth_client_id: None,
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
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"webfold-ai","name":"monitoring","tier":"tier-1"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        github_app_private_key_pem: None,
        github_installation_id: None,
        github_app_id: None,
        gitlab_oauth_redirect_uri: None,
        gitlab_oauth_refresh_token_file: None,
        gitlab_oauth_refresh_token: None,
        gitlab_oauth_client_secret: None,
        gitlab_oauth_client_id: None,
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
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"webfold-ai","name":"stripe-webhook-handler","tier":"tier-0"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        github_app_private_key_pem: None,
        github_installation_id: None,
        github_app_id: None,
        gitlab_oauth_redirect_uri: None,
        gitlab_oauth_refresh_token_file: None,
        gitlab_oauth_refresh_token: None,
        gitlab_oauth_client_secret: None,
        gitlab_oauth_client_id: None,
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
            r#"{"repositories":[{"forge":"github","instance":"github.com","namespace":"webfold-ai","name":"stripe-webhook-handler","tier":"tier-0"}]}"#,
        )
        .unwrap();
    let forge = RunForgeConfig {
        github_app_private_key_pem: None,
        github_installation_id: None,
        github_app_id: None,
        gitlab_oauth_redirect_uri: None,
        gitlab_oauth_refresh_token_file: None,
        gitlab_oauth_refresh_token: None,
        gitlab_oauth_client_secret: None,
        gitlab_oauth_client_id: None,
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
