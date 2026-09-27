use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use caretaker_review::{ReviewRequest, ReviewWorkspaceResolver, SyndesiReviewEngine};
use clap::Parser;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[derive(Debug, Parser)]
#[command(name = "caretaker-reviewd", about = "Isolated caretaker review worker")]
struct Args {
    #[arg(long, env = "CARETAKER_REVIEW_WORKER_BIND", default_value = "127.0.0.1:7879")]
    bind: String,
    #[arg(long, env = "CARETAKER_REVIEW_WORKSPACE_ROOT")]
    workspace_root: PathBuf,
    #[arg(long, env = "CARETAKER_SYNDESI_EXECUTABLE")]
    syndesi_executable: PathBuf,
    #[arg(long, env = "CARETAKER_REVIEW_WORKER_TOKEN", hide_env_values = true)]
    token: String,
}

#[derive(Clone)]
struct AppState {
    engine: SyndesiReviewEngine,
    workspaces: ReviewWorkspaceResolver,
    token: Arc<[u8]>,
    permits: Arc<tokio::sync::Semaphore>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_ansi(false),
        )
        .try_init()?;
    let args = Args::parse();
    anyhow::ensure!(
        !args.token.trim().is_empty(),
        "review worker token must not be empty"
    );
    let state = AppState {
        engine: SyndesiReviewEngine::new(args.syndesi_executable, Duration::from_secs(300))?,
        workspaces: ReviewWorkspaceResolver::new(args.workspace_root)?,
        token: Arc::from(args.token.into_bytes()),
        permits: Arc::new(tokio::sync::Semaphore::new(2)),
    };
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/reviews", post(review))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state);
    let listener = TcpListener::bind(&args.bind).await?;
    info!(bind = %args.bind, "caretaker review worker listening");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn review(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut request): Json<ReviewRequest>,
) -> Result<Json<caretaker_domain::ReviewRun>, StatusCode> {
    if !authorized(&headers, &state.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let _permit = state
        .permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    request.workspace = state
        .workspaces
        .ensure_in_root(&request.workspace)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    match state.engine.review(request).await {
        Ok(run) => Ok(Json(run)),
        Err(error) => {
            error!(%error, "review worker execution failed");
            Err(StatusCode::UNPROCESSABLE_ENTITY)
        }
    }
}

fn authorized(headers: &HeaderMap, expected: &[u8]) -> bool {
    let Some(value) = headers.get(AUTHORIZATION).and_then(|value| value.to_str().ok()) else {
        return false;
    };
    let Some(supplied) = value.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(supplied.as_bytes(), expected)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter().zip(right).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}
