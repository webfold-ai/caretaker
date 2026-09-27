//! Operator initiated GitLab OAuth consent flow (state + PKCE).

use std::{collections::HashMap, sync::Arc, time::Instant};

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use caretaker_forge_gitlab::GitLabOAuthTokenProvider;

const STATE_TTL_SECS: u64 = 600;
const MAX_PENDING: usize = 256;

#[derive(Clone)]
pub(crate) struct GitLabOAuthState {
    provider: GitLabOAuthTokenProvider,
    base_url: url::Url,
    client_id: String,
    redirect_uri: String,
    path_slug: String,
    pending: Arc<Mutex<HashMap<String, Pending>>>,
}

struct Pending {
    verifier: String,
    expires: Instant,
}

#[derive(Deserialize)]
struct CallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

pub(crate) fn router(state: GitLabOAuthState) -> Router {
    Router::new()
        .route("/oauth/gitlab/:slug/authorize", get(authorize))
        .route("/oauth/gitlab/:slug/callback", get(callback))
        .with_state(state)
}

impl GitLabOAuthState {
    pub(crate) fn new(
        provider: GitLabOAuthTokenProvider,
        base_url: url::Url,
        client_id: String,
        redirect_uri: String,
        path_slug: String,
    ) -> anyhow::Result<Self> {
        if !safe_slug(&path_slug) {
            anyhow::bail!("GitLab path slug must contain only ASCII letters, digits, '-' or '_'");
        }
        let callback = url::Url::parse(&redirect_uri).context("parsing GitLab OAuth redirect URI")?;
        if callback.scheme() != "https" {
            anyhow::bail!("GitLab OAuth redirect URI must use HTTPS");
        }
        let expected_path = format!("/oauth/gitlab/{path_slug}/callback");
        if callback.path() != expected_path || callback.query().is_some() || callback.fragment().is_some() {
            anyhow::bail!("GitLab OAuth redirect URI path must be {expected_path}");
        }
        Ok(Self {
            provider,
            base_url,
            client_id,
            redirect_uri,
            path_slug,
            pending: Arc::new(Mutex::new(HashMap::new())),
        })
    }
}

async fn authorize(Path(slug): Path<String>, State(state): State<GitLabOAuthState>) -> Response {
    if slug != state.path_slug {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut random = [0_u8; 32];
    rand::rng().fill_bytes(&mut random);
    let verifier = URL_SAFE_NO_PAD.encode(random);
    rand::rng().fill_bytes(&mut random);
    let nonce = URL_SAFE_NO_PAD.encode(random);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    {
        let mut pending = state.pending.lock().await;
        pending.retain(|_, value| value.expires > Instant::now());
        if pending.len() >= MAX_PENDING {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many pending GitLab authorizations",
            )
                .into_response();
        }
        pending.insert(
            nonce.clone(),
            Pending {
                verifier,
                expires: Instant::now() + std::time::Duration::from_secs(STATE_TTL_SECS),
            },
        );
    }
    let mut url = state.base_url.clone();
    if !url.path().ends_with('/') {
        url.set_path(&format!("{}/", url.path()));
    }
    let Ok(mut url) = url.join("oauth/authorize") else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    url.query_pairs_mut()
        .append_pair("client_id", &state.client_id)
        .append_pair("redirect_uri", &state.redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("state", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "api");
    let cookie = format!(
        "caretaker_gitlab_oauth_state={nonce}; HttpOnly; Secure; SameSite=Lax; Path=/oauth/gitlab/{}/; Max-Age={STATE_TTL_SECS}",
        state.path_slug
    );
    let mut response = Redirect::to(url.as_str()).into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

async fn callback(
    Path(slug): Path<String>,
    Query(query): Query<CallbackQuery>,
    State(state): State<GitLabOAuthState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if slug != state.path_slug {
        return StatusCode::NOT_FOUND.into_response();
    }
    let clear_cookie = format!(
        "caretaker_gitlab_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/oauth/gitlab/{}/; Max-Age=0",
        state.path_slug
    );
    let fail = |status| {
        let mut response = (
            status,
            Json(serde_json::json!({"error":"GitLab authorization failed"})),
        )
            .into_response();
        if let Ok(value) = HeaderValue::from_str(&clear_cookie) {
            response.headers_mut().insert(header::SET_COOKIE, value);
        }
        response
    };
    if query.error.is_some() {
        return fail(StatusCode::UNAUTHORIZED);
    }
    let (Some(query_state), Some(code)) = (query.state, query.code) else {
        return fail(StatusCode::BAD_REQUEST);
    };
    let cookie_state = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(';')
                .filter_map(|pair| pair.trim().split_once('='))
                .find_map(|(k, v)| (k == "caretaker_gitlab_oauth_state").then_some(v.to_owned()))
        });
    if cookie_state.as_deref() != Some(query_state.as_str()) {
        return fail(StatusCode::UNAUTHORIZED);
    }
    let pending = state.pending.lock().await.remove(&query_state);
    let Some(pending) = pending.filter(|entry| entry.expires > Instant::now()) else {
        return fail(StatusCode::UNAUTHORIZED);
    };
    if state
        .provider
        .exchange_authorization_code(&code, &pending.verifier)
        .await
        .is_err()
    {
        return fail(StatusCode::BAD_GATEWAY);
    }
    let mut response = (
        StatusCode::OK,
        "GitLab authorization completed. You may close this window.",
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&clear_cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

fn safe_slug(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

use anyhow::Context;
