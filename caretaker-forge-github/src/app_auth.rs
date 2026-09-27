//! GitHub App installation-token exchange.
//!
//! The provider signs short-lived App JWTs and exchanges them for
//! installation-scoped access tokens. It keeps only the current token in
//! memory and refreshes it five minutes before expiry.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::instrument;

use caretaker_forge::ForgeError;

#[derive(Clone)]
pub struct GitHubAppTokenProvider {
    inner: Arc<Inner>,
}

struct Inner {
    base_url: String,
    app_id: String,
    installation_id: u64,
    signing_key: EncodingKey,
    http: Client,
    cached: Mutex<Option<CachedToken>>,
}

struct CachedToken {
    value: String,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct AppClaims<'a> {
    iat: i64,
    exp: i64,
    iss: &'a str,
}

#[derive(Deserialize)]
struct InstallationTokenResponse {
    token: String,
    expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for GitHubAppTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubAppTokenProvider")
            .field("base_url", &self.inner.base_url)
            .field("app_id", &self.inner.app_id)
            .field("installation_id", &self.inner.installation_id)
            .field("signing_key", &"[REDACTED]")
            .field("cached_token", &"[REDACTED]")
            .finish()
    }
}

impl GitHubAppTokenProvider {
    /// Create a provider from a GitHub App's numeric id, installation id,
    /// and PEM private key. The key is retained only in process memory.
    #[instrument(skip_all, err)]
    pub fn new(
        base_url: impl Into<String>,
        app_id: impl Into<String>,
        installation_id: u64,
        private_key_pem: &[u8],
    ) -> Result<Self, ForgeError> {
        let signing_key = EncodingKey::from_rsa_pem(private_key_pem)
            .map_err(|error| ForgeError::Other(format!("invalid GitHub App RSA key: {error}")))?;
        let http = Client::builder()
            .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            inner: Arc::new(Inner {
                base_url: base_url.into().trim_end_matches('/').to_owned(),
                app_id: app_id.into(),
                installation_id,
                signing_key,
                http,
                cached: Mutex::new(None),
            }),
        })
    }

    /// Return a cached installation token or mint a replacement.
    #[instrument(skip_all, err)]
    pub async fn access_token(&self) -> Result<String, ForgeError> {
        let mut cached = self.inner.cached.lock().await;
        let refresh_before = Utc::now() + Duration::minutes(5);
        if let Some(token) = cached.as_ref() {
            if token.expires_at > refresh_before {
                return Ok(token.value.clone());
            }
        }

        let now = Utc::now();
        let claims = AppClaims {
            iat: now.timestamp() - 60,
            exp: now.timestamp() + 9 * 60,
            iss: &self.inner.app_id,
        };
        let jwt = encode(&Header::new(Algorithm::RS256), &claims, &self.inner.signing_key)
            .map_err(|error| ForgeError::Other(format!("sign GitHub App JWT: {error}")))?;
        let url = format!(
            "{}/app/installations/{}/access_tokens",
            self.inner.base_url, self.inner.installation_id
        );
        let response = self
            .inner
            .http
            .post(url)
            .bearer_auth(jwt)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response
                .text()
                .await
                .map_err(|error| ForgeError::MalformedBody(error.to_string()))?;
            return Err(ForgeError::Provider { status, body });
        }
        let token: InstallationTokenResponse = response
            .json()
            .await
            .map_err(|error| ForgeError::MalformedBody(error.to_string()))?;
        if token.token.is_empty() || token.expires_at <= refresh_before {
            return Err(ForgeError::MalformedBody(
                "GitHub returned an empty or near-expiry installation token".to_owned(),
            ));
        }
        *cached = Some(CachedToken {
            value: token.token.clone(),
            expires_at: token.expires_at,
        });
        Ok(token.token)
    }
}
