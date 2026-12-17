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

/// A freshly minted installation token and the instant GitHub says it dies.
///
/// The token is a credential: its `Debug` is redacted, and callers move it
/// straight to its consumer (the in-memory provider cache or a 0400 slot).
#[derive(Clone)]
pub struct MintedToken {
    value: String,
    expires_at: DateTime<Utc>,
}

impl MintedToken {
    /// Build a token value with an expiry. Production code gets these from
    /// GitHub; the constructor exists so the slot layer can be tested
    /// without a network.
    pub fn new(value: impl Into<String>, expires_at: DateTime<Utc>) -> Self {
        Self {
            value: value.into(),
            expires_at,
        }
    }

    /// The token value. Never log this.
    pub fn expose(&self) -> &str {
        &self.value
    }

    /// When GitHub says the token expires.
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Seconds left at `now`; negative once expired.
    pub fn remaining_secs(&self, now: DateTime<Utc>) -> i64 {
        (self.expires_at - now).num_seconds()
    }
}

impl std::fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedToken")
            .field("value", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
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
        Ok(self.mint().await?.value)
    }

    /// Return a cached installation token or mint a replacement, with its
    /// expiry. This is the seam a managed token slot writes from.
    #[instrument(skip_all, err)]
    pub async fn mint(&self) -> Result<MintedToken, ForgeError> {
        let mut cached = self.inner.cached.lock().await;
        let refresh_before = Utc::now() + Duration::minutes(5);
        if let Some(token) = cached.as_ref() {
            if token.expires_at > refresh_before {
                return Ok(MintedToken {
                    value: token.value.clone(),
                    expires_at: token.expires_at,
                });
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
        Ok(MintedToken {
            value: token.token,
            expires_at: token.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A throwaway RSA key generated at test time. No real App key is ever
    /// checked in or read.
    fn test_key_pem() -> &'static [u8] {
        static KEY: OnceLock<Vec<u8>> = OnceLock::new();
        KEY.get_or_init(|| {
            use rsa::pkcs1::EncodeRsaPrivateKey;
            let mut rng = rand08::thread_rng();
            let key = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("generate test key");
            key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
                .expect("encode test key")
                .as_bytes()
                .to_vec()
        })
    }

    /// One-request fake of GitHub's installation-token endpoint.
    async fn fixture_github(status: u16, body: String) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fixture");
        let addr = listener.local_addr().expect("fixture addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.expect("read request");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..read]);
            }
            let request = String::from_utf8_lossy(&request);
            assert!(
                request.starts_with("POST /app/installations/42/access_tokens"),
                "unexpected request line: {request}"
            );
            let auth = request
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("authorization:"))
                .expect("authorization header");
            let jwt = auth
                .split_once(' ')
                .map(|(_, value)| value.trim())
                .expect("bearer value");
            assert_eq!(
                jwt.split('.').count(),
                3,
                "the App credential must be a signed JWT"
            );
            let response = format!(
                "HTTP/1.1 {status} Fixture\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn mints_an_installation_token_against_a_fixture_github() {
        let base = fixture_github(
            201,
            r#"{"token":"ghs_fixture_token","expires_at":"2099-01-01T00:00:00Z"}"#.to_owned(),
        )
        .await;
        let provider = GitHubAppTokenProvider::new(base, "1234", 42, test_key_pem()).expect("provider");
        let token = provider.mint().await.expect("mint");
        assert_eq!(token.expose(), "ghs_fixture_token");
        assert!(token.expires_at() > Utc::now());
        assert!(token.remaining_secs(Utc::now()) > 0);
    }

    #[tokio::test]
    async fn a_revoked_installation_is_a_provider_error() {
        let base = fixture_github(
            404,
            r#"{"message":"Not Found","documentation_url":"https://docs.github.com"}"#.to_owned(),
        )
        .await;
        let provider = GitHubAppTokenProvider::new(base, "1234", 42, test_key_pem()).expect("provider");
        let error = provider.mint().await.expect_err("revoked installation");
        assert!(matches!(error, ForgeError::Provider { status: 404, .. }));
    }

    #[tokio::test]
    async fn a_near_expiry_token_from_github_is_refused() {
        let expires_at = (Utc::now() + Duration::minutes(1)).to_rfc3339();
        let body = format!(r#"{{"token":"ghs_fixture_token","expires_at":"{expires_at}"}}"#);
        let base = fixture_github(201, body).await;
        let provider = GitHubAppTokenProvider::new(base, "1234", 42, test_key_pem()).expect("provider");
        let error = provider.mint().await.expect_err("near expiry");
        assert!(matches!(error, ForgeError::MalformedBody(_)));
    }

    #[test]
    fn debug_of_a_minted_token_is_redacted() {
        let token = MintedToken::new("ghs_super_secret_value", Utc::now() + Duration::minutes(60));
        let printed = format!("{token:?}");
        assert!(printed.contains("[REDACTED]"));
        assert!(!printed.contains("ghs_super_secret_value"));
    }
}
