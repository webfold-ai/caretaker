//! GitLab OAuth authorization-code and refresh-token support.
//!
//! Refresh tokens rotate on use. This provider retains the replacement only
//! in memory unless a protected refresh-token file is configured.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use reqwest::Client;
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::instrument;

use caretaker_forge::ForgeError;

#[derive(Clone)]
pub struct GitLabOAuthTokenProvider {
    inner: Arc<Inner>,
}

struct Inner {
    token_url: url::Url,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    http: Client,
    refresh_token_file: Option<PathBuf>,
    state: Mutex<TokenState>,
}

struct TokenState {
    access_token: String,
    refresh_token: Option<String>,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
}

impl std::fmt::Debug for GitLabOAuthTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitLabOAuthTokenProvider")
            .field("token_url", &self.inner.token_url)
            .field("client_id", &self.inner.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.inner.redirect_uri)
            .field("tokens", &"[REDACTED]")
            .finish()
    }
}

impl GitLabOAuthTokenProvider {
    /// Construct from an OAuth grant previously authorized with GitLab.
    /// The access token is refreshed immediately because the initial token's
    /// expiry is unknown; GitLab rotates and invalidates the supplied refresh
    /// token on successful exchange.
    #[instrument(skip_all, err)]
    pub fn new(
        token_url: url::Url,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        refresh_token: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, ForgeError> {
        let refresh_token = refresh_token.into();
        Self::build(
            token_url,
            client_id.into(),
            client_secret.into(),
            Some(refresh_token),
            redirect_uri.into(),
            None,
        )
    }

    /// Construct a rotating-token provider whose replacement refresh tokens
    /// are atomically written to an operator-managed secret file. If the file
    /// already exists it is authoritative; the optional seed token is used
    /// only for first-time initialization.
    #[instrument(skip_all, err)]
    pub fn with_refresh_token_file(
        token_url: url::Url,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        seed_refresh_token: Option<String>,
        redirect_uri: impl Into<String>,
        token_file: impl Into<PathBuf>,
    ) -> Result<Self, ForgeError> {
        let token_file = token_file.into();
        let stored_token = match read_refresh_token(&token_file) {
            Ok(token) => Some(token),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => seed_refresh_token,
            Err(error) => {
                return Err(ForgeError::Other(format!(
                    "read GitLab refresh-token file: {error}"
                )))
            }
        };
        Self::build(
            token_url,
            client_id.into(),
            client_secret.into(),
            stored_token,
            redirect_uri.into(),
            Some(token_file),
        )
    }

    /// Complete GitLab's authorization-code grant using a one-time PKCE
    /// verifier. This method requires a protected persistence target so the
    /// initial rotating refresh token is not lost when the daemon restarts.
    #[instrument(skip_all, err)]
    pub async fn exchange_authorization_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<(), ForgeError> {
        if code.is_empty() || code_verifier.is_empty() {
            return Err(ForgeError::Other(
                "GitLab OAuth callback is missing code or verifier".to_owned(),
            ));
        }
        let Some(path) = self.inner.refresh_token_file.as_ref() else {
            return Err(ForgeError::Other(
                "OAuth callback requires CARETAKER_GITLAB_OAUTH_REFRESH_TOKEN_FILE".to_owned(),
            ));
        };
        let mut state = self.inner.state.lock().await;
        let response = self
            .inner
            .http
            .post(self.inner.token_url.clone())
            .form(&[
                ("client_id", self.inner.client_id.as_str()),
                ("client_secret", self.inner.client_secret.as_str()),
                ("code", code),
                ("grant_type", "authorization_code"),
                ("redirect_uri", self.inner.redirect_uri.as_str()),
                ("code_verifier", code_verifier),
            ])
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
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|error| ForgeError::MalformedBody(error.to_string()))?;
        if token.access_token.is_empty() || token.refresh_token.is_empty() || token.expires_in <= 0 {
            return Err(ForgeError::MalformedBody(
                "GitLab returned an empty or invalid OAuth token response".to_owned(),
            ));
        }
        write_refresh_token(path, &token.refresh_token)
            .await
            .map_err(|error| ForgeError::Other(format!("persist GitLab refresh token: {error}")))?;
        state.expires_at = Utc::now() + Duration::seconds(token.expires_in);
        state.access_token = token.access_token;
        state.refresh_token = Some(token.refresh_token);
        Ok(())
    }

    fn build(
        token_url: url::Url,
        client_id: String,
        client_secret: String,
        refresh_token: Option<String>,
        redirect_uri: String,
        refresh_token_file: Option<PathBuf>,
    ) -> Result<Self, ForgeError> {
        if client_id.is_empty()
            || client_secret.is_empty()
            || refresh_token.as_ref().is_some_and(String::is_empty)
            || redirect_uri.is_empty()
        {
            return Err(ForgeError::Other(
                "GitLab OAuth client id, client secret, and redirect URI are required".to_owned(),
            ));
        }
        let http = Client::builder()
            .user_agent(concat!("caretaker/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            inner: Arc::new(Inner {
                token_url,
                client_id,
                client_secret,
                redirect_uri,
                http,
                refresh_token_file,
                state: Mutex::new(TokenState {
                    access_token: String::new(),
                    refresh_token,
                    expires_at: DateTime::<Utc>::MIN_UTC,
                }),
            }),
        })
    }

    /// Return a valid OAuth access token, rotating the refresh token as needed.
    #[instrument(skip_all, err)]
    pub async fn access_token(&self) -> Result<String, ForgeError> {
        let mut state = self.inner.state.lock().await;
        if !state.access_token.is_empty() && state.expires_at > Utc::now() + Duration::minutes(5) {
            return Ok(state.access_token.clone());
        }
        let refresh_token = state.refresh_token.as_deref().ok_or_else(|| {
            ForgeError::Other("GitLab OAuth is not authorized; complete the OAuth consent flow".to_owned())
        })?;
        let response = self
            .inner
            .http
            .post(self.inner.token_url.clone())
            .form(&[
                ("client_id", self.inner.client_id.as_str()),
                ("client_secret", self.inner.client_secret.as_str()),
                ("refresh_token", refresh_token),
                ("grant_type", "refresh_token"),
                ("redirect_uri", self.inner.redirect_uri.as_str()),
            ])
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
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|error| ForgeError::MalformedBody(error.to_string()))?;
        if token.access_token.is_empty() || token.refresh_token.is_empty() || token.expires_in <= 0 {
            return Err(ForgeError::MalformedBody(
                "GitLab returned an empty or invalid OAuth token response".to_owned(),
            ));
        }
        if let Some(path) = &self.inner.refresh_token_file {
            write_refresh_token(path, &token.refresh_token)
                .await
                .map_err(|error| {
                    ForgeError::Other(format!("persist rotated GitLab refresh token: {error}"))
                })?;
        }
        state.expires_at = Utc::now() + Duration::seconds(token.expires_in);
        state.access_token = token.access_token;
        state.refresh_token = Some(token.refresh_token);
        Ok(state.access_token.clone())
    }
}

fn read_refresh_token(path: &Path) -> Result<String, std::io::Error> {
    let metadata = std::fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refresh-token file must not be accessible by group or other users",
            ));
        }
    }
    let token = std::fs::read_to_string(path)?;
    let token = token.trim().to_owned();
    if token.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "refresh-token file is empty",
        ));
    }
    Ok(token)
}

async fn write_refresh_token(path: &Path, token: &str) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncWriteExt;

    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refresh-token file has no parent directory",
        )
    })?;
    tokio::fs::create_dir_all(parent).await?;
    let suffix = format!(
        "{}.{}.tmp",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    );
    let temp_path = path.with_extension(suffix);
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temp_path).await?;
    let write_result = async {
        file.write_all(token.as_bytes()).await?;
        file.write_all(b"\n").await?;
        file.sync_all().await
    }
    .await;
    if let Err(error) = write_result {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(error);
    }
    tokio::fs::rename(&temp_path, path).await?;
    #[cfg(unix)]
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
    tokio::fs::File::open(parent).await?.sync_all().await?;
    Ok(())
}
