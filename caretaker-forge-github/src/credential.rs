//! The GitHub App credential, bound to the environment caretakerd already
//! reads.
//!
//! The three values are the platform's credential store for this App:
//! `CARETAKER_GITHUB_APP_ID`, `CARETAKER_GITHUB_INSTALLATION_ID` and
//! `CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM` (plus an optional
//! `CARETAKER_GITHUB_BASE_URL`). They are never command-line arguments, never
//! read from a file here, and never logged: the private key's `Debug` is
//! redacted and its memory is overwritten on drop.

use std::fmt;

use thiserror::Error;

use crate::app_auth::GitHubAppTokenProvider;
use caretaker_forge::ForgeError;

/// A credential input is missing, malformed, or ambiguous.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CredentialError {
    #[error("missing required credential environment variable: {0}")]
    Missing(&'static str),
    #[error("CARETAKER_GITHUB_INSTALLATION_ID is not a valid unsigned integer")]
    InvalidInstallationId,
    #[error("CARETAKER_GITHUB_TOKEN is set together with GitHub App credentials; configure one, not both")]
    AmbiguousCredential,
    #[error(
        "CARETAKER_GITHUB_TOKEN is set but this command mints from a GitHub App; unset it and set CARETAKER_GITHUB_APP_ID, CARETAKER_GITHUB_INSTALLATION_ID and CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM"
    )]
    StaticTokenOnly,
}

/// The App's RSA private key. Held as bytes, redacted in `Debug`, and wiped
/// on drop.
pub struct AppPrivateKey(Vec<u8>);

impl AppPrivateKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AppPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for AppPrivateKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// The org GitHub App credential, resolved from the process environment.
pub struct GitHubAppCredential {
    app_id: String,
    installation_id: u64,
    private_key: AppPrivateKey,
    base_url: String,
}

impl fmt::Debug for GitHubAppCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubAppCredential")
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .field("private_key", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl GitHubAppCredential {
    /// Read the credential from this process's environment.
    pub fn from_env() -> Result<Self, CredentialError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Read the credential through `lookup`, for tests and embedding.
    pub fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Result<Self, CredentialError> {
        let static_token = non_empty(lookup("CARETAKER_GITHUB_TOKEN"));
        let app_id = non_empty(lookup("CARETAKER_GITHUB_APP_ID"));
        let installation_id = non_empty(lookup("CARETAKER_GITHUB_INSTALLATION_ID"));
        let private_key = non_empty(lookup("CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM"));

        let any_app_field = app_id.is_some() || installation_id.is_some() || private_key.is_some();
        if static_token.is_some() && any_app_field {
            return Err(CredentialError::AmbiguousCredential);
        }
        if static_token.is_some() {
            return Err(CredentialError::StaticTokenOnly);
        }

        let app_id = app_id.ok_or(CredentialError::Missing("CARETAKER_GITHUB_APP_ID"))?;
        let installation_id = installation_id
            .ok_or(CredentialError::Missing("CARETAKER_GITHUB_INSTALLATION_ID"))?
            .parse::<u64>()
            .map_err(|_| CredentialError::InvalidInstallationId)?;
        let private_key =
            private_key.ok_or(CredentialError::Missing("CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM"))?;
        let base_url = non_empty(lookup("CARETAKER_GITHUB_BASE_URL"))
            .unwrap_or_else(|| "https://api.github.com".to_owned());

        Ok(Self {
            app_id,
            installation_id,
            private_key: AppPrivateKey(private_key.into_bytes()),
            base_url,
        })
    }

    /// Override the API base (the CLI's `--base-url`, GHES).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    pub fn installation_id(&self) -> u64 {
        self.installation_id
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Build the in-memory token provider for this credential.
    pub fn token_provider(&self) -> Result<GitHubAppTokenProvider, ForgeError> {
        GitHubAppTokenProvider::new(
            self.base_url.clone(),
            self.app_id.clone(),
            self.installation_id,
            self.private_key.as_bytes(),
        )
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup_from(pairs: &[(&str, &str)]) -> impl FnMut(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    const PEM: &str = "-----BEGIN RSA PRIVATE KEY-----\nfixture\n-----END RSA PRIVATE KEY-----";

    #[test]
    fn all_three_app_fields_build_a_credential() {
        let credential = GitHubAppCredential::from_lookup(lookup_from(&[
            ("CARETAKER_GITHUB_APP_ID", "1234"),
            ("CARETAKER_GITHUB_INSTALLATION_ID", "42"),
            ("CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM", PEM),
        ]))
        .expect("credential");
        assert_eq!(credential.app_id(), "1234");
        assert_eq!(credential.installation_id(), 42);
        assert_eq!(credential.base_url(), "https://api.github.com");
    }

    #[test]
    fn a_missing_field_is_named() {
        let error = GitHubAppCredential::from_lookup(lookup_from(&[
            ("CARETAKER_GITHUB_APP_ID", "1234"),
            ("CARETAKER_GITHUB_INSTALLATION_ID", "42"),
        ]))
        .expect_err("missing key");
        assert_eq!(
            error,
            CredentialError::Missing("CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM")
        );
    }

    #[test]
    fn a_non_numeric_installation_id_is_refused() {
        let error = GitHubAppCredential::from_lookup(lookup_from(&[
            ("CARETAKER_GITHUB_APP_ID", "1234"),
            ("CARETAKER_GITHUB_INSTALLATION_ID", "not-a-number"),
            ("CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM", PEM),
        ]))
        .expect_err("bad installation id");
        assert_eq!(error, CredentialError::InvalidInstallationId);
    }

    #[test]
    fn a_static_token_alone_is_refused() {
        let error =
            GitHubAppCredential::from_lookup(lookup_from(&[("CARETAKER_GITHUB_TOKEN", "ghp_fixture")]))
                .expect_err("static token");
        assert_eq!(error, CredentialError::StaticTokenOnly);
    }

    #[test]
    fn a_static_token_with_app_fields_is_ambiguous() {
        let error = GitHubAppCredential::from_lookup(lookup_from(&[
            ("CARETAKER_GITHUB_TOKEN", "ghp_fixture"),
            ("CARETAKER_GITHUB_APP_ID", "1234"),
        ]))
        .expect_err("ambiguous");
        assert_eq!(error, CredentialError::AmbiguousCredential);
    }

    #[test]
    fn debug_redacts_the_private_key() {
        let credential = GitHubAppCredential::from_lookup(lookup_from(&[
            ("CARETAKER_GITHUB_APP_ID", "1234"),
            ("CARETAKER_GITHUB_INSTALLATION_ID", "42"),
            ("CARETAKER_GITHUB_APP_PRIVATE_KEY_PEM", PEM),
        ]))
        .expect("credential");
        let printed = format!("{credential:?}");
        assert!(printed.contains("[REDACTED]"));
        assert!(!printed.contains("fixture"));
    }
}
