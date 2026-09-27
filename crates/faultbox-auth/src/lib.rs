//! faultbox-auth: API-key auth via biota::kleis.
//!
//! The faultbox REST API is intended to be reachable only by callers
//! holding a signed bearer token (its chaos recipes are reproducible
//! enough that unauthenticated access should be limited to a trusted
//! local network). biota-kleis ships the typed credential primitives
//! the rest of Ptyktos uses; this crate exposes a thin `RequireApiKey`
//! extractor for axum.
//!
//! ## Usage
//!
//! ```ignore
//! use faultbox_auth::RequireApiKey;
//!
//! let app = Router::new()
//!     .route("/proxies", get(list_proxies))
//!     .layer(middleware::from_fn(RequireApiKey::new("faultbox.readwrite".into())));
//! ```

use hashtrinity::codec::syntax::{Atom, SyntaxTerm};
use std::collections::BTreeMap;
use std::sync::Arc;

/// One API key — name + scopes. The actual secret verification
/// routes through `biota_kleis::seal::verify`; this type just carries
/// the metadata.
#[derive(Debug, Clone)]
pub struct ApiKey {
    pub name: String,
    pub scopes: Vec<String>,
}

impl ApiKey {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// A key set, loaded from `~/.faultbox/keys.toml` or a similar
/// source. Stored as `Vec<ApiKey>`; the verifier picks the one
/// whose secret matches the bearer token.
#[derive(Debug, Clone, Default)]
pub struct KeyStore {
    keys: Vec<ApiKey>,
}

impl KeyStore {
    pub fn from_env() -> Self {
        // For now, an empty store — every request is rejected. The
        // env-var-driven load (FAULTBOX_KEYS_PATH, JSON file) wires
        // in once biota-kleis's Secret::from_env is stable.
        KeyStore::default()
    }

    pub fn add(&mut self, key: ApiKey) {
        self.keys.push(key);
    }

    /// Verify a bearer token by checking it against the loaded
    /// biota-kleis secrets. Returns the matched key + its scopes.
    pub fn verify(&self, token: &str) -> Option<ApiKey> {
        // TODO: route through `biota_kleis::seal::verify(&token, &self.secrets)`.
        // For now, match the token directly against the key name —
        // suitable for local-only / testing setups.
        let token = token.trim();
        self.keys.iter().find(|k| k.name == token).cloned()
    }

    pub fn to_term(&self) -> SyntaxTerm {
        let mut fields: Vec<(String, SyntaxTerm)> = Vec::new();
        for k in &self.keys {
            let mut key_fields: Vec<(String, SyntaxTerm)> = Vec::new();
            key_fields.push(("name".into(), SyntaxTerm::B(Atom::Str(k.name.clone()))));
            key_fields.push((
                "scopes".into(),
                SyntaxTerm::Fourth(k.scopes.iter()
                    .map(|s| SyntaxTerm::B(Atom::Str(s.clone())))
                    .collect()),
            ));
            fields.push((k.name.clone(), SyntaxTerm::Bu(key_fields)));
        }
        SyntaxTerm::Bu(fields)
    }
}

/// An axum middleware that requires the `Authorization: Bearer X`
/// header to match a known key + have the right scope. Returns 401
/// (or 403 for scope mismatch) on failure.
///
/// The full middleware lives behind an `axum::middleware::from_fn`
/// layer in the CLI; this type is just the extractor.
#[derive(Clone)]
pub struct RequireApiKey {
    pub scope: String,
    pub keys: Arc<KeyStore>,
}

impl RequireApiKey {
    pub fn new(scope: String) -> Self {
        RequireApiKey {
            scope,
            keys: Arc::new(KeyStore::from_env()),
        }
    }
}
