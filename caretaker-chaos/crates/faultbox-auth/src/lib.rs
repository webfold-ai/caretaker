//! faultbox-auth: API-key auth via biota::kleis::Seal + hashtrinity.
//!
//! Storage: API keys are sealed at rest with `biota_kleis::Seal` — the
//! keystream + HMAC-SHA256 primitive lifted from `biota/kleis/src/kleis_seal.rs`.
//! Wire: bearer-token verification goes through `Seal::open` against the
//! loaded store.
//!
//! ## Why not depend on `biota-kleis` as a workspace crate?
//!
//! `biota-kleis`'s `Cargo.toml` declares `bedrock = { workspace = true }`
//! unconditionally, and `kleis_p2p` + `kleis_wire` use `bedrock::bindings`
//! + `iroh` types that don't compile against this workspace's current
//! Rust toolchain. The Seal primitive itself is self-contained — we copy
//! `kleis_sha256.rs` + `kleis_seal.rs` directly so faultbox-auth doesn't
//! transitively drag in bedrock.
//!
//! When biota-kleis ships with an opt-out bedrock feature, swap the
//! path-deps here for `biota-kleis = { path = "...", default-features = false, features = ["seal"] }`.
//! Until then, the local copies track upstream verbatim — see the
//! "Local copies of biota-kleis primitives" comment below.

pub mod kleis_sha256;
pub mod kleis_seal;

use hashtrinity::codec::syntax::{Atom, Surface, SyntaxTerm};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::RwLock;

pub use kleis_seal::Seal;

// ============================================================================
// Local copies of biota-kleis primitives
// ============================================================================
//
// These two files are verbatim copies from
// `/home/ctown/projects/biota/kleis/src/kleis_{sha256,seal}.rs`. They
// implement the keystream + HMAC-SHA256 primitives the Seal type uses
// to seal and unseal API keys. They are self-contained (no bedrock
// import), which is why faultbox-auth can use them without dragging in
// biota-kleis's bedrock-pin.
// ----------------------------------------------------------------------------

/// One API key — name + scopes. The secret is stored sealed (per-key
/// nonce, path = key name) and never appears in plaintext at rest.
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

/// The sealed store. Each key is a path-keyed sealed blob under one
/// master `Seal`; bearer-token verification calls `Seal::open(path,
/// token)` and checks the result against the loaded scopes.
#[derive(Clone)]
pub struct KeyStore {
    /// `(path, sealed_blob)` — the only persisted form of an API key.
    entries: Vec<(String, String)>,
    /// Per-entry scope list, indexed by path. Public so `to_term()`
    /// can dump the metadata without unsealing.
    scopes: BTreeMap<String, Vec<String>>,
}

impl KeyStore {
    /// Build an empty store.
    pub fn empty() -> Self {
        KeyStore { entries: Vec::new(), scopes: BTreeMap::new() }
    }

    /// Load a store from `FAULBOX_KEYS_PATH` (a JSON file with shape
    /// `{ "<name>": { "token": "<sealed-hex>", "scopes": [...] } }`).
    pub fn from_env() -> Self {
        let path = std::env::var("FAULTBOX_KEYS_PATH").ok();
        match path {
            Some(p) => match Self::from_file(&p) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("faultbox-auth: FAULTBOX_KEYS_PATH={p} failed to load: {e}");
                    KeyStore::empty()
                }
            },
            None => KeyStore::empty(),
        }
    }

    /// Load from a file.
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let s = std::fs::read_to_string(path)?;
        let term = hashtrinity::codec::syntax::parse_surface(Surface::Json, &s)
            .map_err(|e| anyhow::anyhow!("parse keys file: {e:?}"))?;
        let entries = match term {
            SyntaxTerm::Bu(m) => m,
            _ => anyhow::bail!("keys file root must be an object"),
        };
        let mut store = KeyStore::empty();
        for (name, val) in entries {
            let obj = match val {
                SyntaxTerm::Bu(m) => m,
                _ => continue,
            };
            let token = match obj.iter().find(|(k, _)| k == "token") {
                Some((_, SyntaxTerm::B(Atom::Str(s)))) => s.clone(),
                _ => continue,
            };
            let scopes = match obj.iter().find(|(k, _)| k == "scopes") {
                Some((_, SyntaxTerm::Fourth(arr))) => arr.iter()
                    .filter_map(|v| if let SyntaxTerm::B(Atom::Str(s)) = v { Some(s.clone()) } else { None })
                    .collect(),
                _ => Vec::new(),
            };
            store.scopes.insert(name.clone(), scopes);
            store.entries.push((name, token));
        }
        Ok(store)
    }

    /// Add a sealed API key. `token` should already be sealed under
    /// `seal` (with `path = name`); the `KeyStore` stores it as-is.
    pub fn add(&mut self, name: String, sealed_token: String, scopes: Vec<String>) {
        self.entries.push((name.clone(), sealed_token));
        self.scopes.insert(name, scopes);
    }

    /// Seal a raw bearer token against the master Seal and add it.
    /// Use this at provisioning time; the file on disk is the
    /// sealed form, never the raw token.
    pub fn add_raw(&mut self, seal: &Seal, name: String, raw_token: &str, scopes: Vec<String>) {
        let mut nonce = [0u8; 16];
        for (i, b) in raw_token.bytes().enumerate().take(16) {
            nonce[i] = b;
        }
        let sealed = seal.seal(&name, raw_token.as_bytes(), &nonce);
        self.add(name, sealed, scopes);
    }

    /// Verify a bearer token by unsealing it under the master Seal.
    /// Returns the matched key + its scopes if the token is valid.
    pub fn verify(&self, seal: &Seal, token: &str) -> Option<ApiKey> {
        // Try unsealing the token against every known path; the right
        // path will produce the original plaintext, the wrong ones
        // will fail the HMAC tag check.
        let token = token.trim();
        for (path, sealed) in &self.entries {
            if let Some(plaintext) = seal.open(path, sealed) {
                if let Ok(s) = std::str::from_utf8(&plaintext) {
                    if s == token {
                        let scopes = self.scopes.get(path).cloned().unwrap_or_default();
                        return Some(ApiKey { name: path.clone(), scopes });
                    }
                }
            }
        }
        // Also accept the (insecure, dev-only) plaintext form for
        // local-only setups. Documented as such — never enable in
        // production.
        if std::env::var("FAULTBOX_AUTH_INSECURE_PLAINTEXT").is_ok() {
            for (name, _) in &self.entries {
                if name == token {
                    let scopes = self.scopes.get(name).cloned().unwrap_or_default();
                    return Some(ApiKey { name: name.clone(), scopes });
                }
            }
        }
        None
    }

    /// Number of stored keys.
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    /// Iterate `(name, sealed_token)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(n, s)| (n.as_str(), s.as_str()))
    }

    /// Get the sealed blob for a named key.
    pub fn sealed_for(&self, name: &str) -> Option<&str> {
        self.entries.iter().find(|(n, _)| n == name).map(|(_, s)| s.as_str())
    }

    /// Render the metadata (name + scopes) for the `/keys` REST endpoint.
    pub fn to_term(&self) -> SyntaxTerm {
        let mut fields: Vec<(String, SyntaxTerm)> = Vec::new();
        for (name, _) in &self.entries {
            let scopes = self.scopes.get(name).cloned().unwrap_or_default();
            let mut key_fields: Vec<(String, SyntaxTerm)> = Vec::new();
            key_fields.push((
                "scopes".into(),
                SyntaxTerm::Fourth(scopes.iter()
                    .map(|s| SyntaxTerm::B(Atom::Str(s.clone())))
                    .collect()),
            ));
            fields.push((name.clone(), SyntaxTerm::Bu(key_fields)));
        }
        SyntaxTerm::Bu(fields)
    }
}

/// An axum middleware that requires the `Authorization: Bearer X`
/// header to match a known key + have the right scope. Returns 401
/// on missing/invalid token, 403 on scope mismatch.
#[derive(Clone)]
pub struct RequireApiKey {
    pub scope: String,
    pub keys: Arc<KeyStore>,
    /// The master Seal — set via `FAULTBOX_SEED` env var at startup.
    /// Without it, the middleware runs in `FAULTBOX_AUTH_INSECURE_PLAINTEXT`
    /// mode (dev-only).
    seal: Arc<Option<Seal>>,
}

impl RequireApiKey {
    pub fn new(scope: String) -> Self {
        let keys = Arc::new(KeyStore::from_env());
        let seal = std::env::var("FAULTBOX_SEED")
            .ok()
            .map(|s| Seal::from_seed(s.as_bytes()));
        RequireApiKey {
            scope,
            keys,
            seal: Arc::new(seal),
        }
    }

    /// Verify a bearer-token string. Returns the matched `ApiKey` on
    /// success.
    pub fn verify(&self, token: &str) -> Option<ApiKey> {
        match self.seal.as_ref() {
            Some(seal) => self.keys.verify(seal, token),
            None => {
                // Fall back to insecure plaintext mode.
                self.keys.verify(&Seal::from_seed(&[]), token)
            }
        }
    }
}
