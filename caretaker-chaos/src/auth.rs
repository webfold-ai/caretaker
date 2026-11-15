//! Bearer-token auth for the REST control plane.
//!
//! The keys file maps a key name to `{ "token": "<hex>", "scopes": [...] }` where `token` is
//! `HMAC-SHA256(seed, raw_token)` in hex, produced by `faultbox-seal-token`. Only digests are stored, and
//! a presented token is checked by recomputing the digest and comparing in constant time.
//!
//! This replaces the imported hand-rolled hash-CTR "seal" (a stream cipher built on a private SHA-256 copy,
//! with a deterministic nonce taken from the token and a plaintext-bypass environment variable). Without a
//! seed nothing verifies: auth fails closed.

use std::collections::BTreeMap;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// A verified key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    pub name: String,
    pub scopes: Vec<String>,
}

impl ApiKey {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// `HMAC-SHA256(seed, token)` as lowercase hex. HMAC accepts keys of any length, so the error arm cannot
/// run; if it ever did, the empty digest matches no stored entry and auth fails closed.
pub fn digest(seed: &[u8], token: &str) -> String {
    match HmacSha256::new_from_slice(seed) {
        Ok(mut mac) => {
            mac.update(token.trim().as_bytes());
            hex::encode(mac.finalize().into_bytes())
        }
        Err(_) => String::new(),
    }
}

/// Key name -> (token digest, scopes).
#[derive(Debug, Clone, Default)]
pub struct KeyStore {
    entries: BTreeMap<String, (String, Vec<String>)>,
}

impl KeyStore {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Load from `FAULTBOX_KEYS_PATH`; an unset or unreadable path yields an empty store (nothing verifies).
    pub fn from_env() -> Self {
        let Ok(path) = std::env::var("FAULTBOX_KEYS_PATH") else {
            return Self::empty();
        };
        Self::from_file(&path).unwrap_or_else(|e| {
            tracing::warn!("FAULTBOX_KEYS_PATH={path} failed to load: {e}");
            Self::empty()
        })
    }

    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn from_json(s: &str) -> anyhow::Result<Self> {
        let root: Value = serde_json::from_str(s)?;
        let obj = root
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("keys file root must be an object"))?;
        let mut store = Self::empty();
        for (name, v) in obj {
            let Some(token) = v.get("token").and_then(Value::as_str) else {
                continue;
            };
            let scopes = v
                .get("scopes")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect())
                .unwrap_or_default();
            store.entries.insert(name.clone(), (token.to_owned(), scopes));
        }
        Ok(store)
    }

    /// Add a key from its raw token.
    pub fn add_raw(&mut self, seed: &[u8], name: &str, raw_token: &str, scopes: Vec<String>) {
        self.entries
            .insert(name.to_owned(), (digest(seed, raw_token), scopes));
    }

    /// The keys-file JSON for this store.
    pub fn to_json(&self) -> Value {
        Value::Object(
            self.entries
                .iter()
                .map(|(n, (d, s))| (n.clone(), json!({"token": d, "scopes": s})))
                .collect(),
        )
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The key a raw token belongs to, if any. Every entry is compared so timing does not reveal which
    /// entry matched.
    pub fn verify(&self, seed: &[u8], token: &str) -> Option<ApiKey> {
        let presented = digest(seed, token);
        let mut found = None;
        for (name, (stored, scopes)) in &self.entries {
            if ct_eq(presented.as_bytes(), stored.as_bytes()) {
                found = Some(ApiKey {
                    name: name.clone(),
                    scopes: scopes.clone(),
                });
            }
        }
        found
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Axum-side verifier: a required scope, a key store and the seed.
#[derive(Clone)]
pub struct RequireApiKey {
    pub scope: String,
    pub keys: Arc<KeyStore>,
    seed: Arc<Option<Vec<u8>>>,
}

impl RequireApiKey {
    /// Keys from `FAULTBOX_KEYS_PATH`, seed from `FAULTBOX_SEED`.
    pub fn new(scope: String) -> Self {
        let seed = std::env::var("FAULTBOX_SEED")
            .ok()
            .filter(|s| !s.is_empty())
            .map(String::into_bytes);
        Self::with(scope, KeyStore::from_env(), seed)
    }

    pub fn with(scope: String, keys: KeyStore, seed: Option<Vec<u8>>) -> Self {
        RequireApiKey {
            scope,
            keys: Arc::new(keys),
            seed: Arc::new(seed),
        }
    }

    /// `None` when there is no seed, no matching key, or the token is wrong.
    pub fn verify(&self, token: &str) -> Option<ApiKey> {
        let seed = self.seed.as_ref().as_ref()?;
        self.keys.verify(seed, token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> KeyStore {
        let mut s = KeyStore::empty();
        s.add_raw(b"seed", "ops", "tok-ops", vec!["chaos".into()]);
        s.add_raw(b"seed", "ro", "tok-ro", vec!["read".into()]);
        s
    }

    #[test]
    fn right_token_verifies_wrong_token_and_wrong_seed_do_not() {
        let s = store();
        assert_eq!(s.verify(b"seed", "tok-ops").map(|k| k.name), Some("ops".into()));
        assert!(
            s.verify(b"seed", "tok-ops ").is_some(),
            "surrounding whitespace is trimmed"
        );
        assert!(s.verify(b"seed", "tok-bad").is_none());
        assert!(s.verify(b"other-seed", "tok-ops").is_none());
    }

    #[test]
    fn json_round_trip_keeps_only_digests() {
        let s = store();
        let text = s.to_json().to_string();
        assert!(!text.contains("tok-ops"), "raw tokens must never be stored");
        let back = KeyStore::from_json(&text).unwrap();
        assert_eq!(back.len(), 2);
        assert!(back.verify(b"seed", "tok-ro").unwrap().has_scope("read"));
    }

    #[test]
    fn no_seed_fails_closed() {
        let r = RequireApiKey::with("chaos".into(), store(), None);
        assert!(r.verify("tok-ops").is_none());
        let r = RequireApiKey::with("chaos".into(), store(), Some(b"seed".to_vec()));
        assert!(r.verify("tok-ops").is_some());
    }
}
