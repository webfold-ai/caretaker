//! Registry auth against OUR issuer, `auth.webfold.ai` (Ory Hydra): a `Bearer` JWT verified against the issuer's JWKS.
//!
//! One backend for every surface: the Cargo layer reaches it through [`AuthProvider::token_from_headers`] and the OCI layer through
//! [`AuthProvider::authorize`]; both end in [`OryAuthProvider::verify`], so the same token gets the same answer on both.
//!
//! Checks, each with its own named refusal ([`Refusal`]): a token is present, it is readable, its key is one the issuer publishes, the
//! signature verifies, `iss` is the configured issuer, `aud` contains the configured audience, `exp` has not passed, `nbf` has.
//! Only `RS256` and `ES256` are accepted. The token is never logged and never put in an error.
//!
//! Policy after a valid token: any valid subject may read (pull, list, download, index); publish and delete need the subject to be in
//! `auth_publish_subjects`. Ownership is not tracked per crate: the issuer says who you are, the allow-list says who may write.
//!
//! Dialkey peers are not a branch of this backend: a dialkey is a secret seed and nothing in the transport crate proves one over HTTP
//! (see "Authentication" in `docs/REGISTRY-PLAN.md`).

use crate::{AuthError, AuthProvider, AuthResult, Refusal};
use async_trait::async_trait;
use freighter_api_types::ownership::response::ListedOwner;
use http::{header::AUTHORIZATION, HeaderMap, StatusCode};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Refetch the key set this often even when every token verifies.
const REFRESH_AFTER: Duration = Duration::from_hours(1);
/// A token with an unknown `kid` may trigger a refetch, but not more often than this (key rotation without a hammer for forged kids).
const UNKNOWN_KID_REFETCH: Duration = Duration::from_secs(10);
const ALLOWED: [Algorithm; 2] = [Algorithm::RS256, Algorithm::ES256];

#[derive(Deserialize, Clone)]
pub struct Config {
    /// The issuer, exactly as it appears in the `iss` claim, e.g. `https://auth.webfold.ai`. Must be `https://` (plain `http://` only
    /// for a loopback host, for a local issuer stub).
    pub auth_issuer: String,
    /// The audience this registry serves; a token must carry it in `aud`.
    pub auth_audience: String,
    /// Where the issuer's JWKS is. Defaults to `<auth_issuer>/.well-known/jwks.json`.
    #[serde(default)]
    pub auth_jwks_url: Option<String>,
    /// Token subjects (`sub`) allowed to publish and delete. Empty means nobody may write.
    #[serde(default)]
    pub auth_publish_subjects: HashSet<String>,
}

/// A verified token's subject.
#[derive(Debug, Eq, PartialEq, Clone)]
pub struct Subject(pub String);

#[derive(Deserialize)]
struct Claims {
    sub: String,
}

struct KeySet {
    /// When the keys were last fetched successfully.
    fetched: Option<Instant>,
    /// When a fetch was last tried (success or not).
    attempted: Option<Instant>,
    keys: HashMap<String, DecodingKey>,
}

impl KeySet {
    fn needs_fetch(&self, kid: &str) -> bool {
        if self.attempted.is_some_and(|t| t.elapsed() < UNKNOWN_KID_REFETCH) {
            return false;
        }
        let stale = self.fetched.is_none_or(|t| t.elapsed() >= REFRESH_AFTER);
        stale || !self.keys.contains_key(kid)
    }
}

pub struct OryAuthProvider {
    issuer: String,
    audience: String,
    jwks_url: String,
    publish_subjects: HashSet<String>,
    http: reqwest::Client,
    keys: RwLock<KeySet>,
}

fn is_loopback_http(url: &str) -> bool {
    url.strip_prefix("http://")
        .and_then(|rest| rest.split(['/', ':']).next())
        .is_some_and(|host| host == "127.0.0.1" || host == "localhost")
}

fn valid_url(url: &str) -> bool {
    (url.starts_with("https://") && url.len() > 8) || is_loopback_http(url)
}

impl OryAuthProvider {
    pub fn new(config: Config) -> AuthResult<Self> {
        let jwks_url = config
            .auth_jwks_url
            .clone()
            .unwrap_or_else(|| format!("{}/.well-known/jwks.json", config.auth_issuer.trim_end_matches('/')));
        if !valid_url(&config.auth_issuer) || !valid_url(&jwks_url) || config.auth_audience.is_empty() {
            return Err(AuthError::ServiceError(anyhow::anyhow!(
                "invalid ory auth config: auth_issuer and auth_jwks_url must be https (http only on loopback) and auth_audience must be set"
            )));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| AuthError::ServiceError(e.into()))?;
        Ok(Self {
            issuer: config.auth_issuer,
            audience: config.auth_audience,
            jwks_url,
            publish_subjects: config.auth_publish_subjects,
            http,
            keys: RwLock::new(KeySet { fetched: None, attempted: None, keys: HashMap::new() }),
        })
    }

    /// Fetch the key set now.
    async fn fetch(&self) -> anyhow::Result<HashMap<String, DecodingKey>> {
        let set: JwkSet = self.http.get(&self.jwks_url).send().await?.error_for_status()?.json().await?;
        let keys: HashMap<String, DecodingKey> = set
            .keys
            .iter()
            .filter(|k| k.common.public_key_use.as_ref().is_none_or(|u| *u == jsonwebtoken::jwk::PublicKeyUse::Signature))
            .filter_map(|k| Some((k.common.key_id.clone()?, DecodingKey::from_jwk(k).ok()?)))
            .collect();
        anyhow::ensure!(!keys.is_empty(), "the issuer published no usable signing keys");
        Ok(keys)
    }

    /// Reload the key set when it is stale or when `kid` is not in it. Attempts are rate limited to one per [`UNKNOWN_KID_REFETCH`].
    async fn ensure_keys(&self, kid: &str) -> AuthResult<()> {
        if !self.keys.read().await.needs_fetch(kid) {
            return Ok(());
        }
        let mut set = self.keys.write().await;
        if !set.needs_fetch(kid) {
            return Ok(());
        }
        set.attempted = Some(Instant::now());
        match self.fetch().await {
            Ok(keys) => {
                set.keys = keys;
                set.fetched = Some(Instant::now());
                Ok(())
            }
            Err(error) => {
                tracing::error!(%error, url = %self.jwks_url, "could not fetch the issuer's JWKS");
                // Keep serving on the keys we have; only a cold start with no keys is an outage.
                if set.keys.is_empty() {
                    return Err(AuthError::ServiceError(anyhow::anyhow!("issuer JWKS unavailable")));
                }
                Ok(())
            }
        }
    }

    /// The single check behind both surfaces. `token` is the bare JWT.
    pub async fn verify(&self, token: &str) -> AuthResult<Subject> {
        let refuse = |r| Err(AuthError::TokenRefused(r));
        let token = token.trim();
        if token.is_empty() {
            return refuse(Refusal::Absent);
        }
        let Ok(header) = jsonwebtoken::decode_header(token) else {
            return refuse(Refusal::Malformed);
        };
        if !ALLOWED.contains(&header.alg) {
            return refuse(Refusal::Malformed);
        }
        let Some(kid) = header.kid else {
            return refuse(Refusal::Malformed);
        };
        self.ensure_keys(&kid).await?;

        let set = self.keys.read().await;
        let Some(key) = set.keys.get(&kid) else {
            return refuse(Refusal::UnknownKey);
        };
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&[self.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = 5;
        match jsonwebtoken::decode::<Claims>(token, key, &validation) {
            Ok(data) if data.claims.sub.is_empty() => refuse(Refusal::Malformed),
            Ok(data) => Ok(Subject(data.claims.sub)),
            Err(e) => refuse(match e.kind() {
                ErrorKind::InvalidSignature => Refusal::BadSignature,
                ErrorKind::InvalidIssuer => Refusal::WrongIssuer,
                ErrorKind::InvalidAudience => Refusal::WrongAudience,
                ErrorKind::ExpiredSignature => Refusal::Expired,
                ErrorKind::ImmatureSignature => Refusal::NotYetValid,
                _ => Refusal::Malformed,
            }),
        }
    }

    async fn may_write(&self, token: &str) -> AuthResult<()> {
        let subject = self.verify(token).await?;
        if self.publish_subjects.contains(&subject.0) {
            Ok(())
        } else {
            Err(AuthError::Forbidden)
        }
    }
}

/// The token of an `Authorization` header as this backend takes it: `Bearer <jwt>` (scheme case-insensitive) or the bare JWT, which is
/// what `cargo login` stores. (The OCI layer has already stripped `Basic`/`Bearer` by the time it calls [`AuthProvider::authorize`].)
fn bearer_or_bare(value: &str) -> &str {
    let value = value.trim();
    match value.split_once(' ') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
        _ => value,
    }
}

#[async_trait]
impl AuthProvider for OryAuthProvider {
    type Config = Config;

    async fn healthcheck(&self) -> anyhow::Result<()> {
        let keys = self.fetch().await?;
        let mut set = self.keys.write().await;
        set.keys = keys;
        set.fetched = Some(Instant::now());
        Ok(())
    }

    async fn register(&self, _username: &str) -> AuthResult<String> {
        Err(AuthError::Unimplemented)
    }

    fn register_supported(&self) -> Result<(), &'static str> {
        Err("<h1>Tokens are issued by the identity service</h1><p>Get a token from the issuer this registry is configured for and present it as a <code>Bearer</code> token.</p>")
    }

    async fn list_owners(&self, token: &str, _crate_name: &str) -> AuthResult<Vec<ListedOwner>> {
        self.verify(token).await?;
        Ok(vec![ListedOwner { id: 0, login: self.issuer.clone(), name: None }])
    }

    async fn add_owners(&self, token: &str, _users: &[&str], _crate_name: &str) -> AuthResult<()> {
        self.verify(token).await?;
        Err(AuthError::Unimplemented)
    }

    async fn remove_owners(&self, token: &str, _users: &[&str], _crate_name: &str) -> AuthResult<()> {
        self.verify(token).await?;
        Err(AuthError::Unimplemented)
    }

    async fn publish(&self, token: &str, _crate_name: &str) -> AuthResult<()> {
        self.may_write(token).await
    }

    async fn auth_yank(&self, token: &str, _crate_name: &str) -> AuthResult<()> {
        self.may_write(token).await
    }

    async fn auth_config(&self, token: &str) -> AuthResult<()> {
        self.verify(token).await.map(|_| ())
    }

    async fn auth_index_fetch(&self, token: &str, _crate_name: &str) -> AuthResult<()> {
        self.verify(token).await.map(|_| ())
    }

    async fn auth_crate_download(&self, token: &str, _crate_name: &str) -> AuthResult<()> {
        self.verify(token).await.map(|_| ())
    }

    async fn auth_view_full_index(&self, token: &str) -> AuthResult<()> {
        self.verify(token).await.map(|_| ())
    }

    fn token_from_headers<'h>(&self, headers: &'h HeaderMap) -> Result<Option<&'h str>, StatusCode> {
        match headers.get(AUTHORIZATION) {
            Some(value) => value.to_str().map_err(|_| StatusCode::BAD_REQUEST).map(|v| Some(bearer_or_bare(v))),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_and_bare_tokens_are_the_same_token() {
        assert_eq!(bearer_or_bare("Bearer a.b.c"), "a.b.c");
        assert_eq!(bearer_or_bare("bearer   a.b.c "), "a.b.c");
        assert_eq!(bearer_or_bare("a.b.c"), "a.b.c");
    }

    use crate::ory_testkit::{Claims, Issuer, Signer};

    const AUD: &str = "freighter";
    const WRITER: &str = "ci-publisher";

    fn provider_for(issuer: &Issuer) -> OryAuthProvider {
        OryAuthProvider::new(Config {
            auth_issuer: issuer.url.clone(),
            auth_audience: AUD.into(),
            auth_jwks_url: None,
            auth_publish_subjects: [WRITER.to_owned()].into(),
        })
        .expect("config")
    }

    fn claims<'a>(iss: &'a str, aud: &'a str, sub: &'a str, exp_in: i64) -> Claims<'a> {
        Claims { iss, aud, sub, exp_in, nbf_in: None }
    }

    fn refused(r: AuthResult<Subject>) -> Option<Refusal> {
        match r {
            Err(AuthError::TokenRefused(why)) => Some(why),
            _ => None,
        }
    }

    #[tokio::test]
    async fn a_token_from_our_issuer_is_accepted() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let token = key.mint(&claims(&issuer.url, AUD, "someone", 300));
        assert_eq!(auth.verify(&token).await.unwrap(), Subject("someone".into()));
        assert!(auth.healthcheck().await.is_ok());
    }

    #[tokio::test]
    async fn every_failure_has_its_own_named_refusal() {
        let key = Signer::generate("k1");
        let other = Signer::generate("k1"); // same kid, different key: the signature cannot verify
        let stranger = Signer::generate("not-published");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let iss = issuer.url.as_str();

        assert_eq!(refused(auth.verify("").await), Some(Refusal::Absent));
        assert_eq!(refused(auth.verify("   ").await), Some(Refusal::Absent));
        assert_eq!(refused(auth.verify("not-a-jwt").await), Some(Refusal::Malformed));
        assert_eq!(refused(auth.verify(&other.mint(&claims(iss, AUD, "x", 300))).await), Some(Refusal::BadSignature));
        assert_eq!(refused(auth.verify(&stranger.mint(&claims(iss, AUD, "x", 300))).await), Some(Refusal::UnknownKey));
        assert_eq!(refused(auth.verify(&key.mint(&claims("https://evil.example", AUD, "x", 300))).await), Some(Refusal::WrongIssuer));
        assert_eq!(refused(auth.verify(&key.mint(&claims(iss, "someone-else", "x", 300))).await), Some(Refusal::WrongAudience));
        assert_eq!(refused(auth.verify(&key.mint(&claims(iss, AUD, "x", -3600))).await), Some(Refusal::Expired));
        let early = Claims { nbf_in: Some(3600), ..claims(iss, AUD, "x", 7200) };
        assert_eq!(refused(auth.verify(&key.mint(&early)).await), Some(Refusal::NotYetValid));
    }

    #[tokio::test]
    async fn reading_needs_a_valid_token_and_writing_needs_an_allowed_subject() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let reader = key.mint(&claims(&issuer.url, AUD, "reader", 300));
        let writer = key.mint(&claims(&issuer.url, AUD, WRITER, 300));
        assert!(auth.auth_crate_download(&reader, "c").await.is_ok());
        assert!(matches!(auth.publish(&reader, "c").await, Err(AuthError::Forbidden)));
        assert!(matches!(auth.auth_yank(&reader, "c").await, Err(AuthError::Forbidden)));
        assert!(auth.publish(&writer, "c").await.is_ok());
        assert!(auth.auth_yank(&writer, "c").await.is_ok());
        // an expired writer is refused as expired, not as forbidden
        let stale = key.mint(&claims(&issuer.url, AUD, WRITER, -3600));
        assert!(matches!(auth.publish(&stale, "c").await, Err(AuthError::TokenRefused(Refusal::Expired))));
    }

    #[tokio::test]
    async fn the_cargo_and_oci_entry_points_agree_on_the_same_token() {
        use crate::{Resource, Verb};
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let bad = key.mint(&claims("https://evil.example", AUD, "x", 300));
        let good = key.mint(&claims(&issuer.url, AUD, WRITER, 300));
        // cargo: the header goes through token_from_headers, bare or Bearer
        for header in [good.clone(), format!("Bearer {good}")] {
            let mut h = HeaderMap::new();
            h.insert(AUTHORIZATION, header.parse().unwrap());
            let token = auth.token_from_headers(&h).unwrap().unwrap();
            assert!(auth.auth_crate_download(token, "c").await.is_ok());
            assert!(auth.authorize(token, Resource::Repository("r"), Verb::Push).await.is_ok());
        }
        let bad_oci = auth.authorize(&bad, Resource::Repository("r"), Verb::Pull).await;
        let bad_cargo = auth.auth_crate_download(&bad, "c").await;
        assert!(matches!(bad_oci, Err(AuthError::TokenRefused(Refusal::WrongIssuer))));
        assert!(matches!(bad_cargo, Err(AuthError::TokenRefused(Refusal::WrongIssuer))));
    }

    #[tokio::test]
    async fn an_unreachable_issuer_is_an_outage_not_a_refusal() {
        let key = Signer::generate("k1");
        let auth = OryAuthProvider::new(Config {
            auth_issuer: "http://127.0.0.1:1".into(),
            auth_audience: AUD.into(),
            auth_jwks_url: None,
            auth_publish_subjects: HashSet::new(),
        })
        .unwrap();
        let token = key.mint(&claims("http://127.0.0.1:1", AUD, "x", 300));
        assert!(matches!(auth.verify(&token).await, Err(AuthError::ServiceError(_))));
    }

    #[test]
    fn issuer_urls_must_be_https_or_loopback() {
        let mk = |issuer: &str| {
            OryAuthProvider::new(Config {
                auth_issuer: issuer.into(),
                auth_audience: "aud".into(),
                auth_jwks_url: None,
                auth_publish_subjects: HashSet::new(),
            })
            .is_ok()
        };
        assert!(mk("https://auth.webfold.ai"));
        assert!(mk("http://127.0.0.1:4444"));
        assert!(!mk("http://auth.webfold.ai"));
        assert!(!mk("http://127.0.0.1.evil.example"));
        assert!(!mk(""));
    }
}
