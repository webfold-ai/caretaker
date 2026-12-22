//! Registry auth against OUR issuer, `auth.webfold.ai` (Ory Hydra): a `Bearer` JWT verified against the issuer's JWKS.
//!
//! One backend for every surface: the Cargo layer reaches it through [`AuthProvider::token_from_headers`] and the OCI layer through
//! [`AuthProvider::authorize`]; both end in [`OryAuthProvider::verify`], so the same token gets the same answer on both.
//!
//! Checks, each with its own named refusal ([`Refusal`]): a token is present, it is readable, its key is one the issuer publishes, the
//! signature verifies, `iss` is the configured issuer, `aud` contains the configured audience, `exp` has not passed, `nbf` has.
//! Only `RS256` and `ES256` are accepted. The token is never logged and never put in an error.
//!
//! Policy after a valid token. READ (pull, list, download, index) needs every scope in `auth_read_scopes` (default `freighter.read`);
//! WRITE (publish, delete, and the target of a cross-repository mount) needs every scope in `auth_push_scopes` (default `freighter.push`)
//! AND the subject in `auth_publish_subjects`. A mount also reads its source repository, so it needs both scopes. A scope set is never
//! empty: an empty set is refused at startup rather than read as "no scope needed". Scopes are read from the `scp` claim (what Ory
//! Hydra puts in JWT access tokens) and the `scope` claim (RFC 9068 style), each as an array or a space-delimited string, unioned.
//!
//! Key freshness: when the JWKS cannot be refetched the cached keys keep serving, but only for `auth_jwks_max_stale_secs` (default 4 h)
//! after the last successful fetch; beyond that every token is refused as `issuer_jwks_stale`. A JWKS body over [`JWKS_MAX_BYTES`] is
//! refused as `jwks_body_too_large`.
//!
//! Dialkey peers are not a branch of this backend: a dialkey is a secret seed and nothing in the transport crate proves one over HTTP
//! (see "Authentication" in `docs/REGISTRY-PLAN.md`).

use crate::{AuthError, AuthProvider, AuthResult, Refusal};
use async_trait::async_trait;
use freighter_api_types::ownership::response::ListedOwner;
use http::{HeaderMap, StatusCode, header::AUTHORIZATION};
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
/// The largest JWKS body accepted (a real one is a few KiB). The request timeout bounds a fetch in time only; this bounds it in memory.
pub const JWKS_MAX_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_STALE_SECS: u64 = 4 * 3600;

fn default_read_scopes() -> HashSet<String> {
    HashSet::from(["freighter.read".to_owned()])
}
fn default_push_scopes() -> HashSet<String> {
    HashSet::from(["freighter.push".to_owned()])
}
const fn default_max_stale_secs() -> u64 {
    DEFAULT_MAX_STALE_SECS
}

#[derive(Deserialize, Clone)]
pub struct Config {
    /// Scopes a token must ALL carry to read. Default `freighter.read`. Must not be empty (an empty set would read as "no scope needed",
    /// so it is refused at startup).
    #[serde(default = "default_read_scopes")]
    pub auth_read_scopes: HashSet<String>,
    /// Scopes a token must ALL carry to write (publish, delete, mount target). Default `freighter.push`. Must not be empty.
    #[serde(default = "default_push_scopes")]
    pub auth_push_scopes: HashSet<String>,
    /// How long cached keys may keep serving after the last SUCCESSFUL fetch while the issuer cannot be reached. Past it every token is
    /// refused (`issuer_jwks_stale`): a key the issuer rotated out for compromise must not stay accepted for as long as the issuer is
    /// unreachable. Default 14400 (4 h); must be above 0. The cost: an issuer outage longer than this refuses valid tokens.
    #[serde(default = "default_max_stale_secs")]
    pub auth_jwks_max_stale_secs: u64,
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

/// What a verified token says about its bearer.
#[derive(Debug, Eq, PartialEq, Clone)]
pub struct Verified {
    pub subject: Subject,
    pub scopes: HashSet<String>,
}

/// A scope claim as issuers write it: an array of scopes or one space-delimited string.
#[derive(Deserialize)]
#[serde(untagged)]
enum Scopes {
    One(String),
    Many(Vec<String>),
}

impl Scopes {
    fn into_set(self, out: &mut HashSet<String>) {
        match self {
            Self::One(s) => out.extend(s.split_whitespace().map(str::to_owned)),
            Self::Many(v) => out.extend(
                v.into_iter()
                    .flat_map(|s| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>()),
            ),
        }
    }
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    /// Ory Hydra's name for the scopes of a JWT access token.
    #[serde(default)]
    scp: Option<Scopes>,
    /// RFC 9068's name.
    #[serde(default)]
    scope: Option<Scopes>,
}

struct KeySet {
    /// When the keys were last fetched successfully.
    fetched: Option<Instant>,
    /// When a fetch was last tried (success or not).
    attempted: Option<Instant>,
    keys: HashMap<String, DecodingKey>,
}

impl KeySet {
    fn needs_fetch(&self, kid: &str, now: Instant) -> bool {
        if self
            .attempted
            .is_some_and(|t| now.saturating_duration_since(t) < UNKNOWN_KID_REFETCH)
        {
            return false;
        }
        let stale = self
            .fetched
            .is_none_or(|t| now.saturating_duration_since(t) >= REFRESH_AFTER);
        stale || !self.keys.contains_key(kid)
    }
}

pub struct OryAuthProvider {
    issuer: String,
    audience: String,
    jwks_url: String,
    publish_subjects: HashSet<String>,
    read_scopes: HashSet<String>,
    push_scopes: HashSet<String>,
    max_stale: Duration,
    http: reqwest::Client,
    keys: RwLock<KeySet>,
    /// Seconds added to the clock; only [`OryAuthProvider::advance_clock`] (test support) ever sets it.
    skew_secs: std::sync::atomic::AtomicU64,
    /// Construction time and a flag that, once set by [`OryAuthProvider::freeze_clock`] (test support), makes the clock `epoch + skew`, so a
    /// test can sit EXACTLY on the staleness bound; real time never stops in a production build.
    epoch: Instant,
    frozen: std::sync::atomic::AtomicBool,
}

fn valid_scopes(set: &HashSet<String>) -> bool {
    !set.is_empty()
        && set
            .iter()
            .all(|s| !s.trim().is_empty() && !s.contains(char::is_whitespace))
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
        let jwks_url = config.auth_jwks_url.clone().unwrap_or_else(|| {
            format!(
                "{}/.well-known/jwks.json",
                config.auth_issuer.trim_end_matches('/')
            )
        });
        if !valid_url(&config.auth_issuer)
            || !valid_url(&jwks_url)
            || config.auth_audience.is_empty()
        {
            return Err(AuthError::ServiceError(anyhow::anyhow!(
                "invalid ory auth config: auth_issuer and auth_jwks_url must be https (http only on loopback) and auth_audience must be set"
            )));
        }
        if !valid_scopes(&config.auth_read_scopes)
            || !valid_scopes(&config.auth_push_scopes)
            || config.auth_jwks_max_stale_secs == 0
        {
            return Err(AuthError::ServiceError(anyhow::anyhow!(
                "invalid ory auth config: auth_read_scopes and auth_push_scopes must each name at least one scope (an empty set is refused, \
                 never read as 'no scope needed'), scopes cannot contain whitespace, and auth_jwks_max_stale_secs must be above 0"
            )));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| AuthError::ServiceError(e.into()))?;
        Ok(Self {
            issuer: config.auth_issuer,
            audience: config.auth_audience,
            jwks_url,
            publish_subjects: config.auth_publish_subjects,
            read_scopes: config.auth_read_scopes,
            push_scopes: config.auth_push_scopes,
            max_stale: Duration::from_secs(config.auth_jwks_max_stale_secs),
            http,
            keys: RwLock::new(KeySet {
                fetched: None,
                attempted: None,
                keys: HashMap::new(),
            }),
            skew_secs: std::sync::atomic::AtomicU64::new(0),
            epoch: Instant::now(),
            frozen: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn now(&self) -> Instant {
        let base = if self.frozen.load(std::sync::atomic::Ordering::Relaxed) {
            self.epoch
        } else {
            Instant::now()
        };
        base + Duration::from_secs(self.skew_secs.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Stop the clock at construction time (test support): afterwards time only moves by [`OryAuthProvider::advance_clock`], so a test can
    /// age the cached keys to an exact second without sleeping for hours.
    #[cfg(feature = "ory-testkit")]
    pub fn freeze_clock(&self) {
        self.frozen
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Move this provider's clock forward (test support; see [`OryAuthProvider::freeze_clock`]).
    #[cfg(feature = "ory-testkit")]
    pub fn advance_clock(&self, by: Duration) {
        self.skew_secs
            .fetch_add(by.as_secs(), std::sync::atomic::Ordering::Relaxed);
    }

    /// Fetch the key set now. The body is read in chunks and abandoned past [`JWKS_MAX_BYTES`] (`jwks_body_too_large`), whether or not the
    /// issuer declared a length; no content decoding is enabled, so a compressed body cannot expand past the bound.
    async fn fetch(&self) -> anyhow::Result<HashMap<String, DecodingKey>> {
        let mut response = self
            .http
            .get(&self.jwks_url)
            .send()
            .await?
            .error_for_status()?;
        // error_for_status accepts 3xx. Never parse a redirect body as the issuer's keys.
        anyhow::ensure!(
            response.status().is_success(),
            "unexpected JWKS status: {}",
            response.status()
        );
        // Defence in depth, not the guard: the streamed cap below already stops an oversized body, declared length or not, so removing
        // this check changes no outcome (a mutant that drops it survives by design). It only saves reading a body we will refuse.
        if let Some(declared) = response.content_length() {
            anyhow::ensure!(
                declared <= JWKS_MAX_BYTES as u64,
                "jwks_body_too_large: the issuer declared {declared} bytes, the limit is {JWKS_MAX_BYTES}"
            );
        }
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            anyhow::ensure!(
                body.len() + chunk.len() <= JWKS_MAX_BYTES,
                "jwks_body_too_large: the body passed the limit of {JWKS_MAX_BYTES} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        let set: JwkSet = serde_json::from_slice(&body)?;
        let keys: HashMap<String, DecodingKey> = set
            .keys
            .iter()
            .filter(|k| {
                k.common
                    .public_key_use
                    .as_ref()
                    .is_none_or(|u| *u == jsonwebtoken::jwk::PublicKeyUse::Signature)
            })
            .filter_map(|k| Some((k.common.key_id.clone()?, DecodingKey::from_jwk(k).ok()?)))
            .collect();
        anyhow::ensure!(
            !keys.is_empty(),
            "the issuer published no usable signing keys"
        );
        Ok(keys)
    }

    /// Reload the key set when it is stale or when `kid` is not in it. Attempts are rate limited to one per [`UNKNOWN_KID_REFETCH`].
    async fn ensure_keys(&self, kid: &str) -> AuthResult<()> {
        if !self.keys.read().await.needs_fetch(kid, self.now()) {
            return Ok(());
        }
        let mut set = self.keys.write().await;
        if !set.needs_fetch(kid, self.now()) {
            return Ok(());
        }
        set.attempted = Some(self.now());
        match self.fetch().await {
            Ok(keys) => {
                set.keys = keys;
                set.fetched = Some(self.now());
                Ok(())
            }
            Err(error) => {
                tracing::error!(%error, url = %self.jwks_url, "could not fetch the issuer's JWKS");
                // Keep serving on the keys we have, for at most `max_stale` since the last good fetch (checked in `verify`); a cold start
                // with no keys is an outage.
                if set.keys.is_empty() {
                    return Err(AuthError::ServiceError(anyhow::anyhow!(
                        "issuer JWKS unavailable"
                    )));
                }
                Ok(())
            }
        }
    }

    /// The single check behind both surfaces. `token` is the bare JWT.
    pub async fn verify(&self, token: &str) -> AuthResult<Verified> {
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
        // Bound how long keys outlive the issuer: without this, a key rotated out for compromise stays accepted for as long as the
        // issuer is unreachable.
        if set
            .fetched
            .is_none_or(|t| self.now().saturating_duration_since(t) > self.max_stale)
        {
            return refuse(Refusal::JwksStale);
        }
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
            Ok(data) => {
                let mut scopes = HashSet::new();
                data.claims
                    .scp
                    .into_iter()
                    .chain(data.claims.scope)
                    .for_each(|s| s.into_set(&mut scopes));
                Ok(Verified {
                    subject: Subject(data.claims.sub),
                    scopes,
                })
            }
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

    /// A valid token holding every scope in `required`; otherwise 403 `insufficient_scope` naming the first missing one.
    fn require(verified: &Verified, required: &HashSet<String>) -> AuthResult<()> {
        let mut missing: Vec<&String> = required
            .iter()
            .filter(|s| !verified.scopes.contains(*s))
            .collect();
        missing.sort();
        match missing.first() {
            None => Ok(()),
            Some(scope) => Err(AuthError::InsufficientScope((*scope).clone())),
        }
    }

    async fn may_read(&self, token: &str) -> AuthResult<()> {
        let verified = self.verify(token).await?;
        Self::require(&verified, &self.read_scopes)
    }

    async fn may_write(&self, token: &str) -> AuthResult<()> {
        let verified = self.verify(token).await?;
        Self::require(&verified, &self.push_scopes)?;
        if self.publish_subjects.contains(&verified.subject.0) {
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
        set.fetched = Some(self.now());
        Ok(())
    }

    async fn register(&self, _username: &str) -> AuthResult<String> {
        Err(AuthError::Unimplemented)
    }

    fn register_supported(&self) -> Result<(), &'static str> {
        Err(
            "<h1>Tokens are issued by the identity service</h1><p>Get a token from the issuer this registry is configured for and present it as a <code>Bearer</code> token.</p>",
        )
    }

    async fn list_owners(&self, token: &str, _crate_name: &str) -> AuthResult<Vec<ListedOwner>> {
        self.may_read(token).await?;
        Ok(vec![ListedOwner {
            id: 0,
            login: self.issuer.clone(),
            name: None,
        }])
    }

    async fn add_owners(&self, token: &str, _users: &[&str], _crate_name: &str) -> AuthResult<()> {
        self.verify(token).await?;
        Err(AuthError::Unimplemented)
    }

    async fn remove_owners(
        &self,
        token: &str,
        _users: &[&str],
        _crate_name: &str,
    ) -> AuthResult<()> {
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
        self.may_read(token).await
    }

    async fn auth_index_fetch(&self, token: &str, _crate_name: &str) -> AuthResult<()> {
        self.may_read(token).await
    }

    async fn auth_crate_download(&self, token: &str, _crate_name: &str) -> AuthResult<()> {
        self.may_read(token).await
    }

    async fn auth_view_full_index(&self, token: &str) -> AuthResult<()> {
        self.may_read(token).await
    }

    fn token_from_headers<'h>(
        &self,
        headers: &'h HeaderMap,
    ) -> Result<Option<&'h str>, StatusCode> {
        match headers.get(AUTHORIZATION) {
            Some(value) => value
                .to_str()
                .map_err(|_| StatusCode::BAD_REQUEST)
                .map(|v| Some(bearer_or_bare(v))),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ory_testkit::{Claims, Issuer, Signer};
    use crate::{Resource, Verb};
    use serde_json::json;

    const AUD: &str = "freighter";
    const WRITER: &str = "ci-publisher";

    fn config(issuer: &str) -> Config {
        Config {
            auth_issuer: issuer.into(),
            auth_audience: AUD.into(),
            auth_jwks_url: None,
            auth_publish_subjects: [WRITER.to_owned()].into(),
            auth_read_scopes: default_read_scopes(),
            auth_push_scopes: default_push_scopes(),
            auth_jwks_max_stale_secs: 3600,
        }
    }

    fn provider_for(issuer: &Issuer) -> OryAuthProvider {
        OryAuthProvider::new(config(&issuer.url)).expect("config")
    }

    fn claims<'a>(iss: &'a str, aud: &'a str, sub: &'a str, exp_in: i64) -> Claims<'a> {
        Claims {
            iss,
            aud,
            sub,
            exp_in,
            nbf_in: None,
            extra: Some(json!({ "scp": ["freighter.read", "freighter.push"] })),
        }
    }

    /// A token of a given subject carrying exactly the given extra claims (scopes in whatever form).
    fn with_extra<'a>(iss: &'a str, sub: &'a str, extra: Option<serde_json::Value>) -> Claims<'a> {
        Claims {
            iss,
            aud: AUD,
            sub,
            exp_in: 300,
            nbf_in: None,
            extra,
        }
    }

    fn refused<T>(r: AuthResult<T>) -> Option<Refusal> {
        match r {
            Err(AuthError::TokenRefused(why)) => Some(why),
            _ => None,
        }
    }

    fn lacks<T>(r: &AuthResult<T>, scope: &str) -> bool {
        matches!(r, Err(AuthError::InsufficientScope(s)) if s == scope)
    }

    #[test]
    fn bearer_and_bare_tokens_are_the_same_token() {
        assert_eq!(bearer_or_bare("Bearer a.b.c"), "a.b.c");
        assert_eq!(bearer_or_bare("bearer   a.b.c "), "a.b.c");
        assert_eq!(bearer_or_bare("a.b.c"), "a.b.c");
    }

    #[test]
    fn issuer_urls_must_be_https_or_loopback() {
        let mk = |issuer: &str| OryAuthProvider::new(config(issuer)).is_ok();
        assert!(mk("https://auth.webfold.ai"));
        assert!(mk("http://127.0.0.1:4444"));
        assert!(!mk("http://auth.webfold.ai"));
        assert!(!mk("http://127.0.0.1.evil.example"));
        assert!(!mk(""));
    }

    // ---------- the original rows ----------

    #[tokio::test]
    async fn a_token_from_our_issuer_is_accepted() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let token = key.mint(&claims(&issuer.url, AUD, "someone", 300));
        assert_eq!(
            auth.verify(&token).await.unwrap().subject,
            Subject("someone".into())
        );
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
        assert_eq!(
            refused(auth.verify("not-a-jwt").await),
            Some(Refusal::Malformed)
        );
        assert_eq!(
            refused(auth.verify(&other.mint(&claims(iss, AUD, "x", 300))).await),
            Some(Refusal::BadSignature)
        );
        assert_eq!(
            refused(
                auth.verify(&stranger.mint(&claims(iss, AUD, "x", 300)))
                    .await
            ),
            Some(Refusal::UnknownKey)
        );
        assert_eq!(
            refused(
                auth.verify(&key.mint(&claims("https://evil.example", AUD, "x", 300)))
                    .await
            ),
            Some(Refusal::WrongIssuer)
        );
        assert_eq!(
            refused(
                auth.verify(&key.mint(&claims(iss, "someone-else", "x", 300)))
                    .await
            ),
            Some(Refusal::WrongAudience)
        );
        assert_eq!(
            refused(auth.verify(&key.mint(&claims(iss, AUD, "x", -3600))).await),
            Some(Refusal::Expired)
        );
        let early = Claims {
            nbf_in: Some(3600),
            ..claims(iss, AUD, "x", 7200)
        };
        assert_eq!(
            refused(auth.verify(&key.mint(&early)).await),
            Some(Refusal::NotYetValid)
        );
    }

    #[tokio::test]
    async fn the_cargo_and_oci_entry_points_agree_on_the_same_token() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let bad = key.mint(&claims("https://evil.example", AUD, "x", 300));
        let good = key.mint(&claims(&issuer.url, AUD, WRITER, 300));
        for header in [good.clone(), format!("Bearer {good}")] {
            let mut h = HeaderMap::new();
            h.insert(AUTHORIZATION, header.parse().unwrap());
            let token = auth.token_from_headers(&h).unwrap().unwrap();
            assert!(auth.auth_crate_download(token, "c").await.is_ok());
            assert!(
                auth.authorize(token, Resource::Repository("r"), Verb::Push)
                    .await
                    .is_ok()
            );
        }
        let bad_oci = auth
            .authorize(&bad, Resource::Repository("r"), Verb::Pull)
            .await;
        let bad_cargo = auth.auth_crate_download(&bad, "c").await;
        assert!(matches!(
            bad_oci,
            Err(AuthError::TokenRefused(Refusal::WrongIssuer))
        ));
        assert!(matches!(
            bad_cargo,
            Err(AuthError::TokenRefused(Refusal::WrongIssuer))
        ));
    }

    #[tokio::test]
    async fn an_unreachable_issuer_with_no_cached_keys_is_an_outage_not_a_refusal() {
        let key = Signer::generate("k1");
        let auth = OryAuthProvider::new(config("http://127.0.0.1:1")).unwrap();
        let token = key.mint(&claims("http://127.0.0.1:1", AUD, "x", 300));
        assert!(matches!(
            auth.verify(&token).await,
            Err(AuthError::ServiceError(_))
        ));
    }

    // ---------- scopes ----------

    #[tokio::test]
    async fn read_needs_the_read_scope_and_write_needs_the_push_scope_and_an_allowed_subject() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let iss = issuer.url.as_str();
        let mint =
            |sub, scopes: &[&str]| key.mint(&with_extra(iss, sub, Some(json!({ "scp": scopes }))));

        let reader = mint("reader", &["freighter.read"]);
        let pusher_only = mint(WRITER, &["freighter.push"]);
        let both = mint(WRITER, &["freighter.read", "freighter.push"]);
        let other_scope = mint(WRITER, &["freighter.admin", "openid"]);

        // both ways
        assert!(auth.auth_crate_download(&reader, "c").await.is_ok());
        assert!(lacks(&auth.publish(&reader, "c").await, "freighter.push"));
        assert!(lacks(&auth.auth_yank(&reader, "c").await, "freighter.push"));
        assert!(auth.publish(&pusher_only, "c").await.is_ok());
        assert!(lacks(
            &auth.auth_crate_download(&pusher_only, "c").await,
            "freighter.read"
        ));
        assert!(auth.auth_crate_download(&both, "c").await.is_ok());
        assert!(auth.publish(&both, "c").await.is_ok());
        // a different scope name is no scope at all
        assert!(lacks(
            &auth.auth_crate_download(&other_scope, "c").await,
            "freighter.read"
        ));
        assert!(lacks(
            &auth.publish(&other_scope, "c").await,
            "freighter.push"
        ));
        // the push scope alone does not make a subject a publisher: the allow-list still applies
        let not_listed = mint("someone-else", &["freighter.read", "freighter.push"]);
        assert!(matches!(
            auth.publish(&not_listed, "c").await,
            Err(AuthError::Forbidden)
        ));
        // every surface asks for the same scope: OCI pull/list/push/delete and a mount (push on the target, pull on the source)
        assert!(
            auth.authorize(&reader, Resource::Repository("r"), Verb::Pull)
                .await
                .is_ok()
        );
        assert!(
            auth.authorize(&reader, Resource::Catalog, Verb::List)
                .await
                .is_ok()
        );
        assert!(lacks(
            &auth
                .authorize(&reader, Resource::Repository("r"), Verb::Push)
                .await,
            "freighter.push"
        ));
        assert!(lacks(
            &auth
                .authorize(&reader, Resource::Repository("r"), Verb::Delete)
                .await,
            "freighter.push"
        ));
        assert!(lacks(
            &auth
                .authorize(&pusher_only, Resource::Repository("src"), Verb::Pull)
                .await,
            "freighter.read"
        ));
        // an expired writer is refused as expired, not as a missing scope
        let stale = key.mint(&Claims {
            exp_in: -3600,
            ..with_extra(iss, WRITER, Some(json!({ "scp": ["freighter.push"] })))
        });
        assert!(matches!(
            auth.publish(&stale, "c").await,
            Err(AuthError::TokenRefused(Refusal::Expired))
        ));
    }

    /// The three claim forms an issuer may use, each proven rather than assumed, and the two forms that must never match.
    #[tokio::test]
    async fn scopes_are_read_from_scp_as_an_array_scp_as_a_string_and_scope_as_a_string() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let iss = issuer.url.as_str();
        let mint = |extra| key.mint(&with_extra(iss, WRITER, extra));

        // Hydra's form: `scp` is an ARRAY
        let scp_array = mint(Some(json!({ "scp": ["freighter.read"] })));
        assert!(auth.auth_crate_download(&scp_array, "c").await.is_ok());
        assert!(lacks(
            &auth.publish(&scp_array, "c").await,
            "freighter.push"
        ));
        // `scp` as a space-delimited STRING carrying both
        let scp_string = mint(Some(json!({ "scp": "freighter.read freighter.push" })));
        assert!(auth.auth_crate_download(&scp_string, "c").await.is_ok());
        assert!(auth.publish(&scp_string, "c").await.is_ok());
        // RFC 9068's form: `scope` as a space-delimited string
        let scope_string = mint(Some(
            json!({ "scope": "openid freighter.read freighter.push" }),
        ));
        assert!(auth.auth_crate_download(&scope_string, "c").await.is_ok());
        assert!(auth.publish(&scope_string, "c").await.is_ok());
        // the union: read in one claim, push in the other
        let split = mint(Some(
            json!({ "scp": ["freighter.read"], "scope": "freighter.push" }),
        ));
        assert!(auth.auth_crate_download(&split, "c").await.is_ok());
        assert!(auth.publish(&split, "c").await.is_ok());
        // negatives, each refused with the named reason: scp present but empty (array and string), scope empty, and neither claim
        for (label, extra) in [
            ("scp empty array", Some(json!({ "scp": [] }))),
            ("scp empty string", Some(json!({ "scp": "" }))),
            ("scope empty string", Some(json!({ "scope": "" }))),
            ("neither claim", None),
        ] {
            let token = mint(extra);
            assert!(
                lacks(
                    &auth.auth_crate_download(&token, "c").await,
                    "freighter.read"
                ),
                "{label}: read"
            );
            assert!(
                lacks(&auth.publish(&token, "c").await, "freighter.push"),
                "{label}: write"
            );
        }
        // a substring is not a scope
        let near = mint(Some(
            json!({ "scp": ["freighter.reader", "xfreighter.read"] }),
        ));
        assert!(lacks(
            &auth.auth_crate_download(&near, "c").await,
            "freighter.read"
        ));
        // a scope claim of the wrong type is malformed, not "no scopes"
        let weird = mint(Some(json!({ "scp": 7 })));
        assert_eq!(refused(auth.verify(&weird).await), Some(Refusal::Malformed));
    }

    #[tokio::test]
    async fn configured_scope_names_are_enforced_and_every_scope_in_the_set_is_required() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let mut c = config(&issuer.url);
        c.auth_read_scopes = ["registry:read".to_owned(), "tenant:acme".to_owned()].into();
        c.auth_push_scopes = ["registry:write".to_owned()].into();
        let auth = OryAuthProvider::new(c).unwrap();
        let iss = issuer.url.as_str();
        let mint =
            |scopes: &[&str]| key.mint(&with_extra(iss, WRITER, Some(json!({ "scp": scopes }))));
        assert!(
            auth.auth_crate_download(&mint(&["registry:read", "tenant:acme"]), "c")
                .await
                .is_ok()
        );
        assert!(lacks(
            &auth
                .auth_crate_download(&mint(&["registry:read"]), "c")
                .await,
            "tenant:acme"
        ));
        assert!(
            lacks(
                &auth
                    .auth_crate_download(&mint(&["freighter.read"]), "c")
                    .await,
                "registry:read"
            ),
            "the default name no longer works once renamed"
        );
        assert!(auth.publish(&mint(&["registry:write"]), "c").await.is_ok());
    }

    #[test]
    fn an_empty_or_malformed_scope_configuration_fails_closed_at_startup() {
        let base = || config("https://auth.webfold.ai");
        let mut c = base();
        c.auth_read_scopes = HashSet::new();
        assert!(OryAuthProvider::new(c).is_err(), "empty read set");
        let mut c = base();
        c.auth_push_scopes = HashSet::new();
        assert!(OryAuthProvider::new(c).is_err(), "empty push set");
        let mut c = base();
        c.auth_read_scopes = [String::new()].into();
        assert!(OryAuthProvider::new(c).is_err(), "blank scope name");
        let mut c = base();
        c.auth_push_scopes = ["two words".to_owned()].into();
        assert!(
            OryAuthProvider::new(c).is_err(),
            "a scope with whitespace could never match"
        );
        let mut c = base();
        c.auth_jwks_max_stale_secs = 0;
        assert!(OryAuthProvider::new(c).is_err(), "a zero staleness bound");
        // omitted from the YAML: the defaults apply and enforcement is ON
        let parsed: Config = serde_json::from_value(
            json!({ "auth_issuer": "https://auth.webfold.ai", "auth_audience": "a" }),
        )
        .unwrap();
        assert_eq!(parsed.auth_read_scopes, default_read_scopes());
        assert_eq!(parsed.auth_push_scopes, default_push_scopes());
        assert_eq!(parsed.auth_jwks_max_stale_secs, 14400);
        // an explicitly empty set in the YAML is refused, not defaulted
        let explicit: Config = serde_json::from_value(json!({ "auth_issuer": "https://auth.webfold.ai", "auth_audience": "a", "auth_read_scopes": [] })).unwrap();
        assert!(OryAuthProvider::new(explicit).is_err());
    }

    // ---------- bounded staleness ----------

    #[tokio::test]
    async fn cached_keys_serve_an_unreachable_issuer_only_until_the_staleness_bound() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer); // bound: 3600 s
        auth.freeze_clock(); // time moves only by advance_clock, so the exact bound can be tested
        let token = key.mint(&claims(&issuer.url, AUD, "someone", 100_000));
        // keys fetched
        assert!(auth.verify(&token).await.is_ok());
        // the issuer becomes unreachable
        issuer.shutdown().await;
        // just under the bound: the refetch fails, the cached key still serves
        auth.advance_clock(Duration::from_secs(3599));
        assert!(
            auth.verify(&token).await.is_ok(),
            "age 3599 s of a 3600 s bound is accepted"
        );
        // EXACTLY at the bound: accepted. The rule is "refused when strictly older than the bound" (age > bound), so age == bound is the last
        // accepted second.
        auth.advance_clock(Duration::from_secs(1));
        assert!(
            auth.verify(&token).await.is_ok(),
            "age 3600 s of a 3600 s bound is accepted"
        );
        // just over the bound: refused with the named reason, even though the token itself is fine
        auth.advance_clock(Duration::from_secs(1));
        assert_eq!(
            refused(auth.verify(&token).await),
            Some(Refusal::JwksStale),
            "age 3601 s is refused"
        );
        // every operation, both surfaces
        assert!(matches!(
            auth.auth_crate_download(&token, "c").await,
            Err(AuthError::TokenRefused(Refusal::JwksStale))
        ));
        assert!(matches!(
            auth.authorize(&token, Resource::Repository("r"), Verb::Push)
                .await,
            Err(AuthError::TokenRefused(Refusal::JwksStale))
        ));
    }

    #[tokio::test]
    async fn a_successful_refetch_resets_the_age() {
        let key = Signer::generate("k1");
        let issuer = Issuer::start(&[&key]).await;
        let auth = provider_for(&issuer);
        let token = key.mint(&claims(&issuer.url, AUD, "someone", 1_000_000));
        assert!(auth.verify(&token).await.is_ok());
        // the issuer stays up: each hour the keys are refetched, so a long run is never stale
        for _ in 0..5 {
            auth.advance_clock(Duration::from_mins(55));
            assert!(auth.verify(&token).await.is_ok());
        }
    }

    #[tokio::test]
    async fn a_jwks_redirect_is_refused_without_contacting_the_target_or_loading_its_body() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let key = Signer::generate("redirect");
        let good = Issuer::start(&[&key]).await;
        let body = reqwest::get(&good.url).await.unwrap().text().await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth = OryAuthProvider::new(config(&format!(
            "http://{}",
            endpoint.local_addr().unwrap()
        )))
        .unwrap();
        let location = target.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = endpoint.accept().await.unwrap();
            let mut buf = [0; 2048];
            assert!(conn.read(&mut buf).await.unwrap() > 0);
            let reply = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{location}/keys\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(reply.as_bytes()).await.unwrap();
        });
        tokio::select! {
            _ = target.accept() => panic!("the JWKS client followed the redirect"),
            result = auth.healthcheck() => {
                assert!(result.unwrap_err().to_string().contains("307"));
            }
        }
        server.await.unwrap();
        assert!(auth.keys.read().await.keys.is_empty());
    }

    // ---------- JWKS body cap ----------

    #[tokio::test]
    async fn a_jwks_body_over_the_cap_is_refused_by_name_declared_or_not() {
        for declare_length in [true, false] {
            let issuer =
                Issuer::start_oversized(JWKS_MAX_BYTES + 1024 * 1024, declare_length).await;
            let auth = provider_for(&issuer);
            let error = auth
                .healthcheck()
                .await
                .expect_err("an oversized body must not be accepted")
                .to_string();
            assert!(
                error.contains("jwks_body_too_large"),
                "declared={declare_length}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn a_jwks_body_exactly_at_the_cap_is_read_not_refused_as_too_large() {
        let key = Signer::generate("k1");
        let good = Issuer::start(&[&key]).await;
        let auth = provider_for(&good);
        let token = key.mint(&claims(&good.url, AUD, "someone", 100_000));
        assert!(auth.verify(&token).await.is_ok());
        // a body exactly at the cap is within the bound: it is parsed (here it holds no usable keys), not refused as too large
        let at_cap = Issuer::start_oversized(JWKS_MAX_BYTES, true).await;
        let error = provider_for(&at_cap)
            .healthcheck()
            .await
            .expect_err("no usable keys")
            .to_string();
        assert!(
            !error.contains("jwks_body_too_large"),
            "a body exactly at the cap is within the bound: {error}"
        );
    }
}
