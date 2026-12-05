//! Runner authentication: a bearer resolved through the Kleis wire daemon (`POST /v1/keys.resolve`
//! with a service token) and bound to exactly one per-run **git lease scope**.
//!
//! The lease scope is `git:lease:<sha256(tenant NUL repo NUL work_order)>`, the same construction
//! peregrine uses for `nodes:lease:` (`peregrine-agent-api` `service/src/nodes.rs`, `enrollment_scope`) with
//! a different prefix, so a node lease can never be replayed as a git lease. The trusted issuer
//! grants it with `POST /v1/keys.issue` (scopes are plain strings); caretaker only verifies.

use std::collections::HashMap;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{header::AUTHORIZATION, HeaderMap};
use parking_lot::Mutex;
use reqwest::{Client, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

pub const LEASE_SCOPE_PREFIX: &str = "git:lease:";

const MAX_BEARER_BYTES: usize = 512;
const MAX_RESOLVE_RESPONSE_BYTES: usize = 65_536;
/// Most distinct rejected bearers remembered at once (digests only).
const MAX_NEGATIVE_ENTRIES: usize = 4096;
/// Defaults: concurrent resolver calls, and how long a rejected bearer is remembered.
pub const DEFAULT_MAX_RESOLVES: usize = 8;
pub const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(5);

/// A tenant, repository slug or work-order id as it may appear in a path, a scope or the event log.
pub fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The scope that authorises `work_order` to use `repo` of `tenant`.
pub fn lease_scope(tenant: &str, repo: &str, work_order: &str) -> Option<String> {
    if ![tenant, repo, work_order].into_iter().all(is_identifier) {
        return None;
    }
    let claim = [tenant, repo, work_order].join("\0");
    let digest = Sha256::digest(claim.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("{LEASE_SCOPE_PREFIX}{hex}"))
}

/// A secret file: a regular file, owner-only (`0600`; any group/other bit is refused), at most
/// 1 KiB, one trailing newline tolerated. Errors name the file, never its content.
pub fn read_secret_file(path: &Path, what: &str) -> Result<String, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {what} file {}: {e}", path.display()))?;
    let md = file
        .metadata()
        .map_err(|e| format!("cannot stat {what} file: {e}"))?;
    if !md.is_file() {
        return Err(format!("the {what} file is not a regular file"));
    }
    {
        use std::os::unix::fs::PermissionsExt;
        if md.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "the {what} file {} must be mode 0600 (owner only)",
                path.display()
            ));
        }
    }
    let mut raw = String::new();
    file.take(1025)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read {what} file: {e}"))?;
    if raw.len() > 1024 {
        return Err(format!("the {what} file is larger than 1 KiB"));
    }
    let value = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(&raw);
    if value.is_empty() {
        return Err(format!("the {what} file is empty"));
    }
    Ok(value.to_owned())
}

/// A caller Kleis has vouched for.
#[derive(Clone)]
pub struct Caller {
    pub tenant: String,
    pub subject: Option<String>,
    pub key_id: String,
    pub scopes: Vec<String>,
}

impl Caller {
    pub fn principal(&self) -> String {
        match &self.subject {
            Some(sub) => format!("subject:{sub}"),
            None => format!("key:{}", self.key_id),
        }
    }
}

impl std::fmt::Debug for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Caller")
            .field("tenant", &self.tenant)
            .field("principal", &self.principal())
            .finish_non_exhaustive()
    }
}

/// Why authentication failed: a status and a fixed reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthFailure {
    pub status: u16,
    pub reason: &'static str,
}

#[derive(Deserialize)]
struct Resolution {
    valid: bool,
    tenant: Option<String>,
    #[serde(rename = "ownerSub")]
    subject: Option<String>,
    #[serde(rename = "keyId")]
    key_id: Option<String>,
    scopes: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct Resolver {
    client: Client,
    endpoint: Url,
    service_token: Arc<str>,
    /// Bounds concurrent `keys.resolve` calls; a request that finds it full is shed, not queued.
    inflight: Arc<Semaphore>,
    /// SHA-256 of bearers Kleis rejected -> when. The bearer itself is never stored.
    negative: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    negative_ttl: Duration,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("endpoint", &self.endpoint.as_str())
            .field("service_token", &"[REDACTED]")
            .finish()
    }
}

/// `https`, or `http` to a loopback address; no userinfo, query or fragment.
pub fn is_safe_endpoint(url: &Url) -> bool {
    let loopback = url
        .host_str()
        .map(|h| h.trim_matches(&['[', ']'][..]))
        .is_some_and(|h| h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    (url.scheme() == "https" || (url.scheme() == "http" && loopback))
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

impl Resolver {
    /// `endpoint` must be the Kleis `…/v1/keys.resolve` URL; `token_file` holds the service token
    /// and obeys the 0600 rule.
    pub fn from_token_file(endpoint: &str, token_file: &Path) -> Result<Self, String> {
        let endpoint = Url::parse(endpoint).map_err(|_| "invalid Kleis resolve URL".to_owned())?;
        if !is_safe_endpoint(&endpoint) || endpoint.path() != "/v1/keys.resolve" {
            return Err("the Kleis resolver must be an HTTPS or loopback /v1/keys.resolve URL".into());
        }
        let service_token: Arc<str> = read_secret_file(token_file, "resolve service token")?.into();
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "cannot initialise the Kleis client".to_owned())?;
        Ok(Self {
            client,
            endpoint,
            service_token,
            inflight: Arc::new(Semaphore::new(DEFAULT_MAX_RESOLVES)),
            negative: Arc::default(),
            negative_ttl: DEFAULT_NEGATIVE_TTL,
        })
    }

    /// Cap concurrent resolver calls and set how long a rejected bearer is remembered (zero: never).
    pub fn with_limits(mut self, max_resolves: usize, negative_ttl: Duration) -> Self {
        self.inflight = Arc::new(Semaphore::new(max_resolves.max(1)));
        self.negative = Arc::default();
        self.negative_ttl = negative_ttl;
        self
    }

    fn negative_cached(&self, digest: &[u8; 32]) -> bool {
        let mut cache = self.negative.lock();
        match cache.get(digest) {
            Some(at) if at.elapsed() < self.negative_ttl => true,
            Some(_) => {
                cache.remove(digest);
                false
            }
            None => false,
        }
    }

    fn remember_invalid(&self, digest: [u8; 32]) {
        if self.negative_ttl.is_zero() {
            return;
        }
        let mut cache = self.negative.lock();
        if cache.len() >= MAX_NEGATIVE_ENTRIES {
            let ttl = self.negative_ttl;
            cache.retain(|_, at| at.elapsed() < ttl);
        }
        if cache.len() < MAX_NEGATIVE_ENTRIES {
            cache.insert(digest, Instant::now());
        }
    }

    /// Resolve the request's `Authorization: Bearer` key. Only Kleis-issued keys pass; anything
    /// else (a forge token, a Basic credential, garbage) is refused.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthFailure> {
        let fail = |status, reason| AuthFailure { status, reason };
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let value = values
            .next()
            .and_then(|h| h.to_str().ok())
            .ok_or_else(|| fail(401, "no_bearer"))?;
        let (scheme, key) = value.split_once(' ').ok_or_else(|| fail(401, "bad_bearer"))?;
        if values.next().is_some()
            || !scheme.eq_ignore_ascii_case("bearer")
            || key.is_empty()
            || key.len() > MAX_BEARER_BYTES
            || !key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(fail(401, "bad_bearer"));
        }
        let digest: [u8; 32] = Sha256::digest(key.as_bytes()).into();
        if self.negative_cached(&digest) {
            return Err(fail(401, "invalid_key"));
        }
        // Fail closed and cheap: a full resolver lane sheds the request instead of queueing it.
        let _lane = self
            .inflight
            .clone()
            .try_acquire_owned()
            .map_err(|_| fail(503, "resolver_busy"))?;
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(self.service_token.as_ref())
            .json(&serde_json::json!({ "key": key }))
            .send()
            .await
            .map_err(|_| fail(503, "resolver_unavailable"))?;
        match response.status().as_u16() {
            200 => {}
            429 => return Err(fail(429, "resolver_rate_limited")),
            _ => return Err(fail(503, "resolver_unavailable")),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| fail(503, "resolver_unavailable"))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_RESOLVE_RESPONSE_BYTES {
                return Err(fail(503, "resolver_unavailable"));
            }
            body.extend_from_slice(&chunk);
        }
        let resolved: Resolution =
            serde_json::from_slice(&body).map_err(|_| fail(503, "resolver_unavailable"))?;
        if !resolved.valid {
            self.remember_invalid(digest);
            return Err(fail(401, "invalid_key"));
        }
        let tenant = resolved
            .tenant
            .filter(|t| is_identifier(t))
            .ok_or_else(|| fail(503, "resolver_unavailable"))?;
        Ok(Caller {
            tenant,
            subject: resolved.subject.filter(|s| !s.is_empty()),
            key_id: resolved
                .key_id
                .filter(|id| !id.is_empty())
                .ok_or_else(|| fail(503, "resolver_unavailable"))?,
            scopes: resolved.scopes.ok_or_else(|| fail(503, "resolver_unavailable"))?,
        })
    }
}

/// Require exactly one git lease scope and that it names `(tenant, repo, work_order)`.
pub fn check_lease(caller: &Caller, tenant: &str, repo: &str, work_order: &str) -> Result<(), AuthFailure> {
    let fail = |reason| AuthFailure { status: 403, reason };
    if caller.tenant != tenant {
        return Err(fail("tenant_mismatch"));
    }
    let mut leases = caller.scopes.iter().filter(|s| s.starts_with(LEASE_SCOPE_PREFIX));
    let lease = leases.next().ok_or_else(|| fail("no_lease"))?;
    if leases.next().is_some() {
        return Err(fail("ambiguous_lease"));
    }
    let expected = lease_scope(tenant, repo, work_order).ok_or_else(|| fail("lease_mismatch"))?;
    if *lease != expected {
        return Err(fail("lease_mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_scope_matches_the_documented_construction() {
        // printf 'tenant-a\0repo-1\0wo-1' | sha256sum
        assert_eq!(
            lease_scope("tenant-a", "repo-1", "wo-1").as_deref(),
            Some("git:lease:5e80c7b12c79d2613800aaafb2428d233de6ea650876e87184dba570aa7aa446")
        );
        assert_ne!(
            lease_scope("tenant-a", "repo-1", "wo-2"),
            lease_scope("tenant-a", "repo-1", "wo-1")
        );
        assert_ne!(
            lease_scope("tenant-a", "repo-2", "wo-1"),
            lease_scope("tenant-a", "repo-1", "wo-1")
        );
        assert_ne!(
            lease_scope("tenant-b", "repo-1", "wo-1"),
            lease_scope("tenant-a", "repo-1", "wo-1")
        );
        // The NUL separator makes the claim unambiguous.
        assert_ne!(lease_scope("a", "bc", "d"), lease_scope("ab", "c", "d"));
        assert_eq!(lease_scope("a/b", "c", "d"), None);
        assert_eq!(lease_scope("a", "", "d"), None);
    }

    fn caller(scopes: Vec<String>) -> Caller {
        Caller {
            tenant: "tenant-a".into(),
            subject: None,
            key_id: "k1".into(),
            scopes,
        }
    }

    #[test]
    fn check_lease_requires_exactly_one_matching_scope() {
        let good = lease_scope("tenant-a", "repo-1", "wo-1").unwrap();
        let other = lease_scope("tenant-a", "repo-1", "wo-2").unwrap();
        assert_eq!(
            check_lease(&caller(vec![good.clone()]), "tenant-a", "repo-1", "wo-1"),
            Ok(())
        );
        assert_eq!(
            check_lease(
                &caller(vec!["nodes:write".into(), good.clone()]),
                "tenant-a",
                "repo-1",
                "wo-1"
            ),
            Ok(())
        );
        let reason = |c: Caller, t: &str, r: &str, w: &str| check_lease(&c, t, r, w).unwrap_err().reason;
        assert_eq!(reason(caller(vec![]), "tenant-a", "repo-1", "wo-1"), "no_lease");
        assert_eq!(
            reason(
                caller(vec!["nodes:lease:abc".into()]),
                "tenant-a",
                "repo-1",
                "wo-1"
            ),
            "no_lease"
        );
        assert_eq!(
            reason(caller(vec![other.clone()]), "tenant-a", "repo-1", "wo-1"),
            "lease_mismatch"
        );
        assert_eq!(
            reason(caller(vec![good.clone()]), "tenant-a", "repo-2", "wo-1"),
            "lease_mismatch"
        );
        assert_eq!(
            reason(caller(vec![good.clone(), other]), "tenant-a", "repo-1", "wo-1"),
            "ambiguous_lease"
        );
        assert_eq!(
            reason(caller(vec![good]), "tenant-b", "repo-1", "wo-1"),
            "tenant_mismatch"
        );
    }

    #[test]
    fn secret_files_must_be_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "s3cret\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_secret_file(&path, "token").unwrap_err();
        assert!(err.contains("0600") && !err.contains("s3cret"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&path, "token").unwrap(), "s3cret");
        std::fs::write(&path, "").unwrap();
        assert!(read_secret_file(&path, "token").is_err());
        std::fs::write(&path, "x".repeat(2000)).unwrap();
        assert!(read_secret_file(&path, "token").unwrap_err().contains("1 KiB"));
    }

    #[test]
    fn resolver_endpoint_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t");
        std::fs::write(&path, "svc").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        for bad in [
            "http://kleis.example/v1/keys.resolve",
            "https://u:p@kleis.example/v1/keys.resolve",
            "https://kleis.example/v1/keys.resolve?x=1",
            "https://kleis.example/other",
            "ftp://kleis.example/v1/keys.resolve",
        ] {
            assert!(Resolver::from_token_file(bad, &path).is_err(), "{bad}");
        }
        assert!(Resolver::from_token_file("https://kleis.example/v1/keys.resolve", &path).is_ok());
        assert!(Resolver::from_token_file("http://127.0.0.1:9/v1/keys.resolve", &path).is_ok());
        let debug = format!(
            "{:?}",
            Resolver::from_token_file("http://127.0.0.1:9/v1/keys.resolve", &path).unwrap()
        );
        assert!(!debug.contains("svc"), "{debug}");
    }
}

#[cfg(test)]
mod negative_cache_tests {
    use super::*;

    fn resolver(ttl: Duration) -> Resolver {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t");
        std::fs::write(&path, "svc").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Resolver::from_token_file("http://127.0.0.1:9/v1/keys.resolve", &path)
            .unwrap()
            .with_limits(2, ttl)
    }

    #[test]
    fn rejected_digests_expire_and_the_table_is_bounded() {
        let r = resolver(Duration::from_millis(60));
        let digest: [u8; 32] = Sha256::digest(b"bad").into();
        assert!(!r.negative_cached(&digest));
        r.remember_invalid(digest);
        assert!(r.negative_cached(&digest));
        std::thread::sleep(Duration::from_millis(90));
        assert!(!r.negative_cached(&digest), "entry outlived its TTL");
        for i in 0..(MAX_NEGATIVE_ENTRIES + 50) {
            r.remember_invalid(Sha256::digest(i.to_string().as_bytes()).into());
        }
        assert!(r.negative.lock().len() <= MAX_NEGATIVE_ENTRIES);
    }

    #[test]
    fn a_zero_ttl_disables_the_cache() {
        let r = resolver(Duration::ZERO);
        let digest: [u8; 32] = Sha256::digest(b"bad").into();
        r.remember_invalid(digest);
        assert!(!r.negative_cached(&digest));
    }
}
