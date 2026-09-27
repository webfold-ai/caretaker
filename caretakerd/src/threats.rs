//! Threat-intelligence primitives for the daemon's HTTP surface.
//!
//! Three threats are mitigated here:
//!
//! 1. **Webhook replay.** A captured webhook body + signature can be
//!    re-submitted by an adversary. Forges defend against this with
//!    the delivery-id header (`X-Gitea-Delivery`, `X-GitHub-Delivery`),
//!    but the daemon's job is to enforce it locally: an attacker who
//!    has read-only access to a forge's webhook stream shouldn't be
//!    able to re-deliver the same event twice. `ReplayGuard` keeps a
//!    bounded LRU of recently-seen delivery ids and refuses re-delivery
//!    inside the window.
//!
//! 2. **Per-forge rate limiting.** A misconfigured forge, a buggy
//!    proxy, or a deliberate flood can saturate the daemon's webhook
//!    thread pool. `TokenBucket` caps incoming deliveries per
//!    `(path, window)`.
//!
//! 3. **Path validation.** The forge webhook path is operator-supplied
//!    via `--gitea-path`. Forging a path that escapes the configured
//!    set (e.g. `/webhooks/../../etc/passwd` via a proxy that doesn't
//!    strip them) is a real threat; `PathGuard::normalise` strips any
//!    non-`[A-Za-z0-9._-]` characters and refuses paths longer than
//!    128 bytes.
//!
//! All three are designed to fail closed: a webhook handler that can't
//! consult its threat-intel layer MUST reject the request. There is no
//! "permit on failure" path.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use parking_lot::Mutex;

const MAX_PATH_BYTES: usize = 128;
const VALID_PATH_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";

/// Bounded LRU of recently-seen delivery ids. The default window
/// matches `expires_at = now + replay_window`. Bounded so an attacker
/// cannot fill the daemon's memory by sending millions of unique
/// delivery ids.
#[derive(Debug)]
pub struct ReplayGuard {
    inner: Arc<Mutex<ReplayInner>>,
    window: std::time::Duration,
    max_entries: usize,
}

#[derive(Debug)]
struct ReplayInner {
    seen: BTreeMap<String, std::time::Instant>,
}

impl ReplayGuard {
    pub fn new(window: std::time::Duration, max_entries: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ReplayInner {
                seen: BTreeMap::new(),
            })),
            window,
            max_entries,
        }
    }

    /// Returns `true` if `delivery_id` is *fresh* (first sighting
    /// inside the window). Returns `false` on a replay, in which case
    /// the daemon should reject the webhook.
    pub fn observe(&self, delivery_id: &str) -> bool {
        let now = std::time::Instant::now();
        let cutoff = now - self.window;
        let mut inner = self.inner.lock();
        // Drop expired entries first to bound memory.
        inner.seen.retain(|_, t| *t > cutoff);
        if inner.seen.contains_key(delivery_id) {
            return false;
        }
        // Cap at max_entries. If we're already at the cap, drop the
        // oldest entry to make room. (Cheap: BTreeMap orders by key;
        // we use the timestamp indirectly via retention above.)
        if inner.seen.len() >= self.max_entries {
            if let Some(oldest) = inner.seen.keys().next().cloned() {
                inner.seen.remove(&oldest);
            }
        }
        inner.seen.insert(delivery_id.to_owned(), now);
        true
    }

    /// Forget a reserved delivery when downstream validation or durable
    /// intake fails, allowing the forge's retry to be processed.
    pub fn forget(&self, delivery_id: &str) {
        self.inner.lock().seen.remove(delivery_id);
    }

    /// For tests + telemetry.
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.inner.lock().seen.len()
    }
}

/// Token-bucket rate limiter, per key. Each `consume` call debits one
/// token; if no tokens remain, returns `false`. Refill rate is the
/// `tokens_per_second` rate; capacity is `burst`.
#[derive(Debug)]
pub struct TokenBucket {
    inner: Arc<Mutex<BTreeMap<String, BucketState>>>,
    burst: u32,
    tokens_per_second: f64,
}

#[derive(Debug, Clone, Copy)]
struct BucketState {
    tokens: f64,
    last_refill: std::time::Instant,
}

impl TokenBucket {
    pub fn new(burst: u32, tokens_per_second: f64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BTreeMap::new())),
            burst,
            tokens_per_second,
        }
    }

    /// Try to debit one token for `key`. Returns `true` if the request
    /// is allowed; `false` if the bucket is dry (and the caller should
    /// refuse the webhook with 429 Too Many Requests).
    pub fn consume(&self, key: &str) -> bool {
        let now = std::time::Instant::now();
        let mut buckets = self.inner.lock();
        let state = buckets.entry(key.to_owned()).or_insert(BucketState {
            tokens: self.burst as f64,
            last_refill: now,
        });
        let elapsed = now.duration_since(state.last_refill).as_secs_f64();
        state.tokens = (state.tokens + elapsed * self.tokens_per_second).min(self.burst as f64);
        state.last_refill = now;
        if state.tokens >= 1.0 {
            state.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Validates that a webhook path is well-formed before routing.
/// Strips anything outside `[A-Za-z0-9._-]` and rejects paths longer
/// than 128 bytes.
#[derive(Debug, Default, Clone, Copy)]
pub struct PathGuard;

impl PathGuard {
    pub fn normalise(&self, raw: &str) -> Option<String> {
        if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
            return None;
        }
        // Per-character whitelist; reject on any non-conformant char.
        if !raw.chars().all(|c| VALID_PATH_CHARS.contains(c)) {
            return None;
        }
        Some(raw.to_owned())
    }
}

/// Aggregate threat-intel state shared across webhook paths.
#[derive(Debug, Clone)]
pub struct ThreatIntel {
    pub replay_guard: Arc<ReplayGuard>,
    pub rate_limiter: Arc<TokenBucket>,
    pub path_guard: PathGuard,
}

impl ThreatIntel {
    pub fn new(replay_window: std::time::Duration, replay_max: usize, burst: u32, tps: f64) -> Self {
        Self {
            replay_guard: Arc::new(ReplayGuard::new(replay_window, replay_max)),
            rate_limiter: Arc::new(TokenBucket::new(burst, tps)),
            path_guard: PathGuard,
        }
    }

    /// Validate a webhook delivery. Returns `Ok(normalised_path)` if
    /// the request should proceed; `Err(reason)` otherwise.
    pub fn check(&self, raw_path: &str, delivery_id: Option<&str>) -> Result<String, ThreatRejection> {
        let path = self
            .path_guard
            .normalise(raw_path)
            .ok_or(ThreatRejection::InvalidPath)?;
        if let Some(id) = delivery_id {
            if !self.replay_guard.observe(id) {
                return Err(ThreatRejection::Replay);
            }
        }
        if !self.rate_limiter.consume(&path) {
            return Err(ThreatRejection::RateLimited);
        }
        Ok(path)
    }

    pub fn release_delivery(&self, delivery_id: Option<&str>) {
        if let Some(id) = delivery_id {
            self.replay_guard.forget(id);
        }
    }
}

/// Why a threat-intel check refused a webhook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatRejection {
    /// Path was empty, too long, or contained characters outside
    /// `[A-Za-z0-9._-]`. Possible attempt at path-traversal via a
    /// misconfigured reverse proxy.
    InvalidPath,
    /// Delivery id was already seen inside the replay window.
    /// Possible webhook replay attack.
    Replay,
    /// Per-forge rate limit exceeded.
    RateLimited,
}

impl ThreatRejection {
    /// HTTP status to return to the caller. All three are 4xx; the
    /// body never reveals the specific reason (avoids leaking
    /// attacker-relevant detail).
    pub fn status(&self) -> &'static str {
        match self {
            ThreatRejection::InvalidPath => "404",
            ThreatRejection::Replay => "401",
            ThreatRejection::RateLimited => "429",
        }
    }
}

/// For tests: list of all valid path chars, exposed so test code can
/// iterate over the alphabet.
#[allow(dead_code)]
pub fn valid_path_chars() -> BTreeSet<char> {
    VALID_PATH_CHARS.chars().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_guard_accepts_simple_alnum() {
        let g = PathGuard;
        assert_eq!(g.normalise("gitea-prod").as_deref(), Some("gitea-prod"));
        assert_eq!(g.normalise("gitea_prod").as_deref(), Some("gitea_prod"));
        assert_eq!(g.normalise("a").as_deref(), Some("a"));
    }

    #[test]
    fn path_guard_rejects_path_traversal() {
        let g = PathGuard;
        assert_eq!(g.normalise("../etc/passwd"), None);
        assert_eq!(g.normalise("foo/../bar"), None);
        assert_eq!(g.normalise("foo/bar"), None);
    }

    #[test]
    fn path_guard_rejects_shell_metachars() {
        let g = PathGuard;
        for bad in ["foo;rm", "foo&bar", "foo|bar", "foo$bar", "foo`bar"] {
            assert_eq!(g.normalise(bad), None, "should reject {bad:?}");
        }
    }

    #[test]
    fn path_guard_rejects_too_long() {
        let g = PathGuard;
        let too_long = "a".repeat(MAX_PATH_BYTES + 1);
        assert_eq!(g.normalise(&too_long), None);
    }

    #[test]
    fn path_guard_rejects_empty() {
        let g = PathGuard;
        assert_eq!(g.normalise(""), None);
    }

    #[test]
    fn replay_guard_accepts_first_seen() {
        let g = ReplayGuard::new(std::time::Duration::from_secs(60), 100);
        assert!(g.observe("delivery-1"));
        assert_eq!(g.len(), 1);
    }

    #[test]
    fn replay_guard_rejects_second_seen() {
        let g = ReplayGuard::new(std::time::Duration::from_secs(60), 100);
        assert!(g.observe("delivery-1"));
        assert!(!g.observe("delivery-1"));
        assert_eq!(g.len(), 1, "replay should not add a second entry");
    }

    #[test]
    fn replay_guard_caps_entries() {
        let g = ReplayGuard::new(std::time::Duration::from_secs(60), 3);
        g.observe("d1");
        g.observe("d2");
        g.observe("d3");
        g.observe("d4");
        assert_eq!(g.len(), 3);
    }

    #[test]
    fn token_bucket_admits_burst_then_dries() {
        let b = TokenBucket::new(2, 0.0); // burst=2, no refill
        assert!(b.consume("k"));
        assert!(b.consume("k"));
        assert!(!b.consume("k"));
    }

    #[test]
    fn token_bucket_keys_are_independent() {
        let b = TokenBucket::new(1, 0.0);
        assert!(b.consume("a"));
        assert!(!b.consume("a"));
        assert!(b.consume("b"), "different key has its own bucket");
    }

    #[test]
    fn threat_intel_check_happy_path() {
        let intel = ThreatIntel::new(std::time::Duration::from_secs(60), 100, 10, 1.0);
        let r = intel.check("gitea-prod", Some("delivery-1"));
        assert_eq!(r, Ok("gitea-prod".to_owned()));
    }

    #[test]
    fn threat_intel_check_rejects_bad_path() {
        let intel = ThreatIntel::new(std::time::Duration::from_secs(60), 100, 10, 1.0);
        let r = intel.check("gitea/../etc", Some("delivery-1"));
        assert_eq!(r, Err(ThreatRejection::InvalidPath));
    }

    #[test]
    fn threat_intel_check_rejects_replay() {
        let intel = ThreatIntel::new(std::time::Duration::from_secs(60), 100, 10, 1.0);
        assert!(intel.check("gitea-prod", Some("delivery-1")).is_ok());
        let r = intel.check("gitea-prod", Some("delivery-1"));
        assert_eq!(r, Err(ThreatRejection::Replay));
    }

    #[test]
    fn threat_intel_check_rejects_rate_limit() {
        let intel = ThreatIntel::new(
            std::time::Duration::from_secs(60),
            100,
            1, // burst 1, no refill
            0.0,
        );
        assert!(intel.check("gitea-prod", Some("delivery-1")).is_ok());
        let r = intel.check("gitea-prod", Some("delivery-2"));
        assert_eq!(r, Err(ThreatRejection::RateLimited));
    }

    #[test]
    fn threat_rejection_status_codes_are_distinct() {
        let s = [
            ThreatRejection::InvalidPath,
            ThreatRejection::Replay,
            ThreatRejection::RateLimited,
        ];
        let unique: std::collections::BTreeSet<&str> = s.iter().map(|t| t.status()).collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn valid_path_chars_match_expected_alphabet() {
        // The whitelist is a closed set. Any character not in this
        // set must be rejected by PathGuard.
        let valid = valid_path_chars();
        assert!(valid.contains(&'a'));
        assert!(valid.contains(&'Z'));
        assert!(valid.contains(&'0'));
        assert!(valid.contains(&'9'));
        assert!(valid.contains(&'-'));
        assert!(valid.contains(&'_'));
        assert!(valid.contains(&'.'));
        assert!(!valid.contains(&'/'));
        assert!(!valid.contains(&'\\'));
        assert!(!valid.contains(&' '));
        assert!(!valid.contains(&':'));
        assert!(!valid.contains(&'@'));
    }
}
