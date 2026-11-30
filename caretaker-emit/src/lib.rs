//! `caretaker-emit` — single-source emit helper for Webfold's HMAC-signed
//! caretakerd evidence pipeline.
//!
//! Three Webfold surfaces currently emit `PrTriageEvent`-shaped bodies to
//! `caretakerd`'s `/integrations/pr-triage/events` endpoint:
//!
//! | Surface                          | Pre-this-crate form                 |
//! |----------------------------------|--------------------------------------|
//! | `webfold ci emit-pr-triage`     | `src/cmd/ci.rs::emit_pr_triage`       |
//! | `webfold-parallel`              | `crates/webfold-parallel/src/main.rs::emit_caretakerd` |
//! | `caretaker-incumbent-watch`     | `src/caretakerd_emit.rs::emit`       |
//!
//! All three did roughly the same thing — build a JSON body, HMAC-SHA256
//! it, POST to the endpoint — with three different delivery-id generators,
//! three different error types, and (critically) three different bodies:
//! webfold-ci uses hashtrinity's `SyntaxTerm::Bu` for canonical field
//! ordering; the other two use `serde_json::json!` which produces
//! non-canonical byte order between runs (JSON object key order is
//! unspecified). This breaks HMAC reproducibility: the same logical event
//! produces different signatures across emitters.
//!
//! `caretaker-emit` is the single source of truth. It serialises closed-
//! list fields in caretakers's expected order via `serde_json::Map`
//! (which preserves insertion order) so all three callers produce
//! byte-identical bodies for the same logical event.
//!
//! Wire format (the closed list caretakers enforces, mirrored here):
//!
//! ```text
//!   POST /integrations/pr-triage/events
//!   Headers:
//!     X-Webfold-Signature: <hex HMAC-SHA256 of the body bytes>
//!     X-Webfold-Delivery:  d-[a-z0-9]{8,32}
//!     Content-Type:        application/json
//!   Body (JSON):
//!     "repository": OWNER/NAME
//!     "pr": N
//!     "head": hex sha
//!     "verdict": "green" | "failures" | "open-comments" | "pending" | "out-of-sync" | "error"
//!     "action":  "none" | "pushed-fix" | "replied" | "rerun-infra"
//!     "escalate": "product-call" | "security-path" | "merge-request" | "triage-limit"  (optional)
//!     "delivery": "d-XXXXXXXX"
//!     "timestamp": RFC3339
//! ```
//!
//! Caller-supplied extras (e.g. `webfold-parallel`'s `agents`/`strategy`/
//! `final_chars`) go in the body alongside the closed list — caretakers
//! ignores unknown fields, so domain-specific extensions don't break the
//! receiver.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::Client;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

// ── Closed-list enums (mirror caretakerd's PrTriageEvent schema exactly) ──

/// Verdict names — MUST match caretakerd's `PrTriageEvent::Verdict` exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Green,
    Failures,
    OpenComments,
    Pending,
    OutOfSync,
    Error,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Green => "green",
            Verdict::Failures => "failures",
            Verdict::OpenComments => "open-comments",
            Verdict::Pending => "pending",
            Verdict::OutOfSync => "out-of-sync",
            Verdict::Error => "error",
        }
    }
    // Returns `Option`, not `Result`: an unknown label is "not one of these", not an error.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "green" => Verdict::Green,
            "failures" => Verdict::Failures,
            "open-comments" => Verdict::OpenComments,
            "pending" => Verdict::Pending,
            "out-of-sync" => Verdict::OutOfSync,
            "error" => Verdict::Error,
            _ => return None,
        })
    }
    /// All valid verdict names, in the order caretakers docs list them.
    pub const ALL: &'static [&'static str] = &[
        "green",
        "failures",
        "open-comments",
        "pending",
        "out-of-sync",
        "error",
    ];
}

/// Action names — MUST match caretakerd's `PrTriageEvent::Action` exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    PushedFix,
    Replied,
    RerunInfra,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::None => "none",
            Action::PushedFix => "pushed-fix",
            Action::Replied => "replied",
            Action::RerunInfra => "rerun-infra",
        }
    }
    // Returns `Option`, not `Result`: an unknown label is "not one of these", not an error.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Action::None,
            "pushed-fix" => Action::PushedFix,
            "replied" => Action::Replied,
            "rerun-infra" => Action::RerunInfra,
            _ => return None,
        })
    }
    pub const ALL: &'static [&'static str] = &["none", "pushed-fix", "replied", "rerun-infra"];
}

/// Escalation reason — optional. `None` means no escalation needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escalation {
    ProductCall,
    SecurityPath,
    MergeRequest,
    TriageLimit,
}

impl Escalation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Escalation::ProductCall => "product-call",
            Escalation::SecurityPath => "security-path",
            Escalation::MergeRequest => "merge-request",
            Escalation::TriageLimit => "triage-limit",
        }
    }
    pub const ALL: &'static [&'static str] =
        &["product-call", "security-path", "merge-request", "triage-limit"];

    /// Parse from the wire form. Returns `None` if `s` is not one of the
    /// closed list — callers can then either surface a usage error or treat
    /// unknown values as `None` (the caretakers-evidence validator will
    /// reject the latter with a 400).
    // Returns `Option`, not `Result`: an unknown label is "not one of these", not an error.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "product-call" => Some(Escalation::ProductCall),
            "security-path" => Some(Escalation::SecurityPath),
            "merge-request" => Some(Escalation::MergeRequest),
            "triage-limit" => Some(Escalation::TriageLimit),
            _ => None,
        }
    }
}

// ── Event builder ──────────────────────────────────────────────────────────

/// The closed-list portion of a `PrTriageEvent` plus optional extras.
///
/// `extras` are serialised as raw JSON fields alongside the closed-list
/// fields. caretakerd's strict schema ignores them, so callers can attach
/// domain-specific data without breaking the receiver.
#[derive(Debug, Clone)]
pub struct Event<'a> {
    pub repository: &'a str,
    pub pr: u64,
    pub head: &'a str,
    pub verdict: Verdict,
    pub action: Action,
    pub escalate: Option<Escalation>,
    pub delivery: String,
    pub timestamp: DateTime<Utc>,
    /// Domain-specific extras, serialised as raw JSON values alongside the
    /// closed list. Keys that conflict with closed-list names are an error.
    pub extras: Vec<(&'a str, serde_json::Value)>,
}

impl<'a> Event<'a> {
    /// Render the event body to canonical JSON bytes.
    ///
    /// Closed-list fields come first, in caretakerd's expected order. Extras
    /// follow, in the order the caller supplied them. The map insertion
    /// order is preserved by `serde_json::Map`, so the byte sequence is
    /// deterministic across runs and across crates (same logical event →
    /// same bytes → same HMAC).
    pub fn render_body(&self) -> Result<Vec<u8>> {
        use serde_json::json;
        let mut body = serde_json::Map::new();
        body.insert("repository".into(), json!(self.repository));
        body.insert("pr".into(), json!(self.pr));
        body.insert("head".into(), json!(self.head));
        body.insert("verdict".into(), json!(self.verdict.as_str()));
        body.insert("action".into(), json!(self.action.as_str()));
        if let Some(e) = self.escalate {
            body.insert("escalate".into(), json!(e.as_str()));
        }
        body.insert("delivery".into(), json!(self.delivery));
        body.insert("timestamp".into(), json!(self.timestamp.to_rfc3339()));
        let closed_keys = [
            "repository",
            "pr",
            "head",
            "verdict",
            "action",
            "escalate",
            "delivery",
            "timestamp",
        ];
        for (k, v) in &self.extras {
            if closed_keys.contains(k) {
                anyhow::bail!("extra field {k:?} collides with closed-list field name");
            }
            body.insert((*k).to_string(), (*v).clone());
        }
        let body_str = serde_json::to_string(&serde_json::Value::Object(body))?;
        Ok(body_str.into_bytes())
    }

    /// Render, sign, POST. The one-call convenience. Returns the
    /// caretakerd HTTP status code (2xx on success, anything else on
    /// rejection) and the response body for diagnostics.
    pub async fn emit(&self, caretakerd_url: &str, secret: &str) -> Result<(u16, String)> {
        let body_bytes = self.render_body()?;
        let sig = sign(secret, &body_bytes)?;
        let url = format!(
            "{}/integrations/pr-triage/events",
            caretakerd_url.trim_end_matches('/')
        );
        let client = Client::new();
        let res = client
            .post(&url)
            .header("X-Webfold-Signature", sig)
            .header("X-Webfold-Delivery", &self.delivery)
            .header("Content-Type", "application/json")
            .body(body_bytes)
            .send()
            .await
            .with_context(|| format!("caretakerd send to {url}"))?;
        let status = res.status().as_u16();
        let body = res.text().await.unwrap_or_default();
        Ok((status, body))
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────

/// HMAC-SHA256 over `body`, hex-encoded. Matches caretakerd's verifier
/// shape (`hmac_sha256_hex`).
pub fn sign(secret: &str, body: &[u8]) -> Result<String> {
    if secret.len() < 32 {
        anyhow::bail!("shared secret must be ≥32 bytes (got {})", secret.len());
    }
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|e| anyhow::anyhow!("hmac key init: {e}"))?;
    mac.update(body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Generate a fresh delivery id matching caretakerd's regex:
/// `d-[a-z0-9]{8,32}`.
pub fn new_delivery() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h: u64 = 0xcbf29ce484222325;
    for byte in (nanos ^ (counter as u128)).to_le_bytes() {
        h ^= byte as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("d-{:08x}", h as u32)
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> Event<'static> {
        Event {
            repository: "TWN-Systems/webfold-coding-agent",
            pr: 42,
            head: "0123456789abcdef0123456789abcdef01234567",
            verdict: Verdict::Failures,
            action: Action::PushedFix,
            escalate: None,
            delivery: "d-abc12345".into(),
            timestamp: DateTime::parse_from_rfc3339("2026-09-30T10:00:00+00:00")
                .unwrap()
                .with_timezone(&Utc),
            extras: vec![],
        }
    }

    #[test]
    fn body_is_canonical_json() {
        let body = sample_event().render_body().unwrap();
        let s = std::str::from_utf8(&body).unwrap();
        assert!(s.starts_with("{"));
        assert!(s.ends_with("}"));
        assert!(s.contains("\"repository\":\"TWN-Systems/webfold-coding-agent\""));
        assert!(s.contains("\"verdict\":\"failures\""));
        assert!(s.contains("\"action\":\"pushed-fix\""));
        assert!(s.contains("\"delivery\":\"d-abc12345\""));
    }

    #[test]
    fn body_omits_escalate_when_none() {
        let body = sample_event().render_body().unwrap();
        let s = std::str::from_utf8(&body).unwrap();
        assert!(!s.contains("escalate"), "escalate must be omitted when None");
    }

    #[test]
    fn body_includes_escalate_when_set() {
        let mut e = sample_event();
        e.escalate = Some(Escalation::MergeRequest);
        let body = e.render_body().unwrap();
        let s = std::str::from_utf8(&body).unwrap();
        assert!(s.contains("\"escalate\":\"merge-request\""));
    }

    #[test]
    fn extras_appear_after_closed_list() {
        let mut e = sample_event();
        e.extras = vec![
            ("agents", serde_json::json!(3)),
            ("strategy", serde_json::json!("vote")),
        ];
        let body = e.render_body().unwrap();
        let s = std::str::from_utf8(&body).unwrap();
        // Find the end of the timestamp field — closing quote of its value.
        // Pattern matches the closing `"` of the timestamp string value,
        // not the colon. Robust against timestamp format changes.
        let ts_end = s
            .find("\"timestamp\":\"")
            .and_then(|i| s[i + 13..].find('"').map(|j| i + 13 + j + 1))
            .expect("timestamp field present");
        let agents_pos = s.find("\"agents\":").expect("agents field present");
        assert!(
            agents_pos > ts_end,
            "extras must follow closed list (ts_end={ts_end}, agents={agents_pos})"
        );
    }

    #[test]
    fn extra_colliding_with_closed_list_rejected() {
        let mut e = sample_event();
        e.extras = vec![("verdict", serde_json::json!("override"))];
        let err = e.render_body().unwrap_err().to_string();
        assert!(err.contains("collides"), "{err}");
    }

    #[test]
    fn render_body_is_deterministic() {
        // The same logical event must produce byte-identical output every
        // time — the HMAC binds exactly the bytes caretakers receives.
        let b1 = sample_event().render_body().unwrap();
        let b2 = sample_event().render_body().unwrap();
        assert_eq!(b1, b2);
    }

    #[test]
    fn sign_produces_64_hex_chars() {
        let sig = sign("this-is-a-32-byte-secret-1234567890", b"hello").unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sign_rejects_short_secret() {
        let err = sign("too-short", b"hello").unwrap_err().to_string();
        assert!(err.contains("≥32 bytes"), "{err}");
    }

    #[test]
    fn delivery_id_matches_caretakerd_regex() {
        for _ in 0..100 {
            let d = new_delivery();
            assert!(d.starts_with("d-"), "{d}");
            assert!(d.len() >= 10 && d.len() <= 34, "{d}");
            assert!(
                d[2..]
                    .chars()
                    .all(|c| c.is_ascii_digit() || (c.is_ascii_lowercase() && !c.is_ascii_uppercase())),
                "{d}"
            );
        }
    }

    #[test]
    fn delivery_ids_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(new_delivery()), "duplicate delivery id");
        }
    }

    #[test]
    fn verdict_round_trip() {
        for v in [
            Verdict::Green,
            Verdict::Failures,
            Verdict::OpenComments,
            Verdict::Pending,
            Verdict::OutOfSync,
            Verdict::Error,
        ] {
            assert_eq!(Verdict::from_str(v.as_str()), Some(v));
        }
        assert_eq!(Verdict::from_str("bogus"), None);
    }

    #[test]
    fn action_round_trip() {
        for a in [
            Action::None,
            Action::PushedFix,
            Action::Replied,
            Action::RerunInfra,
        ] {
            assert_eq!(Action::from_str(a.as_str()), Some(a));
        }
    }

    #[test]
    fn sign_is_deterministic() {
        let secret = "this-is-a-32-byte-secret-1234567890";
        let body = b"hello world";
        let s1 = sign(secret, body).unwrap();
        let s2 = sign(secret, body).unwrap();
        assert_eq!(s1, s2);
    }

    #[test]
    fn different_secret_changes_signature() {
        let body = b"hello world";
        let s1 = sign("this-is-a-32-byte-secret-1234567890", body).unwrap();
        let s2 = sign("another-32-byte-secret-1234567890abcde", body).unwrap();
        assert_ne!(s1, s2);
    }
}
