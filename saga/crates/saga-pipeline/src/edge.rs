//! The edge-lb control API, as pure request builders.
//!
//! The pipeline drives the edge through `edge-lb`'s secret-guarded `/control/releases` surface.
//! Building the requests here (no HTTP client) keeps the contract in one tested place: whoever
//! sends them (the intake service today) just executes an [`EdgeRequest`].
//!
//! The paths are `hosting-runtime/crates/edge-lb/src/main.rs`'s routes; a hostname is validated
//! before it is put in a path so a crafted one cannot reach another route.

use serde_json::{json, Value};

/// Header carrying the control secret.
pub const CONTROL_SECRET_HEADER: &str = "x-control-secret";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Delete,
}

/// One HTTP request to the edge control API.
#[derive(Debug, Clone, PartialEq)]
pub struct EdgeRequest {
    pub method: Method,
    pub path: String,
    pub body: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EdgeError {
    #[error("hostname {0:?} is not a valid DNS name")]
    BadHostname(String),
    #[error("target {0:?} must be http://host:port")]
    BadTarget(String),
    #[error("probe path {0:?} must be an absolute path with no whitespace")]
    BadProbePath(String),
    #[error("unit id must not be empty")]
    EmptyUnit,
}

/// A conservative DNS name: lowercase alphanumerics and dashes in dot-separated labels.
#[must_use]
pub fn is_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn host(h: &str) -> Result<&str, EdgeError> {
    is_hostname(h)
        .then_some(h)
        .ok_or_else(|| EdgeError::BadHostname(h.to_string()))
}

fn is_http_target(t: &str) -> bool {
    t.strip_prefix("http://")
        .and_then(|r| r.rsplit_once(':'))
        .is_some_and(|(h, p)| {
            !h.is_empty() && !h.contains('/') && p.parse::<u16>().is_ok_and(|p| p != 0)
        })
}

/// Stage `unit_id` (the artifact digest) under `hostname`, to be served from `target`.
pub fn stage(hostname: &str, unit_id: &str, target: &str) -> Result<EdgeRequest, EdgeError> {
    let hostname = host(hostname)?;
    if unit_id.is_empty() {
        return Err(EdgeError::EmptyUnit);
    }
    if !is_http_target(target) {
        return Err(EdgeError::BadTarget(target.to_string()));
    }
    Ok(EdgeRequest {
        method: Method::Post,
        path: "/control/releases".to_string(),
        body: Some(json!({"hostname": hostname, "unit_id": unit_id, "target": target})),
    })
}

/// Make the edge probe the staged unit at `probe_path` and flip only on a `2xx`.
pub fn probe(hostname: &str, probe_path: &str) -> Result<EdgeRequest, EdgeError> {
    let hostname = host(hostname)?;
    if !probe_path.starts_with('/')
        || probe_path.len() > 512
        || !probe_path.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(EdgeError::BadProbePath(probe_path.to_string()));
    }
    Ok(EdgeRequest {
        method: Method::Post,
        path: format!("/control/releases/{hostname}/probe"),
        body: Some(json!({"path": probe_path})),
    })
}

/// Flip back to the previous release.
pub fn rollback(hostname: &str) -> Result<EdgeRequest, EdgeError> {
    Ok(EdgeRequest {
        method: Method::Post,
        path: format!("/control/releases/{}/rollback", host(hostname)?),
        body: None,
    })
}

/// Take the hostname out of service (a torn-down preview).
pub fn retire(hostname: &str) -> Result<EdgeRequest, EdgeError> {
    Ok(EdgeRequest {
        method: Method::Post,
        path: format!("/control/releases/{}/retire", host(hostname)?),
        body: None,
    })
}

/// Drop a staged release that never went live.
pub fn cancel(hostname: &str) -> Result<EdgeRequest, EdgeError> {
    Ok(EdgeRequest {
        method: Method::Delete,
        path: format!("/control/releases/{}", host(hostname)?),
        body: None,
    })
}

/// What the edge currently serves and has staged.
#[must_use]
pub fn list() -> EdgeRequest {
    EdgeRequest {
        method: Method::Get,
        path: "/control/releases".to_string(),
        body: None,
    }
}

/// The edge's answer to a probe, parsed from its `status` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Live,
    NotReady,
}

/// Parse a `200` probe response body. Anything else is `None` and the caller treats it as a
/// failure rather than guessing.
#[must_use]
pub fn parse_probe_outcome(body: &str) -> Option<ProbeOutcome> {
    match serde_json::from_str::<Value>(body)
        .ok()?
        .get("status")?
        .as_str()?
    {
        "live" => Some(ProbeOutcome::Live),
        "not_ready" => Some(ProbeOutcome::NotReady),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    #[test]
    fn requests_match_the_edge_routes() {
        let s = stage("site.example.com", "sha256:abc", "http://10.0.0.5:8080").unwrap();
        assert_eq!(
            (s.method, s.path.as_str()),
            (Method::Post, "/control/releases")
        );
        assert_eq!(
            s.body.unwrap(),
            json!({"hostname": "site.example.com", "unit_id": "sha256:abc", "target": "http://10.0.0.5:8080"})
        );
        let p = probe("site.example.com", "/healthz").unwrap();
        assert_eq!(p.path, "/control/releases/site.example.com/probe");
        assert_eq!(p.body.unwrap(), json!({"path": "/healthz"}));
        assert_eq!(
            rollback("a.b").unwrap().path,
            "/control/releases/a.b/rollback"
        );
        assert_eq!(retire("a.b").unwrap().path, "/control/releases/a.b/retire");
        let c = cancel("a.b").unwrap();
        assert_eq!(
            (c.method, c.path.as_str()),
            (Method::Delete, "/control/releases/a.b")
        );
        assert_eq!(list().path, "/control/releases");
    }

    #[test]
    fn a_hostname_cannot_reach_another_route() {
        for bad in [
            "",
            "a/b",
            "a b",
            "../x",
            "A.com",
            "a..b",
            "-a.com",
            "a.com/rollback",
            "a.com?x=1",
            "a.com\r\nx: y",
        ] {
            assert!(rollback(bad).is_err(), "{bad:?}");
            assert!(retire(bad).is_err(), "{bad:?}");
            assert!(probe(bad, "/").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn staging_validates_the_unit_and_target() {
        assert_eq!(stage("a.com", "", "http://h:1"), Err(EdgeError::EmptyUnit));
        for bad in [
            "https://h:1",
            "http://h",
            "http://h:0",
            "dialkey://k#s",
            "h:1",
        ] {
            assert!(
                matches!(stage("a.com", "u", bad), Err(EdgeError::BadTarget(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn probe_paths_cannot_smuggle_headers() {
        for bad in ["healthz", "/a b", "/x\r\nHost: evil", ""] {
            assert!(
                matches!(probe("a.com", bad), Err(EdgeError::BadProbePath(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn preview_hostnames_from_the_preview_module_are_always_acceptable() {
        let h = crate::preview::hostname("My Site!", "b:Feat/Ünï", "tascloud.dev");
        assert!(is_hostname(&h), "{h}");
        let long = crate::preview::hostname(
            &"x".repeat(100),
            &format!("b:{}", "y".repeat(100)),
            "tascloud.dev",
        );
        assert!(is_hostname(&long), "{long}");
    }

    #[test]
    fn probe_responses_parse() {
        assert_eq!(
            parse_probe_outcome(r#"{"hostname":"a","status":"live"}"#),
            Some(ProbeOutcome::Live)
        );
        assert_eq!(
            parse_probe_outcome(r#"{"status":"not_ready"}"#),
            Some(ProbeOutcome::NotReady)
        );
        assert_eq!(parse_probe_outcome(r#"{"status":"weird"}"#), None);
        assert_eq!(parse_probe_outcome("nope"), None);
    }
}
