//! Error type for the chaos crate.

use thiserror::Error;

/// Everything that can go wrong in the data plane, control plane and kinds.
#[derive(Debug, Error)]
pub enum ChaosError {
    #[error("proxy not found: {0}")]
    ProxyNotFound(String),
    #[error("toxic not found: {0}")]
    ToxicNotFound(String),
    #[error("toxic already exists: {0}")]
    ToxicExists(String),
    #[error("proxy already exists: {0}")]
    ProxyExists(String),
    #[error("bind error on {addr}: {source}")]
    Bind {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("upstream connection error to {addr}: {source}")]
    Upstream {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("invalid spec: {0}")]
    InvalidSpec(String),
    #[error("invalid toxic attribute: {0}")]
    InvalidAttr(String),
    #[error("{target} request failed: {detail}")]
    Target { target: &'static str, detail: String },
}
