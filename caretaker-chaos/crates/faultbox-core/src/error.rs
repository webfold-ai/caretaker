//! Error types for faultbox-core.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FaultboxError {
    #[error("proxy not found: {0}")]
    ProxyNotFound(String),

    #[error("toxic not found: {0}")]
    ToxicNotFound(String),

    #[error("proxy already exists: {0}")]
    ProxyExists(String),

    #[error("bind error on {addr}: {source}")]
    Bind { addr: String, #[source] source: Box<dyn std::error::Error + Send + Sync> },

    #[error("upstream connection error to {addr}: {source}")]
    Upstream { addr: String, #[source] source: std::io::Error },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("invalid toxic spec: {0}")]
    InvalidSpec(String),

    #[error("invalid toxic attribute: {0}")]
    InvalidAttr(String),

    #[error("toxic not yet implemented: {0}")]
    NotImplemented(String),
}
