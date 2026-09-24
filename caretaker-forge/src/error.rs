//! Adapter-level errors.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ForgeError {
    #[error("webhook signature verification failed: {0}")]
    WebhookSignature(String),

    #[error("missing required header: {0}")]
    MissingHeader(String),

    #[error("provider returned {status}: {body}")]
    Provider { status: u16, body: String },

    #[error("provider returned malformed body: {0}")]
    MalformedBody(String),

    #[error("provider event kind not recognised: {0}")]
    UnknownEventKind(String),

    #[error("rate limited; retry after {seconds}s")]
    RateLimited { seconds: u32 },

    #[error("transient provider error: {0}")]
    Transient(String),

    #[error("permission denied for action: {action} on {resource}")]
    Forbidden { action: String, resource: String },

    #[error("conflicting concurrent state: {0}")]
    Conflict(String),

    #[error("unsupported by this provider (capability={capability})")]
    Unsupported { capability: &'static str },

    #[error("error domain: {0}")]
    Other(String),

    #[error("transport: {0}")]
    Transport(#[from] reqwest::Error),
}

pub type ForgeResult<T> = std::result::Result<T, ForgeError>;
