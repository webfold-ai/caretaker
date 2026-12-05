//! Template substitution errors.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum OssfError {
    #[error("missing substitution key: {0}")]
    MissingKey(String),

    #[error("unresolved template placeholder {placeholder} after substitution in {path}")]
    UnresolvedPlaceholder { placeholder: String, path: String },

    #[error("invalid identity: {field} {reason}")]
    InvalidIdentity { field: &'static str, reason: String },

    #[error("code owners list is empty — the ruleset requires code-owner review")]
    EmptyCodeOwners,

    #[error("only {0} code owner(s) listed — need at least 2 so an authoring owner can never be locked out; and never list bot accounts")]
    TooFewCodeOwners(u32),

    #[error("forge: {0}")]
    Forge(#[from] caretaker_forge::ForgeError),

    #[error("forge adapter does not support file operations: {0}")]
    Unsupported(String),

    #[error("{0}")]
    Other(String),
}

impl From<serde_json::Error> for OssfError {
    fn from(e: serde_json::Error) -> Self {
        Self::Other(format!("json: {e}"))
    }
}

impl From<reqwest::Error> for OssfError {
    fn from(e: reqwest::Error) -> Self {
        Self::Other(format!("http: {e}"))
    }
}
