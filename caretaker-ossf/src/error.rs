//! Template substitution errors.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum OssfError {
    #[error("missing substitution key: {0}")]
    MissingKey(String),

    #[error("unresolved template placeholder {placeholder} after substitution in {path}")]
    UnresolvedPlaceholder { placeholder: String, path: String },

    #[error("code owners list is empty — the ruleset requires code-owner review")]
    EmptyCodeOwners,

    #[error("forge: {0}")]
    Forge(#[from] caretaker_forge::ForgeError),

    #[error("forge adapter does not support file operations: {0}")]
    Unsupported(String),
}
