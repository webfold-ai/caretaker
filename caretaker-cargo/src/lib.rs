//! Cargo manager — `Cargo.toml` parsing + editing, `Cargo.lock` parsing,
//! `cargo update -p … --precise …` in isolated worktrees, `cargo metadata`,
//! diff capture, and version normalization.
//!
//! The manager runs only the commands Renovate/Dependabot-equivalent
//! tools run; we **do not** re-derive Cargo dep resolution. Cargo is the
//! resolver of record.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod lockfile;
pub mod manifest;
pub mod metadata;
pub mod runner;
pub mod schedule;
pub mod version;
pub mod worktree;

pub use lockfile::{LockedPackage, Lockfile};
pub use manifest::{CargoManifest, DependencyEdit, DependencyEntry, DependencySection};
pub use metadata::{
    DependencyEdge, DependencyGraph, DependencyKind as GraphDepKind, GraphEdge, GraphNode, Metadata,
};
pub use runner::{CargoRunner, RunnerOptions};
pub use version::SemVer;
pub use worktree::{Worktree, WorktreeError, WorktreeRoot};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CargoError {
    #[error("manifest parse: {0}")]
    ManifestParse(String),

    #[error("lockfile parse: {0}")]
    LockfileParse(String),

    #[error("missing dependency `{name}` in scope `{scope}`")]
    DependencyNotFound { name: String, scope: String },

    #[error("invalid version: {input} (reason: {reason})")]
    InvalidVersion { input: String, reason: String },

    #[error("runner exited with non-zero status: {0}")]
    RunnerFailed(String),

    #[error("timeout after {seconds}s")]
    RunnerTimeout { seconds: u64 },

    #[error("worktree: {0}")]
    Worktree(String),

    #[error("git: {0}")]
    Git(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type CargoResult<T> = std::result::Result<T, CargoError>;
