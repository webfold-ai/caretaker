//! Shared test fixtures for the bench suite.
//!
//! These constants exist once so the bench inputs are comparable across
//! commits. Editing them re-baselines every measurement.

#![allow(dead_code)]

use chrono::{TimeZone, Utc};

use caretaker_domain::identifier::{BranchName, ChangeId, GitSha, RepositoryId, TenantId};

/// A canonical tenant used across benches — same value every run.
pub fn tenant() -> TenantId {
    "tenant_01CARETAKERBENCHTENANT00000000000000"
        .parse()
        .expect("bench tenant")
}

/// A canonical repository used across benches — same value every run.
pub fn repository() -> RepositoryId {
    "repo_01CARETAKERBENCHREPOSITORY00000000000"
        .parse()
        .expect("bench repo")
}

/// A canonical change id used across benches — same value every run.
pub fn change_id() -> ChangeId {
    ChangeId::from_str_loose("chg_01CARETAKERBENCHCHANGE0AAAAAAAA").expect("bench change")
}

/// A canonical parent change id (for stack benchmarks).
pub fn parent_change_id() -> ChangeId {
    ChangeId::from_str_loose("chg_01CARETAKERBENCHPARENT0AAAAAAA").expect("bench parent")
}

/// Build the deterministic SHA all-`0`s string.
pub fn zero_sha() -> GitSha {
    GitSha::new("0".repeat(40))
}

/// Build the deterministic SHA all-`1`s string.
pub fn one_sha() -> GitSha {
    GitSha::new("1".repeat(40))
}

/// Build a fixed-timestamp `DateTime<Utc>` for deterministic serialisation benches.
pub fn fixed_timestamp() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
}

/// A small inline `Cargo.toml` that exercises toml_edit round-trip.
pub const SAMPLE_CARGO_TOML: &str = r#"[package]
name = "bench-fixture"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = "1.0.217"
serde_json = "1"
tokio = { version = "1.40", features = ["full"] }
chrono = "0.4"
"#;

/// A minimal Gitea webhook payload. Used to feed `bench_webhook`.
pub const SAMPLE_GITEA_WEBHOOK: &str = r#"{
  "secret": "",
  "ref": "refs/heads/master",
  "before": "0000000000000000000000000000000000000000",
  "after": "1111111111111111111111111111111111111111",
  "repository": {
    "id": 1,
    "name": "bench",
    "full_name": "yokoszn/bench"
  },
  "sender": {"id": 1, "login": "yokoszn"},
  "pull_request": null
}"#;

/// A directory listing that exercises the inventory classifier.
pub const SAMPLE_REPO_LISTING: &[(&str, &str)] = &[
    ("src", "dir"),
    ("Cargo.toml", "toml"),
    ("Cargo.lock", "lock"),
    ("README.md", "md"),
    ("src", "dir"),
    ("main.rs", "rs"),
    ("lib.rs", "rs"),
    ("tests", "dir"),
    ("tests/it.rs", "rs"),
    ("benches", "dir"),
    ("benches/bench.rs", "rs"),
    ("examples", "dir"),
    ("examples/ex.rs", "rs"),
    (".gitignore", "gitignore"),
    ("Dockerfile", "dockerfile"),
    ("package.json", "json"),
    ("script.py", "py"),
    ("go.mod", "gomod"),
];

/// A static default branch used for `BranchName` benchmarks.
pub fn default_branch() -> BranchName {
    BranchName::new("master")
}
