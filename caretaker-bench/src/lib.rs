//! `caretaker-bench` — Webfold-flavoured benchmarks for caretaker.
//!
//! Each benchmark answers a specific SLA question that the architecture
//! commits to. The five suites and what they pin down:
//!
//! | bench | target SLA | measures |
//! |---|---|---|
//! | `bench_webhook` | Phase 2: webhook ingestion | end-to-end `POST /webhooks/:path` → `verify_webhook` → `normalise` → `register` cost |
//! | `bench_candidate` | Phase 2: merge-candidate engine | `CandidateState` transition cost under no-IO + with-`PathBuf` paths |
//! | `bench_planner` | Phase 1: update planning | `Planner::resolve_candidate` cost per dependency (cold + warm cache) |
//! | `bench_inventory` | Phase 1: repo classification | Rust-repo detection cost per extension list size |
//! | `bench_manifest` | Phase 1: cargo delta | `toml_edit` parse + minimal edit + re-serialise round-trip |
//!
//! Run them all:
//!
//! ```text
//! cargo bench --workspace --bench bench_webhook
//! cargo bench --workspace --bench bench_candidate
//! cargo bench --workspace --bench bench_planner
//! cargo bench --workspace --bench bench_inventory
//! cargo bench --workspace --bench bench_manifest
//! ```
//!
//! External benchmark: [`forgemark`](https://github.com/entireio/forgemark)
//! — git push/clone throughput against any smart-HTTP forge. It measures the
//! underlying forge transport that caretaker's `ForgeAdapter` impls sit on
//! top of. See `../benchmarks/README.md` for how the two relate.

#![forbid(unsafe_code)]

/// Shared test fixtures. Each bench file calls into one helper from here so
/// the fixtures are stable across runs.
pub mod fixtures;

/// Tiny `cargo bench`-friendly reporter that writes NDJSON lines for every
/// measurement, one line per `(bench_name, ns_per_op)` pair. Lets us feed
/// bench output into Webfold's `sang-codspeed` / `spbench` ingestion later
/// without going through HTML reports.
pub mod ndjson_reporter;

pub use fixtures::*;
