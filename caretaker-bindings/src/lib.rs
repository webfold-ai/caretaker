//! `caretaker-bindings`: the fleet standard for language bindings.
//!
//! A repository whose Rust types form an API other languages consume has to keep Python,
//! TypeScript, Go and JSON Schema bindings in step with the source. Hand-maintained copies drift.
//! This crate holds repositories to one template so that the bindings are generated, committed and
//! checked in CI instead.
//!
//! * [`scan`] reads a checkout: packages, dependencies, and which types derive serde, `Facet` or
//!   `schemars::JsonSchema`.
//! * [`class`] puts the repository in one of four classes. `Facet` reaches every target through
//!   `wirefold_facet`; `Schemars` produces JSON Schema; `SerdeOnly` has a wire form but no schema
//!   and so can generate nothing; `NoTypes` has nothing to bind.
//! * [`check`] reports rule violations (`BND001`..`BND013`); [`plan`] and [`plan::apply`] write the
//!   manifest, generators, workflow and dev-dependencies that fix them.
//! * [`template`] is the versioned standard. [`render`] renders from it deterministically, so a
//!   template change shows up as drift in every repository carrying the old scaffold.
//!
//! The standard does not run generators and does not open change requests; the daemon proposes the
//! change like any other, and a human approves it (see `AGENTS.md`).

#![forbid(unsafe_code)]
// Internal to the fleet; the docs are audited with the other internal crates.
#![allow(missing_docs)]

pub mod check;
pub mod class;
pub mod error;
pub mod manifest;
pub mod plan;
pub mod render;
pub mod safe;
pub mod scan;
pub mod template;

pub use check::{check, Finding, Report, Rule};
pub use class::{classify, BindingsClass, GeneratorKind};
pub use error::BindingsError;
pub use plan::{apply, plan, Plan};
pub use scan::{scan, Exposure};
pub use template::{Severity, Template};
