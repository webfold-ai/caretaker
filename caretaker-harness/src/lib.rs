//! caretaker-harness — declarative test orchestrator for the caretaker
//! / spbench / faultbox plane.
//!
//! Three responsibilities:
//!   1. [`manifest::Manifest`] — bombadil-style TOML: declarative phases,
//!      seed, properties, impurity log toggle. The shape is *inspired* by
//!      bombadil (declarative phases that a runner executes in order), but
//!      no code is lifted from bombadil itself (bombadil's published surface
//!      is a property-based UI fuzzer, not a phase runner; nothing in its
//!      `lib/` lifts cleanly into a phase runner).
//!   2. [`scenario::Script`] — testscript-rs `.txtar` format: embedded
//!      files + command lines + assertions, lifted from
//!      `imjasonh/testscript-rs` (Apache-2.0).
//!   3. [`harness::run_manifest`] — the entry point that ties them
//!      together: load manifest → execute phases → record impurity
//!      fingerprint before/after → return a run report.
//!
//! See `THIRD-PARTY-NOTICES.md` for the audit trail.

pub mod harness;
pub mod integrations;
pub mod manifest;
pub mod scenario;

pub use harness::{run_manifest, RunError};
pub use integrations::faultbox::{run_scenario_against_faultbox, FaultboxEndpoint, FaultboxError};
pub use manifest::{Manifest, Phase, Property, RunReport};
pub use scenario::{parse, Command, Script, TxtarFile};
