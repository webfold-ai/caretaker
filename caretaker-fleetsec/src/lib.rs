//! Fleet security controls (Orca item 32, from the item 25 audit, gaps 6b / 6c / 6d / ranked #5).
//!
//! Three capabilities, one home each, all durable state in iotaDB (never in process memory):
//!
//! * [`canary`] — fake-but-realistic credentials planted where a compromised agent would look; any
//!   use is an alert record in iotaDB naming the host and workspace it was planted in. **Alert only.**
//! * [`killswitch`] — an owner-triggered, reversible, fail-safe flag every capability gate consults.
//!   It is never called from [`canary`] or [`anomaly`]: nothing in this crate fires it automatically.
//! * [`anomaly`] — features, a baseline and an offline evaluation harness. No live blocking.
//!
//! Design and the threat model: `docs/fleet-security-design.md`.

pub mod anomaly;
pub mod canary;
pub mod consumer;
pub mod killswitch;
pub mod store;

pub use store::{RespStore, Store, StoreError, ENV_KEY_FILE};
