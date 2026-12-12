//! `fleet-lease`: the single, pure lease/handle state machine for fleet
//! runners.
//!
//! Three ad-hoc copies of the same idea existed before it:
//! `runnerd::LeaseBook` in `crates/saga-pipeline::runner`, the
//! `webfold-fleet` pool bookkeeping, and the `relayfold-control` registry.
//! This crate is the replacement. The design is deliberately minimal:
//!
//! - One event log of `Event`s.
//! - One pure fold, [`fold::apply`], that turns `(state, event)` into a new
//!   state and the effects the host must carry out (spawn, destroy,
//!   reject).
//! - One [`State`] the host rebuilds from the log on restart. There are no
//!   process-local tombstones, so the rebuilt state equals the live state
//!   at any prefix.
//! - One monotonic [`model::Fence`] on every lease. A stale fence is
//!   rejected; replay cannot resurrect a destroyed lease.
//!
//! The core is `std`-only, free of `unsafe`, free of unwraps and panics in
//! non-test code, free of trait objects, and uses ordered maps to make the
//! whole crate Aeneas-extractable.
//!
//! ```text
//! Requested -> Provisioning -> Ready -> Busy -> Draining -> Destroyed
//!                                                \-> Expired ---/
//! ```
//!
//! [`LeaseState::Draining`] is the job-finished teardown path;
//! [`LeaseState::Expired`] is the deadline-driven teardown path.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::unimplemented)]
#![deny(clippy::todo)]
#![deny(clippy::dbg_macro)]
#![deny(clippy::print_stdout)]
#![deny(clippy::print_stderr)]

pub mod file_log;
pub mod fold;
pub mod frame;
pub mod log;
pub mod model;
pub mod model_check;
pub mod sorted_map;

pub use fold::{apply, check_p1, check_p4, replay, replay_with_effects};
pub use log::{Appended, InMemoryLog, LeaseLog};
pub use model::{
    Effect, Event, EventTag, Fence, HandleId, JobId, Lease, LeaseState, RejectReason, Spec, State,
    Tick, EVT_DESTROYED, EVT_DESTROY_FAILED, EVT_EXPIRED, EVT_MARKED_BUSY, EVT_RELEASED,
    EVT_RELEASED_NO_LEASE, EVT_RENEWED, EVT_REQUESTED, EVT_SPAWNED, EVT_SPAWN_FAILED, EVT_TICK,
};
pub use model_check::{
    check_invariants, check_invariants_with_bound, check_renewal_laws, model_check_with,
    next_events_for_model_check, renewal_events_for_model_check, ApplyFn, RenewViolation,
    Violation, RENEW_MAX_DEPTH,
};
