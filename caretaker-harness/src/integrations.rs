//! integrations — typed bridges from caretaker-harness scenarios to the
//! substrate daemons caretaker/spbench/faultbox depend on.
//!
//! Each module under here is a thin Rust shim over a substrate's REST
//! contract. Scenarios that want typed faultbox-aware step execution
//! (vs. embedding `cmd curl ...` directly in the .txtar) call into these.

pub mod faultbox;
