//! Long-running coding-agent sandbox executor — **not yet built.**
//!
//! Distinct from `executor-oci`/`executor-buildkit` (both short-lived, one job in → one result
//! out) in a way that matters for the eventual design: an agent sandbox needs to survive across
//! many tool calls in one session, stream partial output continuously rather than at job end, and
//! accept follow-up input mid-run — none of which the `Executor::{prepare,run,cleanup}` shape
//! (see `runner-core`) was designed around. Likely a distinct trait, not a `runner-core::Executor`
//! impl squeezed to fit. Named here so the gap is visible, not designed prematurely.
