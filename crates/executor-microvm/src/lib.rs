//! Firecracker / Cloud Hypervisor executor — **not yet built, not even prototyped.**
//!
//! Named here deliberately (per the lore-runner directory shape) so the gap is visible in the
//! workspace rather than silently absent. When this lands it will implement `runner_core::Executor`
//! for jobs that need VM-level isolation beyond what `executor-oci`'s rootless containers give —
//! see `executor-oci`'s own doc for exactly where that boundary sits.
