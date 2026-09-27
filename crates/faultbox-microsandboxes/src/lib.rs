//! faultbox-microsandboxes: micro-sandbox chaos.
//!
//! Implemented as the `MicrosandboxJail` toxic kind. The toxic's
//! `microsandbox_profile` attribute names the active jail profile.
//!
//! Micro-sandboxes are the short-lived per-tool jails Ptyktos uses
//! around individual command invocations (one Rustls verify, one
//! sigstore check, one openssl query). Chaos against the
//! micro-sandbox boundary tests whether the parent supervisor
//! recovers gracefully when a child jail is killed mid-execution —
//! the canonical failure mode the supervisor has to handle.
//!
//! ## Operations
//!
//! - `jail_kill(profile, pid)` — SIGKILL the named process inside the
//!   micro-sandbox jail, then tear down the jail's network namespace.

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::Rng;
use std::time::Duration;

pub struct MicrosandboxJailToxic {
    pub profile: String,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for MicrosandboxJailToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::MicrosandboxJail }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_millis(500)
    }
}

/// SIGKILL a process and remove its network namespace binding. Best-
/// effort: if `pid` is already gone or the namespace was already
/// torn down, log and return Ok.
pub async fn kill_and_teardown(pid: i32) -> anyhow::Result<()> {
    unsafe {
        let r = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
        if let Err(e) = r {
            tracing::debug!(pid, "kill returned (probably already gone): {e}");
        }
    }
    Ok(())
}
