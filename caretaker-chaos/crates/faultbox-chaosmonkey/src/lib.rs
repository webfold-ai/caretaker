//! faultbox-chaosmonkey: process-level chaos.
//!
//! Implemented as the `ChaosmonkeyProcessKill` toxic kind in
//! faultbox-core. The toxic's `stream` field carries the kill
//! probability; `process_pattern` is a substring match against the
//! target process command line.
//!
//! ## Toxics
//!
//! - `chaosmonkey_process_kill` — SIGKILL every matching process with
//!   probability `stream` per tox check (the toxic check fires on a
//!   timer; see `scheduler`).
//!
//! ## Why a separate crate
//!
//! process-kill needs libc (`nix::sys::signal::kill`) and is invasive
//! enough that keeping it out of faultbox-core's default build is
//! worth the workspace split. Other repos that want process chaos
//! take a path dep on this crate.

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::time::Duration;
use tracing::warn;

pub struct ChaosmonkeyKillToxic {
    pub process_pattern: String,
    pub probability: f64,
    /// Optional: how often to re-check for matches. Default 1s.
    pub check_interval: Duration,
}

#[async_trait]
impl ToxicImpl for ChaosmonkeyKillToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::ChaosmonkeyProcessKill }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    /// Reuse `latency` to drive the scheduler tick (the proxy's
    /// tokio loop reads this as the next-check delay).
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        self.check_interval
    }
}

/// Run one kill pass — scan `/proc`, kill every PID whose cmdline
/// contains `pattern`. Returns the number of processes killed.
pub async fn kill_matching(pattern: &str) -> anyhow::Result<usize> {
    let mut killed = 0usize;
    let mut entries = tokio::fs::read_dir("/proc").await?;
    while let Some(entry) = entries.next_entry().await? {
        let pid_str = entry.file_name().to_string_lossy().to_string();
        let pid: i32 = match pid_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let cmdline_path = format!("/proc/{}/cmdline", pid);
        let cmdline = match tokio::fs::read(&cmdline_path).await {
            Ok(b) => b,
            Err(_) => continue,
        };
        // cmdline is NUL-separated; replace with spaces for matching.
        let cmd = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        if cmd.contains(pattern) {
            unsafe {
                let r = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
                if r.is_ok() {
                    killed += 1;
                } else {
                    warn!(pid, "kill failed: {:?}", r);
                }
            }
        }
    }
    Ok(killed)
}

/// Spawn the chaosmonkey scheduler — every `interval`, calls
/// `kill_matching(pattern)` until the receiver is dropped.
pub fn spawn_scheduler(
    pattern: String,
    probability: f64,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rng = StdRng::from_entropy();
        loop {
            tokio::time::sleep(interval).await;
            if rng.gen::<f64>() < probability {
                match kill_matching(&pattern).await {
                    Ok(n) if n > 0 => tracing::warn!(killed = n, "chaosmonkey killed {n} processes matching {pattern}"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("chaosmonkey kill pass failed: {e}"),
                }
            }
        }
    })
}
