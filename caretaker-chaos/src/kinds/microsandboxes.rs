//! micro-sandbox jail kill: SIGKILL the sandbox's process.

use crate::Result;

/// `kill -KILL pid`. A process that is already gone is not an error. (The imported crate wrapped the safe
/// `nix::kill` in an `unsafe` block; `kill(1)` needs neither `unsafe` nor the `nix` dependency.)
pub async fn kill_pid(pid: u32) -> Result<()> {
    let status = tokio::process::Command::new("kill")
        .arg("-KILL")
        .arg(pid.to_string())
        .status()
        .await?;
    if !status.success() {
        tracing::debug!(pid, %status, "kill returned non-zero (probably already gone)");
    }
    Ok(())
}
