//! Process chaos: SIGKILL every process whose command line contains a pattern.

use std::time::Duration;

use rand::Rng;

use crate::{ChaosError, Result};

/// Kill every process (other than this one) whose NUL-separated `/proc/<pid>/cmdline` contains `pattern`.
/// Returns how many were signalled.
///
/// An empty pattern matches every process and is refused. The imported version also matched its own command
/// line, which contains the pattern, and killed itself; this one skips its own pid.
pub async fn kill_matching(pattern: &str) -> Result<usize> {
    if pattern.is_empty() {
        return Err(ChaosError::InvalidAttr(
            "process pattern must not be empty".into(),
        ));
    }
    let me = std::process::id();
    let mut killed = 0usize;
    let mut entries = tokio::fs::read_dir("/proc").await?;
    while let Some(entry) = entries.next_entry().await? {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(raw) = tokio::fs::read(format!("/proc/{pid}/cmdline")).await else {
            continue;
        };
        if String::from_utf8_lossy(&raw).replace('\0', " ").contains(pattern) {
            let status = tokio::process::Command::new("kill")
                .arg("-KILL")
                .arg(pid.to_string())
                .status()
                .await?;
            if status.success() {
                killed += 1;
            } else {
                tracing::warn!(pid, %status, "kill failed");
            }
        }
    }
    Ok(killed)
}

/// Every `interval`, run a kill pass with `probability`. Runs until dropped.
pub async fn run_scheduler(pattern: String, probability: f64, interval: Duration) {
    use rand::{rngs::StdRng, SeedableRng};
    let mut rng = StdRng::from_os_rng();
    loop {
        tokio::time::sleep(interval).await;
        if rng.random::<f64>() < probability {
            match kill_matching(&pattern).await {
                Ok(n) if n > 0 => {
                    tracing::warn!(killed = n, "chaosmonkey killed processes matching {pattern}")
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("chaosmonkey pass failed: {e}"),
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn kills_a_matching_child_and_refuses_an_empty_pattern() {
        assert!(kill_matching("").await.is_err());
        let marker = format!("caretaker-chaos-test-{}", uuid::Uuid::new_v4());
        // `read` blocks on the open stdin pipe; the marker is `$0`, so it is in the command line.
        let mut child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg("read x")
            .arg(&marker)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // `spawn` returns before `exec`, when the child still shows the parent's command line: retry.
        let mut killed = 0;
        for _ in 0..100 {
            killed = kill_matching(&marker).await.unwrap();
            if killed > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(killed, 1);
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(!status.success());
    }
}
