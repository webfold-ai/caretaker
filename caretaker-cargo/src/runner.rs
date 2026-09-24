//! `cargo` and `git` runner — pure `std::process::Command` invocations
//! (not `duct`) so the behaviour is consistent across versions.
//!
//! Every runner invocation produces a `CommandOutput` capturing exit
//! code, stdout, stderr, and elapsed time. The daemon captures these as
//! `Evidence` records.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::{CargoError, CargoResult};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerOptions {
    pub cargo_path: String,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    pub offline: bool,
    pub allow_dirty: bool,
}

impl Default for RunnerOptions {
    fn default() -> Self {
        Self {
            cargo_path: "cargo".to_owned(),
            env: vec![("CARGO_TERM_COLOR".to_owned(), "never".to_owned())],
            timeout: Duration::from_secs(900),
            offline: false,
            allow_dirty: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub elapsed: Duration,
    pub command: Vec<String>,
}

impl CommandOutput {
    pub fn ok(&self) -> bool {
        self.exit_code == 0
    }
}

/// A runner. Cheap to clone; carries a `RunnerOptions` value.
#[derive(Debug, Clone)]
pub struct CargoRunner {
    opts: RunnerOptions,
}

impl Default for CargoRunner {
    fn default() -> Self {
        Self::new(RunnerOptions::default())
    }
}

impl CargoRunner {
    pub fn new(opts: RunnerOptions) -> Self {
        Self { opts }
    }

    pub fn options(&self) -> &RunnerOptions {
        &self.opts
    }

    /// `cargo metadata --locked --format-version 1`
    pub async fn metadata(&self, workdir: &Path) -> CargoResult<CommandOutput> {
        self.cmd(workdir, &["metadata", "--locked", "--format-version", "1"])
            .await
    }

    /// `cargo update -p <name> --precise <version>`.
    pub async fn update_precise(
        &self,
        workdir: &Path,
        crate_name: &str,
        version: &str,
    ) -> CargoResult<CommandOutput> {
        self.cmd(workdir, &["update", "-p", crate_name, "--precise", version])
            .await
    }

    /// `cargo check --workspace --all-targets --all-features`
    pub async fn check_all(&self, workdir: &Path) -> CargoResult<CommandOutput> {
        self.cmd(
            workdir,
            &["check", "--workspace", "--all-targets", "--all-features"],
        )
        .await
    }

    /// `cargo fmt --all -- --check`
    pub async fn fmt_check(&self, workdir: &Path) -> CargoResult<CommandOutput> {
        self.cmd(workdir, &["fmt", "--all", "--", "--check"]).await
    }

    /// `cargo test --workspace --all-features`
    pub async fn test_all(&self, workdir: &Path) -> CargoResult<CommandOutput> {
        self.cmd(workdir, &["test", "--workspace", "--all-features"])
            .await
    }

    /// `cargo clippy --workspace --all-targets --all-features -- -D warnings`
    pub async fn clippy_strict(&self, workdir: &Path) -> CargoResult<CommandOutput> {
        self.cmd(
            workdir,
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ],
        )
        .await
    }

    /// `cargo audit`.
    pub async fn audit(&self, workdir: &Path) -> CargoResult<CommandOutput> {
        self.cmd(workdir, &["audit"]).await
    }

    /// `cargo deny check advisories bans licenses sources`.
    pub async fn deny_check(&self, workdir: &Path) -> CargoResult<CommandOutput> {
        self.cmd(
            workdir,
            &["deny", "check", "advisories", "bans", "licenses", "sources"],
        )
        .await
    }

    /// Run a cargo subcommand. Returns `CommandOutput` with exit code,
    /// captured stdout / stderr, and elapsed time.
    #[tracing::instrument(skip(self, args), fields(workdir = %workdir.display()))]
    pub async fn cmd(&self, workdir: &Path, args: &[&str]) -> CargoResult<CommandOutput> {
        let command = {
            let mut c = vec![self.opts.cargo_path.clone()];
            c.extend(args.iter().map(|s| s.to_string()));
            c
        };
        let mut cmd = Command::new(&self.opts.cargo_path);
        cmd.args(args)
            .current_dir(workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("CARGO_TERM_COLOR", "never");
        for (k, v) in &self.opts.env {
            cmd.env(k, v);
        }
        if self.opts.offline {
            cmd.env("CARGO_NET_OFFLINE", "true");
        }
        if self.opts.allow_dirty {
            cmd.env("CARGO_NET_GIT_FETCH_WITH_CLI", "true");
        }
        let started = Instant::now();
        let spawn = tokio::task::spawn_blocking(move || cmd.output());
        let outcome = match tokio::time::timeout(self.opts.timeout, spawn).await {
            Ok(Ok(Ok(out))) => out,
            Ok(Ok(Err(e))) => return Err(CargoError::RunnerFailed(e.to_string())),
            Ok(Err(join)) => return Err(CargoError::RunnerFailed(format!("join: {join}"))),
            Err(_) => {
                return Err(CargoError::RunnerTimeout {
                    seconds: self.opts.timeout.as_secs(),
                })
            }
        };
        let exit_code = outcome.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&outcome.stderr).into_owned();
        Ok(CommandOutput {
            exit_code,
            stdout,
            stderr,
            elapsed: started.elapsed(),
            command,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_default_has_15_min_timeout() {
        let o = RunnerOptions::default();
        assert_eq!(o.timeout, Duration::from_secs(900));
    }
}
