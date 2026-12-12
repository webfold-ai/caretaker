//! Run one child process to completion, forwarding its output line by line as it arrives.
//!
//! Shared by executors that shell out (`executor-buildkit` today). `executor-oci` has its own
//! copy tied to `docker exec`; it can move here when it next changes.

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::executor::{EventSink, OutputStream};

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    /// `None` if it was killed on timeout or by a signal.
    pub code: Option<i32>,
    pub timed_out: bool,
}

/// Run `cmd`, streaming stdout/stderr lines into `events`. On `timeout` the child is killed.
pub async fn run_streaming(
    mut cmd: Command,
    events: &dyn EventSink,
    timeout: Option<Duration>,
) -> std::io::Result<Exit> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(std::io::Error::other("child stdio was not piped"));
    };
    let mut out = BufReader::new(stdout).lines();
    let mut err = BufReader::new(stderr).lines();

    let drain = async {
        let read_out = async {
            while let Ok(Some(line)) = out.next_line().await {
                events.emit_line(OutputStream::Stdout, &line);
            }
        };
        let read_err = async {
            while let Ok(Some(line)) = err.next_line().await {
                events.emit_line(OutputStream::Stderr, &line);
            }
        };
        tokio::join!(read_out, read_err);
        child.wait().await
    };

    match timeout {
        Some(d) => match tokio::time::timeout(d, drain).await {
            Ok(status) => Ok(Exit {
                code: status?.code(),
                timed_out: false,
            }),
            Err(_) => {
                let _ = child.kill().await;
                Ok(Exit {
                    code: None,
                    timed_out: true,
                })
            }
        },
        None => Ok(Exit {
            code: drain.await?.code(),
            timed_out: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Collect(Mutex<Vec<(OutputStream, String)>>);

    impl EventSink for Collect {
        fn emit_line(&self, stream: OutputStream, line: &str) {
            self.0
                .lock()
                .expect("lock")
                .push((stream, line.to_string()));
        }
        fn emit_progress(&self, _message: &str) {}
    }

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }

    #[tokio::test]
    async fn streams_both_streams_and_reports_the_exit_code() {
        let sink = Collect::default();
        let exit = run_streaming(sh("echo out; echo err >&2; exit 3"), &sink, None)
            .await
            .expect("run");
        assert_eq!(
            exit,
            Exit {
                code: Some(3),
                timed_out: false
            }
        );
        let lines = sink.0.lock().expect("lock").clone();
        assert!(lines.contains(&(OutputStream::Stdout, "out".to_string())));
        assert!(lines.contains(&(OutputStream::Stderr, "err".to_string())));
    }

    #[tokio::test]
    async fn a_hung_child_is_killed_on_timeout() {
        let started = std::time::Instant::now();
        let exit = run_streaming(
            sh("sleep 30"),
            &crate::NullEventSink,
            Some(Duration::from_millis(200)),
        )
        .await
        .expect("run");
        assert!(exit.timed_out);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_missing_binary_is_an_error_not_a_hang() {
        let r = run_streaming(
            Command::new("definitely-not-a-binary-xyz"),
            &crate::NullEventSink,
            None,
        )
        .await;
        assert!(r.is_err());
    }
}
