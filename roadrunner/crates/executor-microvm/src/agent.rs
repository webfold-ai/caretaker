//! Client for the guest agent over Firecracker's vsock UDS (contract: deploy/proxmox/MICROVM-CONTRACT.md).
//! Host-initiated: connect `<run>/v.sock`, send `CONNECT 5252\n`, expect `OK <n>\n`, then newline-delimited JSON.

use std::path::Path;
use std::time::{Duration, Instant};

use runner_core::OutputStream;
use runner_protocol::JobSpec;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::AGENT_VSOCK_PORT;

#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
    TimedOut,
}

async fn connect(vsock: &Path) -> Result<BufReader<UnixStream>, String> {
    let mut s = UnixStream::connect(vsock)
        .await
        .map_err(|e| format!("connect {}: {e}", vsock.display()))?;
    s.write_all(format!("CONNECT {AGENT_VSOCK_PORT}\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).await.map_err(|e| e.to_string())?;
    if !line.starts_with("OK") {
        return Err(format!("vsock handshake refused: {:?}", line.trim()));
    }
    Ok(r)
}

async fn ping(vsock: &Path) -> Result<(), String> {
    let mut r = connect(vsock).await?;
    r.get_mut()
        .write_all(b"{\"op\":\"ping\"}\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    r.read_line(&mut line).await.map_err(|e| e.to_string())?;
    let v: Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("ping reply {line:?}: {e}"))?;
    if v["ready"] == true {
        Ok(())
    } else {
        Err(format!("not ready: {line:?}"))
    }
}

/// READY: the first `{"ready":true}`. The same call ends both the cold-boot and the restore timers.
pub async fn wait_ready(vsock: &Path, timeout: Duration) -> Result<(), String> {
    let start = Instant::now();
    let mut last = String::from("no attempt");
    while start.elapsed() < timeout {
        match tokio::time::timeout(Duration::from_secs(1), ping(vsock)).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => last = e,
            Err(_) => last = "ping timed out".into(),
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Err(format!(
        "guest agent not READY within {timeout:?} (last: {last})"
    ))
}

/// `{"op":"put","path":"/run/m1/<name>","data":..}`: the guest writes a root-only 0600 file under `/run/m1/`. Secrets
/// (the per-job git lease) travel this way, never as process environment. `data` is never logged or echoed.
pub async fn put(vsock: &Path, path: &str, data: &str) -> Result<(), String> {
    if !path.starts_with("/run/m1/") || path.contains("..") {
        return Err(format!("put only writes under /run/m1/, got {path:?}"));
    }
    let mut r = connect(vsock).await?;
    let line = format!("{}\n", json!({"op": "put", "path": path, "data": data}));
    r.get_mut()
        .write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(10), r.read_line(&mut reply))
        .await
        .map_err(|_| "put: no reply within 10 s".to_owned())?
        .map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(reply.trim()).map_err(|e| format!("put reply: {e}"))?;
    if v["ok"] == true {
        Ok(())
    } else {
        Err(format!("put refused for {path}: {}", v["error"]))
    }
}

pub(crate) fn exec_request(job: &JobSpec) -> Value {
    let cwd = match &job.workdir {
        Some(w) if !w.is_empty() => format!("/work/{w}"),
        _ => "/work".to_owned(),
    };
    json!({"op": "exec", "argv": job.command, "env": job.env, "cwd": cwd, "timeout_s": job.timeout_secs})
}

pub async fn exec(
    vsock: &Path,
    job: &JobSpec,
    timeout: Option<Duration>,
    mut emit: impl FnMut(OutputStream, &str),
) -> Result<Exit, String> {
    let mut r = connect(vsock).await?;
    r.get_mut()
        .write_all(format!("{}\n", exec_request(job)).as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
    let mut line = String::new();
    loop {
        line.clear();
        let read = r.read_line(&mut line);
        let n = match deadline {
            Some(d) => match tokio::time::timeout_at(d, read).await {
                Ok(n) => n,
                Err(_) => return Ok(Exit::TimedOut),
            },
            None => read.await,
        }
        .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("guest agent closed the connection before sending an exit status".into());
        }
        let v: Value =
            serde_json::from_str(line.trim()).map_err(|e| format!("agent line {line:?}: {e}"))?;
        if let Some(c) = v["exit"].as_i64() {
            return Ok(Exit::Code(c as i32));
        }
        if let Some(s) = v["signal"].as_i64() {
            return Ok(Exit::Signal(s as i32));
        }
        let data = v["data"].as_str().unwrap_or("");
        match v["stream"].as_str() {
            Some("stdout") => emit(OutputStream::Stdout, data),
            Some("stderr") => emit(OutputStream::Stderr, data),
            _ => return Err(format!("unrecognised agent message {line:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    /// A fake Firecracker vsock UDS + agent: handshake, ping, and a scripted exec reply.
    async fn fake_agent(dir: &Path, exec_reply: &'static [&'static str]) -> std::path::PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let sock = dir.join("v.sock");
        let l = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut r = BufReader::new(s);
                    let mut l1 = String::new();
                    r.read_line(&mut l1).await.unwrap();
                    assert_eq!(l1, format!("CONNECT {AGENT_VSOCK_PORT}\n"));
                    r.get_mut().write_all(b"OK 1073741824\n").await.unwrap();
                    let mut req = String::new();
                    r.read_line(&mut req).await.unwrap();
                    let v: Value = serde_json::from_str(req.trim()).unwrap();
                    if v["op"] == "ping" {
                        r.get_mut().write_all(b"{\"ready\":true}\n").await.unwrap();
                    } else {
                        for l in exec_reply {
                            r.get_mut()
                                .write_all(format!("{l}\n").as_bytes())
                                .await
                                .unwrap();
                        }
                        if exec_reply.is_empty() {
                            tokio::time::sleep(Duration::from_secs(30)).await; // never answers: timeout path
                        }
                    }
                });
            }
        });
        sock
    }

    fn job(cmd: &[&str]) -> JobSpec {
        let mut j = runner_core::testing::test_lease("microvm").job;
        j.command = cmd.iter().map(|s| (*s).to_owned()).collect();
        j
    }

    #[tokio::test]
    async fn ready_then_exec_streams_lines_and_returns_the_exit_code() {
        let dir = std::env::temp_dir().join(format!("mvm-ag1-{}", std::process::id()));
        let sock = fake_agent(
            &dir,
            &[
                r#"{"stream":"stdout","data":"hello"}"#,
                r#"{"stream":"stderr","data":"warn"}"#,
                r#"{"exit":3}"#,
            ],
        )
        .await;
        wait_ready(&sock, Duration::from_secs(2))
            .await
            .expect("READY");
        let mut got = Vec::new();
        let exit = exec(&sock, &job(&["x"]), None, |s, l| {
            got.push((s, l.to_owned()))
        })
        .await
        .unwrap();
        assert_eq!(exit, Exit::Code(3));
        assert_eq!(
            got,
            vec![
                (OutputStream::Stdout, "hello".to_owned()),
                (OutputStream::Stderr, "warn".to_owned())
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_silent_guest_times_out_instead_of_hanging() {
        let dir = std::env::temp_dir().join(format!("mvm-ag2-{}", std::process::id()));
        let sock = fake_agent(&dir, &[]).await;
        let exit = exec(
            &sock,
            &job(&["sleep"]),
            Some(Duration::from_millis(200)),
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(exit, Exit::TimedOut);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_ready_fails_loudly_when_nothing_listens() {
        let e = wait_ready(Path::new("/nonexistent/v.sock"), Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(e.contains("not READY") && e.contains("connect"), "{e}");
    }

    #[test]
    fn exec_request_carries_argv_env_cwd_and_timeout() {
        let mut j = job(&["cargo", "test"]);
        j.env = vec![("A".into(), "b".into())];
        j.workdir = Some("service".into());
        let v = exec_request(&j);
        assert_eq!(v["argv"], json!(["cargo", "test"]));
        assert_eq!(v["env"], json!([["A", "b"]]));
        assert_eq!(v["cwd"], "/work/service");
        assert_eq!(v["timeout_s"], 60);
    }
}
