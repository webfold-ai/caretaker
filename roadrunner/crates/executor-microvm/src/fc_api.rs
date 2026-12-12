//! Minimal Firecracker API client over its Unix socket (HTTP/1.1, one request per connection).

use std::path::Path;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub const BOOT_ARGS: &str =
    "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro rootfstype=squashfs init=/init";

pub async fn wait_for_socket(sock: &Path, timeout: Duration) -> Result<(), String> {
    let start = Instant::now();
    while !sock.exists() {
        if start.elapsed() > timeout {
            return Err(format!(
                "firecracker API socket {} did not appear within {timeout:?}",
                sock.display()
            ));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

pub(crate) fn request_text(method: &str, path: &str, body: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub(crate) fn parse_status(resp: &str) -> Option<u16> {
    resp.lines().next()?.split_whitespace().nth(1)?.parse().ok()
}

/// Upper bound for one API call; a full snapshot create of an 8 GiB guest on a slow disk took 33-38 s on the microVM host.
const CALL_TIMEOUT: Duration = Duration::from_secs(120);

/// One HTTP/1.1 response: the head up to the blank line, then `Content-Length` bytes (0 when absent, e.g. 204).
async fn read_response<R: tokio::io::AsyncRead + Unpin>(s: &mut R) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(raw); // peer closed: whatever arrived is the response
        }
        raw.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let len = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while raw.len() < head_end + len {
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    Ok(raw)
}

async fn call(
    sock: &Path,
    method: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<(), String> {
    let mut s = UnixStream::connect(sock)
        .await
        .map_err(|e| format!("connect {}: {e}", sock.display()))?;
    s.write_all(request_text(method, path, &body.to_string()).as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    // Firecracker keeps the connection open after answering (Connection: close is not honoured), so reading to EOF
    // hangs forever (seen live on the microVM host, 2026-12-12: the job stalled after /snapshot/load). Read the head, then exactly
    // Content-Length bytes of body, all under a deadline.
    let raw = tokio::time::timeout(CALL_TIMEOUT, read_response(&mut s))
        .await
        .map_err(|_| format!("{method} {path}: no complete response within {CALL_TIMEOUT:?}"))??;
    let resp = String::from_utf8_lossy(&raw);
    match parse_status(&resp) {
        Some(c) if (200..300).contains(&c) => Ok(()),
        Some(c) => Err(format!(
            "{method} {path} -> {c}: {}",
            resp.split("\r\n\r\n").nth(1).unwrap_or("").trim()
        )),
        None => Err(format!("{method} {path}: unparseable response {resp:?}")),
    }
}

/// Configure and start a guest from `<img>/{vmlinux,rootfs.squashfs|rootfs.ext4[,cache.img]}`. No NIC.
#[allow(clippy::too_many_arguments)]
pub async fn cold_boot(
    api: &Path,
    img: &Path,
    vsock: &Path,
    vcpu: u8,
    mem_mib: u32,
    work: &Path,
    home: Option<&Path>,
    cache: Option<&Path>,
) -> Result<(), String> {
    use serde_json::json;
    call(
        api,
        "PUT",
        "/machine-config",
        &json!({"vcpu_count": vcpu, "mem_size_mib": mem_mib}),
    )
    .await?;
    call(
        api,
        "PUT",
        "/boot-source",
        &json!({"kernel_image_path": img.join("vmlinux"), "boot_args": BOOT_ARGS}),
    )
    .await?;
    let squash = img.join("rootfs.squashfs");
    let (root, ro) = if squash.is_file() {
        (squash, true)
    } else {
        (img.join("rootfs.ext4"), false)
    };
    call(api, "PUT", "/drives/rootfs", &json!({"drive_id": "rootfs", "path_on_host": root, "is_root_device": true, "is_read_only": ro})).await?;
    let cache = cache.map_or_else(|| img.join("cache.img"), Path::to_path_buf);
    if cache.is_file() {
        call(api, "PUT", "/drives/cache", &json!({"drive_id": "cache", "path_on_host": cache, "is_root_device": false, "is_read_only": true})).await?;
    }
    // Order is part of the contract (the guest tells drives apart by ro flag, ext4 label and order):
    // rootfs, cache (ro), work (rw, label `work`), home (rw, label `home`).
    call(api, "PUT", "/drives/work", &json!({"drive_id": "work", "path_on_host": work, "is_root_device": false, "is_read_only": false})).await?;
    if let Some(h) = home {
        call(api, "PUT", "/drives/home", &json!({"drive_id": "home", "path_on_host": h, "is_root_device": false, "is_read_only": false})).await?;
    }
    call(
        api,
        "PUT",
        "/vsock",
        &json!({"guest_cid": 3, "uds_path": vsock}),
    )
    .await?;
    call(
        api,
        "PUT",
        "/actions",
        &json!({"action_type": "InstanceStart"}),
    )
    .await
}

/// Restore a warm snapshot and resume. `vsock_override` re-points the vsock UDS at this job's run dir, and the `work`
/// (and `home`) drives are re-pointed at this job's files while the VM is still paused (paths baked into the snapshot
/// belong to another job): load paused, PATCH the drives, then resume. UNVERIFIED live until the 186 snapshot exists.
pub async fn load_snapshot(
    api: &Path,
    state: &Path,
    mem: &Path,
    vsock: &Path,
    work: &Path,
    home: Option<&Path>,
    cache: Option<&Path>,
) -> Result<(), String> {
    use serde_json::json;
    call(
        api,
        "PUT",
        "/snapshot/load",
        &json!({
            "snapshot_path": state,
            "mem_backend": {"backend_path": mem, "backend_type": "File"},
            "vsock_override": {"uds_path": vsock},
            "resume_vm": false
        }),
    )
    .await?;
    call(
        api,
        "PATCH",
        "/drives/work",
        &json!({"drive_id": "work", "path_on_host": work}),
    )
    .await?;
    // The shared compile cache (cargo-reapi store image), read-only; the snapshot must have been taken with a `cache` drive.
    if let Some(c) = cache {
        call(
            api,
            "PATCH",
            "/drives/cache",
            &json!({"drive_id": "cache", "path_on_host": c}),
        )
        .await?;
    }
    if let Some(h) = home {
        call(
            api,
            "PATCH",
            "/drives/home",
            &json!({"drive_id": "home", "path_on_host": h}),
        )
        .await?;
    }
    call(api, "PATCH", "/vm", &json!({"state": "Resumed"})).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_has_correct_content_length_and_status_parses() {
        let r = request_text("PUT", "/x", "{\"a\":1}");
        assert!(r.starts_with("PUT /x HTTP/1.1\r\n"));
        assert!(r.contains("Content-Length: 7\r\n"));
        assert!(r.ends_with("\r\n\r\n{\"a\":1}"));
        assert_eq!(parse_status("HTTP/1.1 204 No Content\r\n\r\n"), Some(204));
        assert_eq!(
            parse_status("HTTP/1.1 400 Bad Request\r\n\r\n{}"),
            Some(400)
        );
        assert_eq!(parse_status("garbage"), None);
    }

    #[tokio::test]
    async fn non_2xx_becomes_an_error_with_the_body() {
        let dir = std::env::temp_dir().join(format!("mvm-api-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("a.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 17\r\n\r\n{\"fault_message\":1}",
            )
            .await
            .unwrap();
        });
        let e = call(&sock, "PUT", "/machine-config", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(e.contains("400") && e.contains("fault_message"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_response_on_a_kept_open_connection_returns_without_eof() {
        // Firecracker 1.17 answers and keeps the connection open: the read must stop at Content-Length.
        let (mut client, mut server) = tokio::io::duplex(1024);
        server.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"fault\":\"nope\"}x").await.unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(2), read_response(&mut client))
            .await
            .expect("must not wait for EOF")
            .unwrap();
        let s = String::from_utf8_lossy(&raw);
        assert_eq!(parse_status(&s), Some(400));
        assert!(s.ends_with("{\"fault\":\"nope\"}x"));
        let (mut client, mut server) = tokio::io::duplex(1024);
        server
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(2), read_response(&mut client))
            .await
            .expect("204 has no body")
            .unwrap();
        assert_eq!(parse_status(&String::from_utf8_lossy(&raw)), Some(204));
        drop(server);
    }
}
