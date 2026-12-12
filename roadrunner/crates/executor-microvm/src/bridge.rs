//! Host side of the guest's only channel to caretaker (owner decision: no NIC in the guest). Firecracker hands a
//! guest-initiated vsock connection to host port P to a Unix socket named `<uds_path>_<P>`; this module listens there and
//! relays each connection to the caretaker endpoint (a loopback forwarder, see deploy/proxmox). FAIL CLOSED: if the target
//! cannot be reached the guest connection is dropped at once, and the executor refuses to start a VM when `probe` fails.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::{TcpStream, UnixListener, UnixStream};

/// Guest -> host vsock port for caretaker (5252 is the host -> guest agent port).
pub const CARETAKER_VSOCK_PORT: u32 = 5253;

#[must_use]
pub fn bridge_socket_path(vsock_uds: &Path, port: u32) -> PathBuf {
    let mut s = vsock_uds.as_os_str().to_owned();
    s.push(format!("_{port}"));
    PathBuf::from(s)
}

/// Is something answering at `target`? A live caretaker connection sits idle, a dead upstream closes at once, so:
/// connect, then wait briefly; EOF means down. (The forwarder accepts first and only then dials the CT.)
pub async fn probe(target: &str) -> Result<(), String> {
    use tokio::io::AsyncReadExt;
    let mut s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(target))
        .await
        .map_err(|_| format!("caretaker bridge {target}: connect timed out"))?
        .map_err(|e| format!("caretaker bridge {target}: {e}"))?;
    let mut b = [0u8; 1];
    match tokio::time::timeout(Duration::from_millis(400), s.read(&mut b)).await {
        Err(_) => Ok(()),
        Ok(Ok(0)) => Err(format!(
            "caretaker upstream behind {target} is down (connection closed at once)"
        )),
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("caretaker bridge {target}: {e}")),
    }
}

async fn relay(mut guest: UnixStream, target: String) {
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&target)).await {
        Ok(Ok(mut up)) => {
            let _ = tokio::io::copy_bidirectional(&mut guest, &mut up).await;
        }
        _ => drop(guest), // fail closed
    }
}

/// Listen on `uds` and relay every accepted connection to `target` until the task is aborted.
pub async fn serve(uds: PathBuf, target: String) -> std::io::Result<()> {
    let _ = std::fs::remove_file(&uds);
    let l = UnixListener::bind(&uds)?;
    loop {
        let (s, _) = l.accept().await?;
        tokio::spawn(relay(s, target.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn socket_name_follows_firecrackers_convention() {
        assert_eq!(
            bridge_socket_path(Path::new("/r/j/v.sock"), 5253),
            PathBuf::from("/r/j/v.sock_5253")
        );
    }

    #[tokio::test]
    async fn relays_bytes_both_ways_to_the_target() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = tcp.accept().await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&[b[3], b[2], b[1], b[0]]).await.unwrap();
        });
        let dir = std::env::temp_dir().join(format!("mvm-br1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let uds = dir.join("v.sock_5253");
        tokio::spawn(serve(uds.clone(), addr));
        while !uds.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut g = UnixStream::connect(&uds).await.unwrap();
        g.write_all(b"abcd").await.unwrap();
        let mut out = [0u8; 4];
        g.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"dcba");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fails_closed_when_the_target_is_down() {
        let dir = std::env::temp_dir().join(format!("mvm-br2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let uds = dir.join("v.sock_5253");
        // 127.0.0.1:1 refuses connections
        tokio::spawn(serve(uds.clone(), "127.0.0.1:1".into()));
        while !uds.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut g = UnixStream::connect(&uds).await.unwrap();
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(3), g.read(&mut b))
            .await
            .expect("closed, not hung")
            .unwrap();
        assert_eq!(n, 0, "guest connection is dropped, nothing is relayed");
        assert!(probe("127.0.0.1:1").await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
