//! Peek at `lore:results` on a running sangdb instance and print what's there -- a manual
//! verification tool, `cargo run --example peek_results -p lease-client-sangdb -- <addr>`.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:6390".to_string());
    let mut stream = tokio::net::TcpStream::connect(&addr).await.expect("connect");
    let req = b"*3\r\n$5\r\nBRPOP\r\n$12\r\nlore:results\r\n$1\r\n2\r\n";
    stream.write_all(req).await.expect("write");
    let mut buf = vec![0u8; 65536];
    let n = tokio::time::timeout(std::time::Duration::from_secs(4), stream.read(&mut buf))
        .await
        .expect("timed out waiting for a reply")
        .expect("read");
    println!("{}", String::from_utf8_lossy(&buf[..n]));
}
