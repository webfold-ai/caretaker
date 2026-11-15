//! Integration tests for faultbox-overwatch: dialkey-authenticated
//! transport::NativeEndpoint, bastion enrollment, gossip topic, and
//! end-to-end HTTP/1.1 over the dialkey-authenticated BiStream.

use faultbox_overwatch::{chaos_topic, Overwatch};
use transport::Connection;

#[tokio::test]
async fn two_overwatch_instances_have_distinct_peer_ids() {
    let a = Overwatch::bind_random().await.expect("bind A");
    let b = Overwatch::bind_random().await.expect("bind B");
    assert_ne!(a.peer_id, b.peer_id);
    assert_ne!(a.secret_key, b.secret_key);
    assert_ne!(a.local_addr, b.local_addr);
}

#[tokio::test]
async fn bastion_mint_then_enroll_pins_peer() {
    let ow = Overwatch::bind_random().await.expect("bind");
    let token = ow.mint_token("test-peer", std::time::Duration::from_secs(60));
    let peer_id: transport::PeerId = [42u8; 32];
    ow.bastion
        .enroll(&token, peer_id)
        .expect("enrollment with valid token succeeds");
}

#[tokio::test]
async fn bastion_enroll_with_unknown_token_fails() {
    let ow = Overwatch::bind_random().await.expect("bind");
    let bogus = [9u8; 32];
    let peer_id: transport::PeerId = [42u8; 32];
    assert!(ow.bastion.enroll(&bogus, peer_id).is_err());
}

#[tokio::test]
async fn chaos_topic_is_deterministic() {
    let a = chaos_topic();
    let b = chaos_topic();
    assert_eq!(a, b);
    let other = transport::gossip::topic_id_for("faultbox.different");
    assert_ne!(a, other);
}

#[tokio::test]
async fn accept_loop_handles_one_inbound_peer() {
    use std::sync::Arc;
    use std::time::Duration;

    let server = Arc::new(Overwatch::bind_random().await.expect("server"));
    let server_clone = Arc::clone(&server);
    let server_handle = tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(1), faultbox_overwatch::serve(server_clone)).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = transport::native::NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
    let client_id = <transport::native::NativeEndpoint as transport::Transport>::id(&client);
    server.pin(client_id, "test-client");

    let connect_result = tokio::time::timeout(
        Duration::from_millis(500),
        <transport::native::NativeEndpoint as transport::Transport>::connect(
            &client,
            &server.local_addr,
            b"faultbox/0",
        ),
    ).await;

    server_handle.abort();
    assert!(connect_result.is_ok(), "connect should complete within 500ms");
    let conn = connect_result.unwrap().expect("transport::Transport::connect");
    assert_eq!(conn.peer_id(), server.peer_id, "server's authenticated peer_id");
}

#[tokio::test]
async fn http_get_over_dialkey_authenticated_bistream() {
    use faultbox_overwatch::{serve, Overwatch, OwnedHalvesDuplex};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1) Server: bind overwatch + start serving on a background task.
    let server = Arc::new(Overwatch::bind_random().await.expect("server bind"));
    let server_addr = server.local_addr.clone();
    let server_for_serve = Arc::clone(&server);
    let server_handle = tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(3), serve(server_for_serve)).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 2) Client: dialkey-pin ourselves on the server so bastion accepts us.
    let client = transport::native::NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
    let client_id = <transport::native::NativeEndpoint as transport::Transport>::id(&client);
    server.pin(client_id, "test-peer");

    // 3) Connect — NativeEndpoint::connect returns NativeConnection
    //    (concrete type), so we can call raw_halves() directly. The
    //    Transport trait abstracts over runtime-tokio for the BiStream
    //    surface; raw_halves is the iroh-free escape hatch for HTTP.
    let conn = tokio::time::timeout(
        Duration::from_millis(500),
        <transport::native::NativeEndpoint as transport::Transport>::connect(
            &client,
            &server_addr,
            b"faultbox/0",
        ),
    ).await.expect("connect within 500ms")
     .expect("transport::Transport::connect");
    assert_eq!(conn.peer_id(), server.peer_id, "server peer_id authenticated by handshake");

    // 4) Raw halves — drive HTTP/1.1 over the connection itself
    //    (handshake-authenticated, plaintext bytes).
    let (raw_read, raw_write) = conn.raw_halves();
    let mut duplex = OwnedHalvesDuplex::new(raw_read, raw_write);

    let req = b"GET /proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    duplex.write_all(req).await.expect("write request");
    // Do NOT shutdown — want the server to see an open connection,
    // so hyper can write the response back on the same stream.
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), duplex.read(&mut buf))
        .await.expect("read within 2s").expect("read");
    server_handle.abort();
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.starts_with("HTTP/1.1 200"), "expected 200 OK, got: {}", &response[..response.len().min(120)]);
    assert!(response.contains("proxies"), "expected `proxies` key in body");
}
