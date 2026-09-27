//! Integration tests for faultbox-overwatch: dialkey-authenticated
//! transport::NativeEndpoint, bastion enrollment, gossip topic.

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
    // Different topic name → different topic id.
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
        // The serve() function runs forever; race it against a
        // 1-second deadline via tokio::time::timeout.
        let _ = tokio::time::timeout(Duration::from_secs(1), serve(server_clone)).await;
    });

    // Allow the listener to bind.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Open a transport::NativeEndpoint and try to connect.
    // (This is the iroh-free path: NativeEndpoint::bind +
    //  Transport::connect + open_bi.)
    let client = transport::native::NativeEndpoint::bind("127.0.0.1:0").await.unwrap();
    let client_id = <transport::native::NativeEndpoint as transport::Transport>::id(&client);
    server.pin(client_id, "test-client");

    // Connect to the server. The first accept produces a NativeConnection.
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
