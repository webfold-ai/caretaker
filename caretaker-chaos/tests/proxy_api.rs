//! End-to-end integration test: bind a proxy, attach toxics via the
//! REST API, run a connection through, verify each toxic kind.

use faultbox_core::api::{router, ApiState};
use faultbox_core::proxy::{Proxy, ProxyRegistry};
use faultbox_core::toxic::{Toxic, ToxicAttrs, ToxicKind};
use hashtrinity::codec::syntax::{parse_surface, render_surface, Atom, Surface, SyntaxTerm};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use transport::http_client::Client;

#[tokio::test]
async fn latency_toxic_slows_echo() {
    // 1) Start a simple echo server upstream.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 { break; }
                    s.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    // 2) Start a faultbox proxy in front of the echo server.
    let listen_port = pick_port().await;
    let proxy = Arc::new(Proxy::new(faultbox_core::proxy::ProxySpec {
        name: "echo".into(),
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{}", echo_addr.port()),
    }));
    let proxy_for_serve = Arc::clone(&proxy);
    tokio::spawn(async move {
        let _ = proxy_for_serve.serve().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3) Attach a 200ms latency toxic via the data-plane directly.
    use faultbox_core::toxic::{Toxic, ToxicAttrs, ToxicKind};
    proxy.add_toxic(Toxic {
        name: "lat-200".into(),
        kind: ToxicKind::Latency,
        attributes: ToxicAttrs {
            latency_ms: Some(200),
            jitter_ms: Some(0),
            ..Default::default()
        },
        stream: 1.0,
    }).await.unwrap();

    // 4) Time a small write through the proxy.
    let mut s = tokio::net::TcpStream::connect(format!("127.0.0.1:{listen_port}")).await.unwrap();
    let t0 = Instant::now();
    s.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut buf)).await.unwrap().unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(n, 5);
    assert_eq!(&buf, b"hello");
    // 200ms latency toxic ⇒ round-trip ≥ ~180ms.
    assert!(elapsed >= Duration::from_millis(180),
            "expected ≥ 180ms, got {elapsed:?}");
}

#[tokio::test]
async fn rest_api_adds_and_lists_toxics() {
    let listen_port = pick_port().await;
    let registry = Arc::new(ProxyRegistry::default());
    let app = router(ApiState { registry: Arc::clone(&registry) });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = Client::new();

    // Build proxy-create body.
    let proxy_body = render_surface(&SyntaxTerm::Bu(vec![
        ("name".to_string(), SyntaxTerm::B(Atom::Str("p1".to_string()))),
        ("listen".to_string(), SyntaxTerm::B(Atom::Str(format!("127.0.0.1:{listen_port}")))),
        ("upstream".to_string(), SyntaxTerm::B(Atom::Str("127.0.0.1:9".to_string()))),
    ]), Surface::Json);
    let resp = client.post(format!("http://{api_addr}/proxies"))
        .header("content-type", "application/json")
        .body_bytes(proxy_body.into_bytes())
        .send().await.unwrap();
    assert!(resp.status().is_success(), "add proxy failed: {:?}", resp.status());

    // Build latency-toxic-add body.
    let toxic_body = render_surface(&SyntaxTerm::Bu(vec![
        ("type".to_string(), SyntaxTerm::B(Atom::Str("latency".to_string()))),
        ("attributes".to_string(), SyntaxTerm::Bu(vec![
            ("latency".to_string(), SyntaxTerm::B(Atom::Num("100".to_string()))),
        ])),
        ("toxicity".to_string(), SyntaxTerm::B(Atom::Num("1.0".to_string()))),
    ]), Surface::Json);
    let resp = client.post(format!("http://{api_addr}/proxies/p1/toxics"))
        .header("content-type", "application/json")
        .body_bytes(toxic_body.into_bytes())
        .send().await.unwrap();
    assert!(resp.status().is_success(), "add toxic failed: {:?}", resp.status());

    // List toxics.
    let resp = client.get(format!("http://{api_addr}/proxies/p1/toxics"))
        .send().await.unwrap();
    assert!(resp.status().is_success());
    let body_str = resp.text().await.unwrap();
    let body_term = parse_surface(Surface::Json, &body_str).unwrap();
    let toxics = match body_term {
        SyntaxTerm::Bu(m) => match m.iter().find(|(k, _)| k == "toxics").map(|(_, v)| v) {
            Some(SyntaxTerm::Fourth(t)) => t.clone(),
            _ => panic!("expected toxics array in {body_str}"),
        },
        _ => panic!("expected object"),
    };
    assert_eq!(toxics.len(), 1);
    if let SyntaxTerm::Bu(m) = &toxics[0] {
        if let Some(SyntaxTerm::B(Atom::Str(k))) = m.iter().find(|(k, _)| k == "kind").map(|(_, v)| v) {
            assert_eq!(k, "latency");
        } else {
            panic!("kind not a string");
        }
    } else {
        panic!("toxic not an object");
    }
}

async fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

// ---- Toxic-kind integration tests --------------------------------------
//
// Each test wires up a tiny upstream echo + a faultbox proxy, attaches
// one toxic, and times the round-trip. Toxics that *delay* assert a
// lower bound; toxics that *drop* assert the connection closed before
// the read timeout.

async fn setup_echo_proxy(
    toxic: Option<Toxic>,
) -> (String, tokio::task::JoinHandle<()>) {
    // 1) Upstream echo.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_handle = tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 { break; }
                    s.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });

    // 2) faultbox proxy.
    let listen_port = pick_port().await;
    let proxy = Arc::new(Proxy::new(faultbox_core::proxy::ProxySpec {
        name: "echo".into(),
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{}", echo_addr.port()),
    }));
    if let Some(t) = toxic {
        proxy.add_toxic(t).await.unwrap();
    }
    let proxy_for_serve = Arc::clone(&proxy);
    let serve_handle = tokio::spawn(async move {
        let _ = proxy_for_serve.serve().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (format!("127.0.0.1:{listen_port}"), serve_handle)
}

#[tokio::test]
async fn bandwidth_toxic_throttles_throughput() {
    // 1 KB/s limit on a 4 KB round trip = several seconds of throttling.
    let (addr, _h) = setup_echo_proxy(Some(Toxic {
        name: "bw-1kbps".into(),
        kind: ToxicKind::Bandwidth,
        attributes: ToxicAttrs {
            rate_kbps: Some(1),
            ..Default::default()
        },
        stream: 1.0,
    })).await;

    let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
    // The toxic throttles both directions of the proxy, and this upstream echoes, so the
    // bytes cross a 1 KB/s pipe twice: 4 KB is about 8 s there and back.
    let payload = vec![0u8; 4 * 1024];
    let t0 = Instant::now();
    s.write_all(&payload).await.unwrap();
    // Assert ≥ 2 s (loose bound, accounts for the token-bucket approx
    // + the fact that the first chunk may not pay full latency).
    let mut buf = vec![0u8; 4 * 1024];
    let res = tokio::time::timeout(Duration::from_secs(20), s.read_exact(&mut buf)).await;
    let elapsed = t0.elapsed();
    assert!(res.is_ok(), "bandwidth test timed out at {elapsed:?}");
    assert!(elapsed >= Duration::from_secs(2),
            "expected ≥ 2s, got {elapsed:?}");
}

#[tokio::test]
async fn reset_peer_toxic_closes_connection() {
    // Probability 1.0 — every connection is dropped. The proxy returns
    // ConnectionReset which the read sees as an EOF.
    let (addr, _h) = setup_echo_proxy(Some(Toxic {
        name: "rp-100".into(),
        kind: ToxicKind::ResetPeer,
        attributes: ToxicAttrs::default(),
        stream: 1.0,
    })).await;

    let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; 1];
        s.read_exact(&mut buf).await
    }).await;
    // Either the read errors out (RST) or returns 0 bytes (EOF).
    let inner = res.expect("reset_peer should close within 3s");
    let closed = match &inner { Ok(n) => *n == 0, Err(_) => true };
    assert!(closed, "expected reset_peer to close, got {inner:?}");
}

#[tokio::test]
async fn timeout_toxic_closes_idle_connection() {
    // 100 ms idle timeout — a connection that holds open without
    // sending data should die within ~100 ms.
    let (addr, _h) = setup_echo_proxy(Some(Toxic {
        name: "t-100".into(),
        kind: ToxicKind::Timeout,
        attributes: ToxicAttrs {
            timeout_ms: Some(100),
            ..Default::default()
        },
        stream: 1.0,
    })).await;

    let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
    // Don't send anything; wait past the timeout.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; 1];
        s.read_exact(&mut buf).await
    }).await;
    // The read should fail (the proxy closed) within 3 s.
    assert!(res.is_ok(), "timeout should fire within 3s");
    let inner = res.unwrap();
    let closed = match &inner { Ok(n) => *n == 0, Err(_) => true };
    assert!(closed, "expected timeout to close, got {inner:?}");
}

#[tokio::test]
async fn no_toxics_means_zero_overhead() {
    // No toxic attached — round-trip should be sub-millisecond.
    let (addr, _h) = setup_echo_proxy(None).await;

    let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let t0 = Instant::now();
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut buf)).await.unwrap().unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(n, 4);
    assert_eq!(&buf, b"ping");
    assert!(elapsed < Duration::from_millis(50),
            "no-toxics round-trip should be sub-50ms, got {elapsed:?}");
}

/// A request through the proxy reaches the upstream, and the upstream's own reply comes back: the bytes are forwarded, not echoed
/// to their sender. (An echo upstream cannot tell the two apart, which is how a proxy that forwarded nothing passed every echo test.)
#[tokio::test]
async fn bytes_are_forwarded_to_the_upstream_and_its_reply_comes_back() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    tokio::spawn(async move {
        let (mut s, _) = upstream.accept().await.unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap();
        let _ = seen_tx.send(buf[..n].to_vec());
        s.write_all(b"pong").await.unwrap();
    });

    let listen_port = pick_port().await;
    let proxy = Arc::new(Proxy::new(faultbox_core::proxy::ProxySpec {
        name: "fwd".into(),
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{}", upstream_addr.port()),
    }));
    let serve = Arc::clone(&proxy);
    tokio::spawn(async move {
        let _ = serve.serve().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{listen_port}")).await.unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply)).await.expect("no reply within 5 s").unwrap();
    assert_eq!(&reply, b"pong", "the client must get the upstream's reply, not its own bytes back");
    assert_eq!(seen_rx.await.unwrap(), b"ping", "the upstream must receive what the client sent");
}
