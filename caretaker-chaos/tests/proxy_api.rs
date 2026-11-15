//! End to end: a real echo server, a real proxy and the real REST router. No mocks.

use std::sync::Arc;
use std::time::{Duration, Instant};

use caretaker_chaos::api::{authed_router, router, ApiState};
use caretaker_chaos::auth::{KeyStore, RequireApiKey};
use caretaker_chaos::proxy::{Proxy, ProxyRegistry, ProxySpec};
use caretaker_chaos::toxic::{Toxic, ToxicAttrs, ToxicKind};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A running proxy in front of a fresh echo server; returns (proxy, listen port).
async fn proxied_echo() -> (Arc<Proxy>, u16) {
    let upstream = echo_server().await;
    let listen = free_port().await;
    let proxy = Arc::new(Proxy::new(ProxySpec {
        name: "echo".into(),
        listen: format!("127.0.0.1:{listen}"),
        upstream: format!("127.0.0.1:{upstream}"),
    }));
    let listener = proxy.bind().await.unwrap();
    let p = Arc::clone(&proxy);
    tokio::spawn(async move {
        let _ = p.serve_on(listener).await;
    });
    (proxy, listen)
}

fn toxic(name: &str, kind: ToxicKind, attrs: ToxicAttrs, stream: f64) -> Toxic {
    Toxic {
        name: name.into(),
        kind,
        attributes: attrs,
        stream,
    }
}

async fn round_trip(port: u16) -> std::io::Result<Duration> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    let t0 = Instant::now();
    s.write_all(b"hello").await?;
    let mut buf = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await??;
    assert_eq!(&buf, b"hello");
    Ok(t0.elapsed())
}

#[tokio::test]
async fn clean_proxy_passes_bytes_and_counts_them() {
    let (proxy, port) = proxied_echo().await;
    round_trip(port).await.unwrap();
    assert!(
        proxy
            .stats
            .bytes_proxied
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 10,
        "5 bytes each way"
    );
    assert!(
        proxy
            .stats
            .connections_total
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
}

#[tokio::test]
async fn latency_toxic_slows_each_direction() {
    let (proxy, port) = proxied_echo().await;
    let clean = round_trip(port).await.unwrap();
    proxy
        .add_toxic(toxic(
            "lat",
            ToxicKind::Latency,
            ToxicAttrs {
                latency_ms: Some(200),
                ..Default::default()
            },
            1.0,
        ))
        .await
        .unwrap();
    let slow = round_trip(port).await.unwrap();
    // 200 ms in each direction.
    assert!(slow >= Duration::from_millis(380), "{slow:?}");
    assert!(
        slow >= clean + Duration::from_millis(380),
        "toxic added {:?} over a clean {clean:?}",
        slow - clean
    );
}

#[tokio::test]
async fn bandwidth_toxic_throttles() {
    let (proxy, port) = proxied_echo().await;
    // 1 KB/s: the 5-byte echo costs ~5 ms each way; a 2 KB write must take at least a second to come back.
    proxy
        .add_toxic(toxic(
            "bw",
            ToxicKind::Bandwidth,
            ToxicAttrs {
                rate_kbps: Some(2),
                ..Default::default()
            },
            1.0,
        ))
        .await
        .unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let t0 = Instant::now();
    s.write_all(&[7u8; 2048]).await.unwrap();
    let mut buf = vec![0u8; 2048];
    s.read_exact(&mut buf).await.unwrap();
    assert!(t0.elapsed() >= Duration::from_millis(1800), "{:?}", t0.elapsed());
}

#[tokio::test]
async fn reset_peer_closes_the_connection_and_removing_it_heals() {
    let (proxy, port) = proxied_echo().await;
    proxy
        .add_toxic(toxic("rst", ToxicKind::ResetPeer, ToxicAttrs::default(), 1.0))
        .await
        .unwrap();
    assert!(
        round_trip(port).await.is_err(),
        "a 100% reset_peer must break the round trip"
    );
    proxy.remove_toxic("rst").await.unwrap();
    round_trip(port).await.unwrap();
}

#[tokio::test]
async fn timeout_toxic_closes_an_idle_connection() {
    let (proxy, port) = proxied_echo().await;
    proxy
        .add_toxic(toxic(
            "to",
            ToxicKind::Timeout,
            ToxicAttrs {
                timeout_ms: Some(150),
                ..Default::default()
            },
            1.0,
        ))
        .await
        .unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
        .await
        .expect("proxy must close the idle connection");
    assert!(matches!(n, Ok(0) | Err(_)));
}

fn state() -> ApiState {
    ApiState::new(
        Arc::new(ProxyRegistry::default()),
        Arc::new(|f| {
            tokio::spawn(f);
        }),
    )
}

async fn serve_api(app: axum::Router) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn rest_api_creates_a_working_proxy_adds_lists_and_removes_toxics() {
    let base = serve_api(router(state())).await;
    let c = reqwest::Client::new();
    let upstream = echo_server().await;
    let listen = free_port().await;

    let r = c.post(format!("{base}/proxies")).json(&json!({"name": "p1", "listen": format!("127.0.0.1:{listen}"), "upstream": format!("127.0.0.1:{upstream}")})).send().await.unwrap();
    assert_eq!(r.status(), 201);
    // The proxy created over REST really forwards.
    let clean = round_trip(listen).await.unwrap();

    let dup = c
        .post(format!("{base}/proxies"))
        .json(&json!({"name": "p1", "listen": "127.0.0.1:0", "upstream": "127.0.0.1:9"}))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), 409);
    let busy = c
        .post(format!("{base}/proxies"))
        .json(&json!({"name": "p2", "listen": format!("127.0.0.1:{listen}"), "upstream": "127.0.0.1:9"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        busy.status(),
        400,
        "a busy listen address must be reported, not swallowed"
    );

    let r = c
        .post(format!("{base}/proxies/p1/toxics"))
        .json(&json!({"type": "latency", "attributes": {"latency": 250}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let created: Value = r.json().await.unwrap();
    let name = created["name"].as_str().unwrap().to_string();
    assert_eq!(
        name, "latency",
        "unnamed toxics are named after their type, so DELETE .../toxics/latency works"
    );
    assert_eq!(created["attributes"]["latency_ms"], 250);

    let listed: Value = c
        .get(format!("{base}/proxies/p1/toxics"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["toxics"].as_array().unwrap().len(), 1);
    assert_eq!(listed["toxics"][0]["kind"], "latency");
    assert!(round_trip(listen).await.unwrap() >= clean + Duration::from_millis(450));

    assert_eq!(
        c.post(format!("{base}/proxies/p1/toxics"))
            .json(&json!({"type": "nope"}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        c.post(format!("{base}/proxies/p1/toxics"))
            .body("not json")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        c.post(format!("{base}/proxies/missing/toxics"))
            .json(&json!({"type": "latency"}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    assert_eq!(
        c.delete(format!("{base}/proxies/p1/toxics/{name}"))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        c.delete(format!("{base}/proxies/p1/toxics/{name}"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let healed = round_trip(listen).await.unwrap();
    assert!(
        healed < clean + Duration::from_millis(300),
        "{healed:?} vs clean {clean:?}"
    );
}

#[tokio::test]
async fn auth_layer_distinguishes_missing_wrong_and_scoped_tokens() {
    let mut keys = KeyStore::empty();
    keys.add_raw(b"seed", "ops", "tok-ops", vec!["chaos".into()]);
    keys.add_raw(b"seed", "ro", "tok-ro", vec!["read".into()]);
    let app = authed_router(
        state(),
        RequireApiKey::with("chaos".into(), keys, Some(b"seed".to_vec())),
    );
    let base = serve_api(app).await;
    let c = reqwest::Client::new();
    let get = |tok: Option<&str>| {
        let r = c.get(format!("{base}/proxies"));
        match tok {
            Some(t) => r.bearer_auth(t),
            None => r,
        }
        .send()
    };
    assert_eq!(get(None).await.unwrap().status(), 401);
    assert_eq!(get(Some("tok-bad")).await.unwrap().status(), 401);
    assert_eq!(get(Some("tok-ro")).await.unwrap().status(), 403);
    assert_eq!(get(Some("tok-ops")).await.unwrap().status(), 200);
}

#[tokio::test]
async fn deleting_a_proxy_frees_its_port_and_stops_forwarding() {
    let base = serve_api(router(state())).await;
    let c = reqwest::Client::new();
    let upstream = echo_server().await;
    let listen = free_port().await;
    let body = json!({"name": "gone", "listen": format!("127.0.0.1:{listen}"), "upstream": format!("127.0.0.1:{upstream}")});
    assert_eq!(
        c.post(format!("{base}/proxies"))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    round_trip(listen).await.unwrap();
    assert_eq!(
        c.delete(format!("{base}/proxies/gone"))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    // The listener must be closed: connecting fails (poll briefly, the accept loop exits asynchronously).
    let mut closed = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", listen)).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(closed, "port {listen} still accepts connections after DELETE");
    // And it can be bound again.
    TcpListener::bind(("127.0.0.1", listen)).await.unwrap();
}
