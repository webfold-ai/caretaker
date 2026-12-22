//! `FaultboxEndpoint` against the real chaos server (the harness used to be tested only by string formatting,
//! which let it send a body the server could never parse and detach a toxic name the server never used).

use std::sync::Arc;
use std::time::{Duration, Instant};

use caretaker_chaos::api::{router, ApiState};
use caretaker_chaos::proxy::ProxyRegistry;
use caretaker_harness::FaultboxEndpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn round_trip(port: u16) -> Duration {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let t = Instant::now();
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    t.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_latency_slows_the_proxy_and_detach_by_kind_restores_it() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let listen = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let state = ApiState::new(
        Arc::new(ProxyRegistry::default()),
        Arc::new(|f| {
            tokio::spawn(f);
        }),
    );
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", api.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(api, router(state)).await.unwrap() });

    let ep = FaultboxEndpoint::new(url.clone());
    let created = tokio::task::spawn_blocking({
        let url = url.clone();
        move || {
            std::process::Command::new("curl")
                .args(["-fsS", "-X", "POST", "-d", &format!(r#"{{"name":"bench","listen":"127.0.0.1:{listen}","upstream":"127.0.0.1:{echo_port}"}}"#), &format!("{url}/proxies")])
                // The response has no newline and would run into libtest's next record.
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(created.success());

    let clean = round_trip(listen).await;
    let ep2 = ep.clone();
    tokio::task::spawn_blocking(move || ep2.attach_latency("bench", 150, 0))
        .await
        .unwrap()
        .unwrap();
    let slow = round_trip(listen).await;
    assert!(
        slow >= clean + Duration::from_millis(280),
        "latency toxic had no effect: {slow:?} vs {clean:?}"
    );

    tokio::task::spawn_blocking(move || ep.detach_toxic("bench", "latency"))
        .await
        .unwrap()
        .unwrap();
    let healed = round_trip(listen).await;
    assert!(
        healed < slow - Duration::from_millis(200),
        "detach by kind did not remove the toxic: {healed:?}"
    );
}
