//! The external-target kinds against a local HTTP server that records what it receives.

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::Router;
use caretaker_chaos::kinds::{
    arcbox::ArcboxClient, docker::DockerClient, k8s, lxc::LxdClient, pve::PveClient, spin,
};
use caretaker_chaos::ChaosError;

type Seen = Arc<Mutex<Vec<(String, String, Option<String>, String)>>>;

/// Serve everything with `status`; record (method, path?query, authorization, body).
async fn recorder(status: StatusCode) -> (String, Seen) {
    let seen: Seen = Arc::default();
    async fn handle(State((seen, status)): State<(Seen, StatusCode)>, req: Request) -> StatusCode {
        let (parts, body) = req.into_parts();
        let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
        let auth = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        seen.lock().unwrap().push((
            parts.method.to_string(),
            parts
                .uri
                .path_and_query()
                .map(ToString::to_string)
                .unwrap_or_default(),
            auth,
            String::from_utf8_lossy(&bytes).into_owned(),
        ));
        status
    }
    let app = Router::new()
        .fallback(handle)
        .with_state((Arc::clone(&seen), status));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, seen)
}

#[tokio::test]
async fn docker_kill_posts_the_right_path_and_treats_404_as_already_gone() {
    let (base, seen) = recorder(StatusCode::NO_CONTENT).await;
    DockerClient { host: base }.kill_container("abc").await.unwrap();
    assert_eq!(seen.lock().unwrap()[0].0, "POST");
    assert_eq!(seen.lock().unwrap()[0].1, "/containers/abc/kill");
    let (gone, _) = recorder(StatusCode::NOT_FOUND).await;
    DockerClient { host: gone }.kill_container("abc").await.unwrap();
    let (broken, _) = recorder(StatusCode::INTERNAL_SERVER_ERROR).await;
    assert!(matches!(
        DockerClient { host: broken }.kill_container("abc").await,
        Err(ChaosError::Target { target: "docker", .. })
    ));
}

#[tokio::test]
async fn k8s_delete_pod_sends_bearer_and_pve_sends_its_token_and_form_body() {
    let (base, seen) = recorder(StatusCode::OK).await;
    k8s::delete_pod(&base, "ns", "pod-1", "tok").await.unwrap();
    {
        let s = seen.lock().unwrap();
        assert_eq!(
            (s[0].0.as_str(), s[0].1.as_str(), s[0].2.as_deref()),
            ("DELETE", "/api/v1/namespaces/ns/pods/pod-1", Some("Bearer tok"))
        );
    }
    let pve = PveClient {
        base: base.clone(),
        token: "u@pam!t=s".into(),
        node: "n1".into(),
    };
    pve.stop_vm(101).await.unwrap();
    pve.snapshot_vm(101, "a b/c").await.unwrap();
    let s = seen.lock().unwrap();
    assert_eq!(s[1].1, "/api2/json/nodes/n1/qemu/101/status/stop");
    assert_eq!(s[1].2.as_deref(), Some("PVEAPIToken=u@pam!t=s"));
    assert_eq!(s[2].3, "snapname=a+b%2Fc", "the snapshot name is form-encoded");
}

#[tokio::test]
async fn lxd_spin_and_arcbox_hit_their_documented_endpoints() {
    let (base, seen) = recorder(StatusCode::OK).await;
    LxdClient {
        base_url: base.clone(),
    }
    .stop_container("c1")
    .await
    .unwrap();
    spin::restart_app(&base, "app").await.unwrap();
    spin::kill_instance(&base, "app", "i9").await.unwrap();
    let arc = ArcboxClient { api: base };
    arc.reset("p").await.unwrap();
    arc.swap("p", "q").await.unwrap();
    let s = seen.lock().unwrap();
    let got: Vec<(&str, &str)> = s.iter().map(|r| (r.0.as_str(), r.1.as_str())).collect();
    assert_eq!(
        got,
        [
            ("PUT", "/containers/c1/state"),
            ("POST", "/v1/apps/app/restart"),
            ("DELETE", "/v1/apps/app/instances/i9"),
            ("POST", "/v1/profiles/p/reset"),
            ("POST", "/v1/profiles/p/swap?to=q"),
        ]
    );
    assert_eq!(s[0].3, r#"{"action":"stop","force":true}"#);
}
