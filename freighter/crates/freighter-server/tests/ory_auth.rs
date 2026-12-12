//! The Ory backend through the real Freighter router: the Cargo surface and the OCI surface must give the same answer, and the same
//! named refusal, for the same token. The issuer is a loopback JWKS stub with run-time generated keys (no key material in the tree).
//!
//! Run with `cargo test -p freighter-server --features oci-test-engine --test ory_auth`.
#![cfg(feature = "oci-test-engine")]

pub mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use common::{MockIndexProvider, MockStorageProvider, ServiceStateBuilder};
use freighter_auth::ory_backend::{Config, OryAuthProvider};
use freighter_auth::ory_testkit::{Claims, Issuer, Signer};
use freighter_server::{oci, router_with};
use summ_server::backend::{Backend, Engine};
use tower::ServiceExt;

const AUD: &str = "freighter";

async fn app(issuer: &Issuer, dir: &std::path::Path) -> Router {
    let mut state = ServiceStateBuilder::default();
    state.config.auth_required = true;
    let config = state.config.clone();
    let registry: Arc<dyn summ_server::seam::Registry> = Arc::new(
        Backend::open(dir, Engine::Redb, summ_registry::RegistryOptions::default())
            .expect("open registry"),
    );
    let auth = OryAuthProvider::new(Config {
        auth_issuer: issuer.url.clone(),
        auth_audience: AUD.into(),
        auth_jwks_url: None,
        auth_publish_subjects: ["ci-publisher".to_owned()].into(),
        auth_read_scopes: ["freighter.read".to_owned()].into(),
        auth_push_scopes: ["freighter.push".to_owned()].into(),
        auth_jwks_max_stale_secs: 14400,
    })
    .expect("config");
    router_with(
        config,
        Box::new(MockIndexProvider::default()),
        Box::new(MockStorageProvider),
        Box::new(auth),
        |s| oci::from_parts(registry, s),
    )
}

async fn get(app: &Router, uri: &str, authorization: Option<String>) -> (StatusCode, String) {
    let mut request = Request::builder().uri(uri);
    if let Some(value) = authorization {
        request = request.header(header::AUTHORIZATION, value);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn both_surfaces_answer_the_same_token_the_same_way() {
    let key = Signer::generate("k1");
    let imposter = Signer::generate("k1");
    let issuer = Issuer::start(&[&key]).await;
    let dir = tempfile::tempdir().unwrap();
    let app = app(&issuer, dir.path()).await;
    let iss = issuer.url.as_str();
    let claims = |iss, aud, exp_in| Claims {
        iss,
        aud,
        sub: "someone",
        exp_in,
        nbf_in: None,
        extra: Some(serde_json::json!({ "scp": ["freighter.read"] })),
    };

    // (label, token or none, the refusal named in both bodies when refused)
    let cases: Vec<(&str, Option<String>, Option<&str>)> = vec![
        (
            "minted by our issuer",
            Some(key.mint(&claims(iss, AUD, 300))),
            None,
        ),
        (
            "wrong key",
            Some(imposter.mint(&claims(iss, AUD, 300))),
            Some("bad_signature"),
        ),
        (
            "wrong issuer",
            Some(key.mint(&claims("https://elsewhere.example", AUD, 300))),
            Some("wrong_issuer"),
        ),
        (
            "wrong audience",
            Some(key.mint(&claims(iss, "another-service", 300))),
            Some("wrong_audience"),
        ),
        (
            "expired",
            Some(key.mint(&claims(iss, AUD, -3600))),
            Some("token_expired"),
        ),
        ("no token", None, Some("token_absent")),
    ];

    for (label, token, refusal) in cases {
        // Cargo: the sparse index fetch of an unknown crate (auth passes -> 404 from the empty index). OCI: the /v2/ ping (auth passes -> 200).
        let cargo_header = token.clone();
        let oci_header = token.as_ref().map(|t| format!("Bearer {t}"));
        let (cargo_status, cargo_body) = get(&app, "/index/cr/at/crate", cargo_header).await;
        let (oci_status, oci_body) = get(&app, "/v2/", oci_header).await;
        match refusal {
            None => {
                assert_eq!(
                    cargo_status,
                    StatusCode::NOT_FOUND,
                    "{label}: cargo should pass auth and find nothing"
                );
                assert_eq!(oci_status, StatusCode::OK, "{label}: oci should pass auth");
            }
            Some(name) => {
                assert_eq!(cargo_status, StatusCode::UNAUTHORIZED, "{label}: cargo");
                assert_eq!(oci_status, StatusCode::UNAUTHORIZED, "{label}: oci");
                assert!(
                    cargo_body.contains(name),
                    "{label}: cargo body names {name}"
                );
                assert!(oci_body.contains(name), "{label}: oci body names {name}");
            }
        }
        if let Some(t) = &token {
            assert!(
                !cargo_body.contains(t.as_str()) && !oci_body.contains(t.as_str()),
                "{label}: the token is never echoed"
            );
        }
    }
}

#[tokio::test]
async fn basic_auth_with_the_token_as_password_is_the_same_token_on_oci() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    let key = Signer::generate("k1");
    let issuer = Issuer::start(&[&key]).await;
    let dir = tempfile::tempdir().unwrap();
    let app = app(&issuer, dir.path()).await;
    let token = key.mint(&Claims {
        iss: &issuer.url,
        aud: AUD,
        sub: "someone",
        exp_in: 300,
        nbf_in: None,
        extra: Some(serde_json::json!({ "scp": ["freighter.read"] })),
    });
    let basic = format!("Basic {}", STANDARD.encode(format!("ignored:{token}")));
    assert_eq!(get(&app, "/v2/", Some(basic)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn scopes_are_enforced_on_the_oci_surface_with_a_named_reason() {
    use axum::http::Method;
    let key = Signer::generate("k1");
    let issuer = Issuer::start(&[&key]).await;
    let dir = tempfile::tempdir().unwrap();
    let app = app(&issuer, dir.path()).await;
    let mint = |sub: &str, extra: Option<serde_json::Value>| {
        key.mint(&Claims {
            iss: &issuer.url,
            aud: AUD,
            sub,
            exp_in: 300,
            nbf_in: None,
            extra,
        })
    };
    let post = |token: String| {
        let app = app.clone();
        async move {
            let request = Request::builder()
                .method(Method::POST)
                .uri("/v2/r/blobs/uploads/")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            (
                status,
                String::from_utf8_lossy(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                    .into_owned(),
            )
        }
    };
    // read-only token: pull works, push is refused for the missing scope, by name
    let reader = mint(
        "ci-publisher",
        Some(serde_json::json!({ "scp": ["freighter.read"] })),
    );
    assert_eq!(
        get(&app, "/v2/", Some(format!("Bearer {reader}"))).await.0,
        StatusCode::OK
    );
    let (status, body) = post(reader).await;
    assert_eq!(
        (status, body.contains("insufficient scope: freighter.push")),
        (StatusCode::FORBIDDEN, true),
        "{body}"
    );
    // push-only token: cannot read, by name
    let pusher = mint(
        "ci-publisher",
        Some(serde_json::json!({ "scope": "freighter.push" })),
    );
    let (status, body) = get(&app, "/v2/", Some(format!("Bearer {pusher}"))).await;
    assert_eq!(
        (status, body.contains("insufficient scope: freighter.read")),
        (StatusCode::FORBIDDEN, true),
        "{body}"
    );
    // both scopes and an allow-listed subject: the upload starts
    let both = mint(
        "ci-publisher",
        Some(serde_json::json!({ "scp": ["freighter.read", "freighter.push"] })),
    );
    assert_eq!(post(both).await.0, StatusCode::ACCEPTED);
    // the push scope without the allow-listed subject is still forbidden (not a scope problem)
    let stranger = mint(
        "someone",
        Some(serde_json::json!({ "scp": ["freighter.read", "freighter.push"] })),
    );
    let (status, body) = post(stranger).await;
    assert_eq!(
        (status, body.contains("insufficient scope")),
        (StatusCode::FORBIDDEN, false),
        "{body}"
    );
    // no scope claim at all: refused for reads too
    let bare = mint("ci-publisher", None);
    assert_eq!(
        get(&app, "/v2/", Some(format!("Bearer {bare}"))).await.0,
        StatusCode::FORBIDDEN
    );
    // and the Cargo surface says the same
    assert_eq!(
        get(
            &app,
            "/index/cr/at/crate",
            Some(pusher_header(&key, &issuer))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
}

fn pusher_header(key: &Signer, issuer: &Issuer) -> String {
    key.mint(&Claims {
        iss: &issuer.url,
        aud: AUD,
        sub: "x",
        exp_in: 300,
        nbf_in: None,
        extra: Some(serde_json::json!({ "scp": ["freighter.push"] })),
    })
}

/// Cross-repository mount and plain push through the real `/v2` stack. A mount pushes to the target AND reads the source, so it needs both
/// scopes; a plain push needs only the push scope. (A mutant that dropped the mount's source-read check survived the suite before these.)
#[tokio::test]
async fn a_mount_needs_both_scopes_and_a_plain_push_only_the_push_scope() {
    use axum::http::Method;
    let key = Signer::generate("k1");
    let issuer = Issuer::start(&[&key]).await;
    let dir = tempfile::tempdir().unwrap();
    let app = app(&issuer, dir.path()).await;
    let mint = |extra: Option<serde_json::Value>| {
        key.mint(&Claims {
            iss: &issuer.url,
            aud: AUD,
            sub: "ci-publisher",
            exp_in: 300,
            nbf_in: None,
            extra,
        })
    };
    let post = |uri: String, token: String| {
        let app = app.clone();
        async move {
            let request = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            (
                status,
                String::from_utf8_lossy(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                    .into_owned(),
            )
        }
    };
    let digest = format!("sha256:{}", "0".repeat(64));
    let mount = format!("/v2/target/blobs/uploads/?mount={digest}&from=source/repo");
    let plain = "/v2/target/blobs/uploads/".to_owned();

    let push_only = mint(Some(serde_json::json!({ "scp": ["freighter.push"] })));
    let read_only = mint(Some(serde_json::json!({ "scp": ["freighter.read"] })));
    let both = mint(Some(
        serde_json::json!({ "scp": ["freighter.read", "freighter.push"] }),
    ));
    let split = mint(Some(
        serde_json::json!({ "scp": ["freighter.read"], "scope": "freighter.push" }),
    ));
    let split_other_way = mint(Some(
        serde_json::json!({ "scp": "freighter.push", "scope": ["freighter.read"] }),
    ));

    // mount from a source the token cannot read: refused, naming freighter.read
    let (status, body) = post(mount.clone(), push_only.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("insufficient scope: freighter.read"),
        "{body}"
    );
    // mount with only the read scope: refused, naming freighter.push
    let (status, body) = post(mount.clone(), read_only.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("insufficient scope: freighter.push"),
        "{body}"
    );
    // both scopes, in one claim or split across scp and scope: the mount starts (unknown blob -> a normal upload session, 202)
    for (label, token) in [
        ("both in scp", both.clone()),
        ("split scp/scope", split),
        ("split scope/scp", split_other_way),
    ] {
        let (status, body) = post(mount.clone(), token).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{label}: {body}");
    }
    // the plain cases that must stay as they are
    assert_eq!(
        post(plain.clone(), push_only).await.0,
        StatusCode::ACCEPTED,
        "push-only token, plain push"
    );
    let (status, body) = post(plain.clone(), read_only).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read-only token, plain push: {body}"
    );
    assert!(
        body.contains("insufficient scope: freighter.push"),
        "{body}"
    );
    assert_eq!(
        post(plain, both).await.0,
        StatusCode::ACCEPTED,
        "both scopes, plain push"
    );
}
