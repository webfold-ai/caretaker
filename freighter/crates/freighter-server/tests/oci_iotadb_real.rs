//! The registry over the REAL iotaDB blob face: the `iotadb-server` binary (built from iotadb main, the commit named in the receipt), a kleis key minted
//! with the same build's `iotadb-mint-key`, `IotaDbBlobBackend` as the registry's blob store. A restart-survives test in the pattern AGENTS.md asks for:
//! push, SIGKILL the face, restart it on the same data directory and the same port, read back; and a control that must FAIL on the version that kept nothing.
//!
//! `#[ignore]`: it needs two binaries. Run with
//! `IOTADB_SERVER_BIN=<path> IOTADB_MINT_KEY_BIN=<path> cargo test -p freighter-server --features oci-test-engine --test oci_iotadb_real -- --ignored --nocapture`.
//! The key is minted into a file (0600) and read by the backend from there; it is never on a command line or in the environment.
#![cfg(feature = "oci-test-engine")]

pub mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{MockIndexProvider, MockStorageProvider, ServiceStateBuilder};
use freighter_api_types::ownership::response::ListedOwner;
use freighter_auth::{AuthError, AuthProvider, AuthResult};
use freighter_oci_iotadb_blobs::{IotaDbBlobBackend, IotaDbBlobConfig};
use freighter_server::{oci, router_with};
use sha2::{Digest as _, Sha256};
use summ_server::backend::{Backend, Engine};
use tower::ServiceExt;

const TOKEN: &str = "fr1_test-token";

struct TestAuth;

#[async_trait]
impl AuthProvider for TestAuth {
    type Config = ();
    async fn register(&self, _u: &str) -> AuthResult<String> {
        Err(AuthError::Unimplemented)
    }
    async fn list_owners(&self, _t: &str, _c: &str) -> AuthResult<Vec<ListedOwner>> {
        Err(AuthError::Unimplemented)
    }
    async fn add_owners(&self, _t: &str, _u: &[&str], _c: &str) -> AuthResult<()> {
        Err(AuthError::Unimplemented)
    }
    async fn remove_owners(&self, _t: &str, _u: &[&str], _c: &str) -> AuthResult<()> {
        Err(AuthError::Unimplemented)
    }
    async fn publish(&self, token: &str, _c: &str) -> AuthResult<()> {
        if token == TOKEN {
            Ok(())
        } else {
            Err(AuthError::Forbidden)
        }
    }
    async fn auth_yank(&self, token: &str, _c: &str) -> AuthResult<()> {
        if token == TOKEN {
            Ok(())
        } else {
            Err(AuthError::Forbidden)
        }
    }
    async fn auth_crate_download(&self, token: &str, _c: &str) -> AuthResult<()> {
        if token == TOKEN {
            Ok(())
        } else {
            Err(AuthError::Forbidden)
        }
    }
    async fn healthcheck(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| {
        panic!(
            "{name} must name the binary (this test is #[ignore]: it needs the real iotadb build)"
        )
    }))
}

/// A running `iotadb-server` with only its blob face of interest.
struct Face {
    child: Option<Child>,
    ports: [u16; 4], // http, resp, pg, blob
    data: PathBuf,
    kleis: PathBuf,
    server_bin: PathBuf,
    log: PathBuf,
}

impl Face {
    fn start(&mut self) {
        let log = std::fs::File::create(&self.log).unwrap();
        let err = log.try_clone().unwrap();
        // the blob listener needs IOTADB_DATA_DIR; the other faces come up on throw-away ports
        let child = Command::new(&self.server_bin)
            .args([
                self.ports[0].to_string(),
                self.ports[1].to_string(),
                self.ports[2].to_string(),
            ])
            .env("IOTADB_DATA_DIR", &self.data)
            .env("IOTADB_KLEIS_DIR", &self.kleis)
            .env("IOTADB_AUTH_TENANT", "freighter-test")
            .env("IOTADB_BLOB_PORT", self.ports[3].to_string())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err))
            .spawn()
            .expect("start iotadb-server");
        self.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if std::net::TcpStream::connect(("127.0.0.1", self.ports[3])).is_ok() {
                return;
            }
            if let Some(c) = self.child.as_mut() {
                if let Ok(Some(status)) = c.try_wait() {
                    panic!(
                        "iotadb-server exited early ({status}); log: {}",
                        std::fs::read_to_string(&self.log).unwrap_or_default()
                    );
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("the blob face did not come up on port {}", self.ports[3]);
    }

    /// SIGKILL: only what the face journaled survives.
    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            c.kill().expect("SIGKILL the face");
            let _ = c.wait();
        }
    }
}

impl Drop for Face {
    fn drop(&mut self) {
        self.kill();
    }
}

fn registry_over(reg_dir: &Path, url: &str, key_file: &Path, staging: &Path) -> Router {
    let backend = IotaDbBlobBackend::open(&IotaDbBlobConfig {
        url: url.to_owned(),
        key_file: key_file.to_path_buf(),
        staging_dir: staging.to_path_buf(),
    })
    .unwrap();
    let state = ServiceStateBuilder::default();
    let config = state.config.clone();
    let registry: Arc<dyn summ_server::seam::Registry> = Arc::new(
        Backend::open_with_blobs(
            reg_dir,
            Engine::Redb,
            summ_registry::RegistryOptions::default(),
            Arc::new(backend),
        )
        .expect("open registry"),
    );
    router_with(
        config,
        Box::new(MockIndexProvider::default()),
        Box::new(MockStorageProvider),
        Box::new(TestAuth),
        |state| oci::from_parts(registry, state),
    )
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    extra: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let auth = format!("Basic {}", STANDARD.encode(format!("ci:{TOKEN}")));
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth);
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    (
        status,
        headers,
        to_bytes(response.into_body(), usize::MAX)
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default(),
    )
}

fn location(headers: &axum::http::HeaderMap) -> String {
    let loc = headers
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    loc.find("/v2/")
        .map_or(loc.clone(), |i| loc[i..].to_owned())
}

async fn push(app: &Router, repo: &str, data: &[u8], digest: &str) -> StatusCode {
    let (_s, h, _b) = send(
        app,
        Method::POST,
        &format!("/v2/{repo}/blobs/uploads/"),
        &[],
        vec![],
    )
    .await;
    let mut session = location(&h);
    let pieces: Vec<&[u8]> = data.chunks(data.len().div_ceil(4)).collect();
    for piece in &pieces[..pieces.len() - 1] {
        let (_s, h, _b) = send(
            app,
            Method::PATCH,
            &session,
            &[("content-type", "application/octet-stream")],
            piece.to_vec(),
        )
        .await;
        session = location(&h);
    }
    let sep = if session.contains('?') { "&" } else { "?" };
    let (status, _h, _b) = send(
        app,
        Method::PUT,
        &format!("{session}{sep}digest={digest}"),
        &[("content-type", "application/octet-stream")],
        pieces[pieces.len() - 1].to_vec(),
    )
    .await;
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the real iotadb-server and iotadb-mint-key binaries (IOTADB_SERVER_BIN, IOTADB_MINT_KEY_BIN)"]
async fn a_blob_pushed_through_the_registry_survives_sigkill_of_the_real_face_and_a_face_without_its_data_does_not_have_it()
 {
    let scratch = tempfile::tempdir().unwrap();
    let (server_bin, mint_bin) = (
        env_path("IOTADB_SERVER_BIN"),
        env_path("IOTADB_MINT_KEY_BIN"),
    );
    let kleis = scratch.path().join("kleis");
    let key_file = scratch.path().join("face.key");
    let minted = Command::new(&mint_bin)
        .arg(&kleis)
        .arg("freighter-test")
        .arg("freighter")
        .arg(&key_file)
        .output()
        .expect("mint a key");
    assert!(minted.status.success(), "mint failed");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let ports = [free_port(), free_port(), free_port(), free_port()];
    let mut face = Face {
        child: None,
        ports,
        data: scratch.path().join("face-data"),
        kleis,
        server_bin,
        log: scratch.path().join("face.log"),
    };
    std::fs::create_dir_all(&face.data).unwrap();
    face.start();
    let url = format!("http://127.0.0.1:{}", ports[3]);
    let reg_dir = scratch.path().join("registry");
    let staging = scratch.path().join("staging");
    let app = registry_over(&reg_dir, &url, &key_file, &staging);

    // 24 MiB: several chunks at the face's default chunking (min 256 KiB, avg 1 MiB, max 4 MiB)
    let data: Vec<u8> = (0..24 * 1024 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let digest = format!(
        "sha256:{}",
        Sha256::digest(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let status = push(&app, "lib/real", &data, &digest).await;
    println!(
        "[oci=on storage=iotadb (real iotadb-server)] chunked push of {} bytes: {status}",
        data.len()
    );
    assert_eq!(status, StatusCode::CREATED);
    let (s, _h, body) = send(
        &app,
        Method::GET,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    assert_eq!(
        (s, body == data),
        (StatusCode::OK, true),
        "read back before the kill"
    );
    let (s, h, body) = send(
        &app,
        Method::GET,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[("range", "bytes=5000000-5000099")],
        vec![],
    )
    .await;
    assert_eq!(s, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, data[5_000_000..5_000_100].to_vec());
    assert_eq!(
        h.get("content-range").and_then(|v| v.to_str().ok()),
        Some(format!("bytes 5000000-5000099/{}", data.len()).as_str())
    );

    // SIGKILL the face: while it is down every read is a 5xx (the blob is not "unknown"), and nothing the registry says is a 401
    face.kill();
    let (s, _h, _b) = send(
        &app,
        Method::GET,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    println!("[oci=on storage=iotadb (real iotadb-server)] GET while the face is SIGKILLed: {s}");
    assert!(s.is_server_error(), "{s}");

    // restart on the SAME data directory and the same ports: read back, through the same registry object and through a fresh one over the same metadata
    face.start();
    let (s, _h, body) = send(
        &app,
        Method::GET,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    println!(
        "[oci=on storage=iotadb (real iotadb-server)] GET after SIGKILL and restart on the same data directory: {s}, {} bytes, equal: {}",
        body.len(),
        body == data
    );
    assert_eq!(
        (s, body == data),
        (StatusCode::OK, true),
        "the blob survived the SIGKILL"
    );
    drop(app); // the metadata store has one owner at a time
    let app2 = registry_over(&reg_dir, &url, &key_file, &staging);
    let (s, _h, body) = send(
        &app2,
        Method::GET,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    assert_eq!(
        (s, body == data),
        (StatusCode::OK, true),
        "a fresh registry over the same metadata reads it too"
    );
    let (s, _h, _b) = send(
        &app2,
        Method::DELETE,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    assert!(s.is_success(), "{s}");
    let (s, _h, _b) = send(
        &app2,
        Method::HEAD,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "deleted");

    // CONTROL: the check must be able to fail. Push again, SIGKILL, restart the face on an EMPTY data directory (a version that kept nothing): the registry's
    // metadata still names the blob, the bytes are gone, and the read-back must NOT succeed.
    let again = push(&app2, "lib/real", &data, &digest).await;
    assert_eq!(again, StatusCode::CREATED);
    face.kill();
    face.data = scratch.path().join("face-data-empty");
    std::fs::create_dir_all(&face.data).unwrap();
    face.start();
    let (s, _h, body) = send(
        &app2,
        Method::GET,
        &format!("/v2/lib/real/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    println!(
        "[oci=on storage=iotadb (real iotadb-server)] CONTROL: restart on an empty data directory -> GET {s}, equal: {}",
        body == data
    );
    assert!(
        s != StatusCode::OK || body != data,
        "the control must fail the read-back: a face with no data returned the blob"
    );
    let log = std::fs::read_to_string(&face.log).unwrap_or_default();
    let key = std::fs::read_to_string(&key_file).unwrap();
    assert!(!log.contains(key.trim()), "the key is in the face's log");
}
