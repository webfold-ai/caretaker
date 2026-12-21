//! The same registry scenario against two blob backends: the filesystem store (`storage=fs`) and `IotaDbBlobBackend` over a strict mock of the iotaDB blob
//! face (`storage=iotadb-mock`). The real Freighter router (flag `oci` ON, metadata = redb test engine) is driven through chunked PATCH, status, cancel, the
//! rehash path, monolithic push, mount, range reads, delete and the failure of a staged upload.
//!
//! Two things are proven here. (1) The registry's wire behaviour is the same on both backends: every row of the scenario is recorded as a line (status and
//! the headers a client reads) and the two transcripts must be equal, except for the rows whose difference is named below (a sha512 blob has no home in the
//! face). This is also the proof that the byte-source seam changed nothing for `fs`: the `fs` transcript is checked against fixed expectations.
//! (2) A refused storage credential gives a scoped 403. Outages and corruption give a 5xx, never a short 200.
//!
//! Run with `cargo test -p freighter-server --features oci-test-engine --test oci_blob_backends`.
#![cfg(feature = "oci-test-engine")]

pub mod common;

#[path = "../../freighter-oci-iotadb-blobs/tests/common/face.rs"]
mod face;

use std::path::Path;
use std::sync::Arc;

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
use sha2::{Digest as _, Sha256, Sha512};
use summ_server::backend::{Backend, Engine};
use summ_storage::{BlobBackend, BlobStore};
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

fn sha256(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn sha512(bytes: &[u8]) -> String {
    format!(
        "sha512:{}",
        Sha512::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn router_over(data: &Path, blobs: Arc<dyn BlobBackend>) -> Router {
    let state = ServiceStateBuilder::default();
    let config = state.config.clone();
    let registry: Arc<dyn summ_server::seam::Registry> = Arc::new(
        Backend::open_with_blobs(
            data,
            Engine::Redb,
            summ_registry::RegistryOptions::default(),
            blobs,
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

/// What a request gets back: status, the headers a client reads, and the body.
struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Result<Vec<u8>, String>,
}

impl Reply {
    fn h(&self, name: &str) -> String {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-")
            .to_owned()
    }
    fn bytes(&self) -> &[u8] {
        self.body.as_ref().map_or(&[], Vec::as_slice)
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    extra: &[(&str, &str)],
    body: Vec<u8>,
) -> Reply {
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
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .map(|b| b.to_vec())
        .map_err(|e| e.to_string());
    Reply {
        status,
        headers,
        body,
    }
}

/// The path and query of a `Location` header, whether it is absolute or relative.
fn location_of(reply: &Reply) -> String {
    let loc = reply.h("location");
    match loc.find("/v2/") {
        Some(i) => loc[i..].to_owned(),
        None => loc,
    }
}

fn payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// One line per observable: what a client reads. Upload ids are not part of it.
struct Transcript(Vec<String>);

impl Transcript {
    fn row(&mut self, label: &str, reply: &Reply) {
        let body = match &reply.body {
            Ok(b) if b.len() <= 200 && reply.status.as_u16() >= 400 => {
                String::from_utf8_lossy(b).into_owned()
            }
            Ok(b) => format!("{} bytes sha {}", b.len(), &sha256(b)[7..15]),
            Err(e) => format!("BODY ERROR: {e}"),
        };
        let range = reply.h("range");
        let content_range = reply.h("content-range");
        let digest = reply.h("docker-content-digest");
        let length = reply.h("content-length");
        let loc = reply.h("location");
        let loc = if loc.contains("/uploads/") {
            "<upload location>".to_owned()
        } else {
            loc
        };
        println!("[scenario] {label}: {} {}", reply.status.as_u16(), body);
        self.0.push(format!("{label}: {} range={range} content-range={content_range} digest={digest} content-length={length} location={loc} body={body}", reply.status.as_u16()));
    }
}

/// The scenario every backend must pass the same way. `staging` is where the backend keeps staged uploads (to damage one in the last step).
async fn scenario(app: &Router, staging: &Path, t: &mut Transcript) {
    let a = payload(1, 200_000);
    let (c1, c2, c3) = (&a[..70_000], &a[70_000..140_000], &a[140_000..]);
    let digest = sha256(&a);

    // chunked push: POST, PATCH, status, PATCH with Content-Range, a PATCH at the wrong offset, PUT with the closing chunk
    let r = send(app, Method::POST, "/v2/lib/a/blobs/uploads/", &[], vec![]).await;
    t.row("chunked: POST", &r);
    let session = location_of(&r);
    let r = send(
        app,
        Method::PATCH,
        &session,
        &[("content-type", "application/octet-stream")],
        c1.to_vec(),
    )
    .await;
    t.row("chunked: PATCH 1", &r);
    let session = location_of(&r);
    let r = send(app, Method::GET, &session, &[], vec![]).await;
    t.row("chunked: status after PATCH 1", &r);
    let r = send(
        app,
        Method::PATCH,
        &session,
        &[
            ("content-type", "application/octet-stream"),
            ("content-range", "70000-139999"),
        ],
        c2.to_vec(),
    )
    .await;
    t.row("chunked: PATCH 2 (Content-Range)", &r);
    let session = location_of(&r);
    let r = send(
        app,
        Method::PUT,
        &format!(
            "{session}{}digest={digest}",
            if session.contains('?') { "&" } else { "?" }
        ),
        &[("content-type", "application/octet-stream")],
        c3.to_vec(),
    )
    .await;
    t.row("chunked: PUT (closing chunk)", &r);
    let r = send(
        app,
        Method::HEAD,
        &format!("/v2/lib/a/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    t.row("HEAD blob", &r);
    let r = send(
        app,
        Method::GET,
        &format!("/v2/lib/a/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    t.row("GET blob", &r);
    assert_eq!(
        r.bytes(),
        a.as_slice(),
        "GET returns exactly the pushed bytes"
    );
    let r = send(
        app,
        Method::GET,
        &format!("/v2/lib/a/blobs/{digest}"),
        &[("range", "bytes=5-15")],
        vec![],
    )
    .await;
    t.row("GET range 5-15", &r);
    assert_eq!(r.bytes(), &a[5..16]);
    let r = send(
        app,
        Method::GET,
        &format!("/v2/lib/a/blobs/{digest}"),
        &[("range", "bytes=199990-")],
        vec![],
    )
    .await;
    t.row("GET range 199990-", &r);
    let r = send(
        app,
        Method::GET,
        &format!("/v2/lib/a/blobs/{digest}"),
        &[("range", "bytes=9999999-")],
        vec![],
    )
    .await;
    t.row("GET range past the end", &r);

    // a PATCH whose Content-Range does not start at the offset: whatever the registry answers, both backends answer it alike (a separate session, so the flow above is untouched)
    let r = send(app, Method::POST, "/v2/lib/a/blobs/uploads/", &[], vec![]).await;
    let odd = location_of(&r);
    let r = send(
        app,
        Method::PATCH,
        &odd,
        &[
            ("content-type", "application/octet-stream"),
            ("content-range", "5-9"),
        ],
        vec![1u8; 5],
    )
    .await;
    t.row("PATCH whose Content-Range does not start at the offset", &r);

    // mount, and the blob served from the second repository
    let r = send(
        app,
        Method::POST,
        &format!("/v2/lib/b/blobs/uploads/?mount={digest}&from=lib/a"),
        &[],
        vec![],
    )
    .await;
    t.row("mount lib/a -> lib/b", &r);
    let r = send(
        app,
        Method::GET,
        &format!("/v2/lib/b/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    t.row("GET from the mounted repository", &r);
    assert_eq!(r.bytes(), a.as_slice());

    // monolithic push
    let m = payload(2, 90_000);
    let md = sha256(&m);
    let r = send(
        app,
        Method::POST,
        &format!("/v2/lib/a/blobs/uploads/?digest={md}"),
        &[("content-type", "application/octet-stream")],
        m.clone(),
    )
    .await;
    t.row("monolithic POST", &r);
    let r = send(
        app,
        Method::GET,
        &format!("/v2/lib/a/blobs/{md}"),
        &[],
        vec![],
    )
    .await;
    t.row("GET the monolithic blob", &r);
    assert_eq!(r.bytes(), m.as_slice());

    // a wrong digest is a client error, nothing is stored, and the session survives to be finished with the right digest
    let w = payload(3, 50_000);
    let r = send(app, Method::POST, "/v2/lib/a/blobs/uploads/", &[], vec![]).await;
    let session = location_of(&r);
    let r = send(
        app,
        Method::PATCH,
        &session,
        &[("content-type", "application/octet-stream")],
        w.clone(),
    )
    .await;
    let session = location_of(&r);
    let wrong = sha256(b"not these bytes");
    let r = send(
        app,
        Method::PUT,
        &format!(
            "{session}{}digest={wrong}",
            if session.contains('?') { "&" } else { "?" }
        ),
        &[],
        vec![],
    )
    .await;
    t.row("wrong digest at PUT", &r);
    let r = send(
        app,
        Method::HEAD,
        &format!("/v2/lib/a/blobs/{wrong}"),
        &[],
        vec![],
    )
    .await;
    t.row("HEAD the wrong digest", &r);
    let wd = sha256(&w);
    let r = send(
        app,
        Method::PUT,
        &format!(
            "{session}{}digest={wd}",
            if session.contains('?') { "&" } else { "?" }
        ),
        &[],
        vec![],
    )
    .await;
    t.row("same session finished with the right digest", &r);
    let r = send(
        app,
        Method::GET,
        &format!("/v2/lib/a/blobs/{wd}"),
        &[],
        vec![],
    )
    .await;
    t.row("GET after the retry", &r);
    assert_eq!(r.bytes(), w.as_slice());

    // cancel
    let r = send(app, Method::POST, "/v2/lib/a/blobs/uploads/", &[], vec![]).await;
    let session = location_of(&r);
    let r = send(
        app,
        Method::PATCH,
        &session,
        &[("content-type", "application/octet-stream")],
        payload(4, 1000),
    )
    .await;
    let session = location_of(&r);
    let r = send(app, Method::DELETE, &session, &[], vec![]).await;
    t.row("cancel (DELETE upload)", &r);
    let r = send(app, Method::GET, &session, &[], vec![]).await;
    t.row("status of a cancelled upload", &r);
    let r = send(
        app,
        Method::PATCH,
        &session,
        &[("content-type", "application/octet-stream")],
        vec![1u8; 10],
    )
    .await;
    t.row("PATCH a cancelled upload", &r);

    // delete: the name in lib/a goes, the mounted one in lib/b stays
    let r = send(
        app,
        Method::DELETE,
        &format!("/v2/lib/a/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    t.row("DELETE blob in lib/a", &r);
    let r = send(
        app,
        Method::HEAD,
        &format!("/v2/lib/a/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    t.row("HEAD in lib/a after the delete", &r);
    let r = send(
        app,
        Method::HEAD,
        &format!("/v2/lib/b/blobs/{digest}"),
        &[],
        vec![],
    )
    .await;
    t.row("HEAD in lib/b after the delete", &r);
    let r = send(
        app,
        Method::DELETE,
        &format!("/v2/lib/a/blobs/{}", sha256(b"never pushed")),
        &[],
        vec![],
    )
    .await;
    t.row("DELETE an absent blob", &r);

    // the registry's own acknowledged bytes lost: a staged upload cut shorter than the offset the registry recorded. Decision (see the PR): this is the
    // registry's failure, not the client's, so it is a 5xx that names the disagreement, not a 416; the upload does not become a blob.
    let r = send(app, Method::POST, "/v2/lib/a/blobs/uploads/", &[], vec![]).await;
    let session = location_of(&r);
    let r = send(
        app,
        Method::PATCH,
        &session,
        &[("content-type", "application/octet-stream")],
        vec![9u8; 100],
    )
    .await;
    let session = location_of(&r);
    shorten_staged(staging, 100, 40);
    let r = send(
        app,
        Method::PATCH,
        &session,
        &[("content-type", "application/octet-stream")],
        vec![9u8; 10],
    )
    .await;
    t.row("PATCH after the staged bytes were cut to 40 of 100", &r);
    let lost = sha256(&[9u8; 110]);
    let r = send(
        app,
        Method::PUT,
        &format!(
            "{session}{}digest={lost}",
            if session.contains('?') { "&" } else { "?" }
        ),
        &[],
        vec![],
    )
    .await;
    t.row("PUT of that upload", &r);
    let r = send(
        app,
        Method::HEAD,
        &format!("/v2/lib/a/blobs/{lost}"),
        &[],
        vec![],
    )
    .await;
    t.row("HEAD of the blob that was never stored", &r);
}

/// Cut the staged file of exactly `from` bytes to `to` bytes (the registry's own record of its offset is untouched).
fn shorten_staged(dir: &Path, from: u64, to: u64) {
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                pending.push(p);
            } else if entry.metadata().unwrap().len() == from {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&p)
                    .unwrap()
                    .set_len(to)
                    .unwrap();
                return;
            }
        }
    }
    panic!("no staged file of {from} bytes under {}", dir.display());
}

fn write_key(dir: &Path, text: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("key");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

/// A router over registry metadata in `data` with the blob backend pointed at `face_url` with `key` (staging under `data`). Open one at a time per `data`: the metadata store is single-owner.
fn iota_router_at(data: &Path, face_url: &str, key: &str) -> Router {
    let keys = tempfile::tempdir().unwrap();
    let key_file = write_key(keys.path(), key);
    let backend = IotaDbBlobBackend::open(&IotaDbBlobConfig {
        url: face_url.to_owned(),
        key_file,
        staging_dir: data.join("blob-staging"),
    })
    .unwrap();
    std::mem::forget(keys);
    router_over(data, Arc::new(backend))
}

struct Iota {
    url: String,
    app: Router,
    face: face::Face,
    staging: std::path::PathBuf,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn iota_router(url: Option<String>, key: &str) -> Iota {
    let running = face::start().await;
    let data = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let staging = data.path().join("blob-staging");
    let used = url.unwrap_or_else(|| running.url.clone());
    let backend = IotaDbBlobBackend::open(&IotaDbBlobConfig {
        url: used.clone(),
        key_file: write_key(keys.path(), key),
        staging_dir: staging.clone(),
    })
    .unwrap();
    let app = router_over(data.path(), Arc::new(backend));
    Iota {
        url: used,
        app,
        face: running.face,
        staging,
        _dirs: (data, keys),
    }
}

async fn fs_transcript() -> Vec<String> {
    let data = tempfile::tempdir().unwrap();
    let app = router_over(data.path(), Arc::new(BlobStore::open(data.path()).unwrap()));
    let mut t = Transcript(Vec::new());
    scenario(&app, data.path(), &mut t).await;
    t.0
}

async fn iota_transcript() -> Vec<String> {
    let i = iota_router(None, face::KEY).await;
    let mut t = Transcript(Vec::new());
    scenario(&i.app, &i.staging, &mut t).await;
    t.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_registry_behaves_the_same_over_fs_and_over_the_iotadb_face() {
    let fs = fs_transcript().await;
    let iota = iota_transcript().await;
    for line in &fs {
        println!("[oci=on storage=fs] {line}");
    }
    assert_eq!(fs.len(), iota.len());
    let mut different = Vec::new();
    for (f, i) in fs.iter().zip(&iota) {
        if f != i {
            different.push(format!("fs:    {f}\niotadb: {i}"));
        }
    }
    assert!(
        different.is_empty(),
        "the two backends answered differently:\n{}",
        different.join("\n")
    );
    // fixed expectations on the fs transcript: the seam change left the filesystem behaviour as it was
    let row = |label: &str| {
        fs.iter()
            .find(|l| l.starts_with(label))
            .unwrap_or_else(|| panic!("row {label}"))
            .clone()
    };
    assert!(
        row("chunked: POST: ").contains(": 202 "),
        "{}",
        row("chunked: POST: ")
    );
    assert!(row("chunked: PUT (closing chunk): ").contains(": 201 "));
    assert!(
        row("HEAD blob: ").contains(": 200 ")
            && row("HEAD blob: ").contains("content-length=200000")
    );
    assert!(
        row("GET range 5-15: ").contains(": 206 ")
            && row("GET range 5-15: ").contains("content-range=bytes 5-15/200000")
    );
    assert!(row("GET range past the end: ").contains(": 416 "));
    assert!(row("mount lib/a -> lib/b: ").contains(": 201 "));
    assert!(row("monolithic POST: ").contains(": 201 "));
    assert!(
        row("wrong digest at PUT: ").contains(": 400 ")
            && row("wrong digest at PUT: ").contains("DIGEST_INVALID")
    );
    assert!(
        row("same session finished with the right digest: ").contains(": 201 "),
        "the session survives a digest mismatch"
    );
    assert!(row("status of a cancelled upload: ").contains(": 404 "));
    assert!(row("HEAD in lib/a after the delete: ").contains(": 404 "));
    assert!(
        row("HEAD in lib/b after the delete: ").contains(": 200 "),
        "the mounted name keeps the blob"
    );
    assert!(
        row("PATCH after the staged bytes were cut to 40 of 100: ").contains(": 500 "),
        "{}",
        row("PATCH after the staged bytes were cut to 40 of 100: ")
    );
    assert!(row("HEAD of the blob that was never stored: ").contains(": 404 "));
}

/// The rehash path: an upload that began under sha256 and is closed with a sha512 digest. On `fs` the store rehashes and the blob is stored; the face names
/// blobs by SHA-256 only, so on `iotadb` the commit is refused as a digest the backend cannot store (400 DIGEST_INVALID), and nothing becomes visible.
/// The one named difference between the backends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sha512_digest_is_stored_by_fs_and_refused_by_the_face_backend() {
    let data = payload(5, 30_000);
    let d512 = sha512(&data);
    let run = |app: Router| {
        let (data, d512) = (data.clone(), d512.clone());
        async move {
            let r = send(&app, Method::POST, "/v2/lib/a/blobs/uploads/", &[], vec![]).await;
            let session = location_of(&r);
            let r = send(
                &app,
                Method::PATCH,
                &session,
                &[("content-type", "application/octet-stream")],
                data.clone(),
            )
            .await;
            let session = location_of(&r);
            let put = send(
                &app,
                Method::PUT,
                &format!(
                    "{session}{}digest={d512}",
                    if session.contains('?') { "&" } else { "?" }
                ),
                &[],
                vec![],
            )
            .await;
            let get = send(
                &app,
                Method::GET,
                &format!("/v2/lib/a/blobs/{d512}"),
                &[],
                vec![],
            )
            .await;
            (
                put.status,
                String::from_utf8_lossy(put.bytes()).into_owned(),
                get.status,
                get.bytes().to_vec(),
            )
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let fs = run(router_over(
        dir.path(),
        Arc::new(BlobStore::open(dir.path()).unwrap()),
    ))
    .await;
    assert_eq!(
        (fs.0, fs.2),
        (StatusCode::CREATED, StatusCode::OK),
        "fs stores a sha512 blob"
    );
    assert_eq!(fs.3, payload(5, 30_000));
    let i = iota_router(None, face::KEY).await;
    let iota = run(i.app.clone()).await;
    println!(
        "[oci=on storage=iotadb-mock] sha512 PUT -> {} {}",
        iota.0, iota.1
    );
    assert_eq!(iota.0, StatusCode::BAD_REQUEST, "{}", iota.1);
    assert!(iota.1.contains("DIGEST_INVALID"), "{}", iota.1);
    assert_eq!(iota.2, StatusCode::NOT_FOUND, "nothing visible");
    assert!(
        i.face.state.lock().unwrap().log.is_empty(),
        "no request reached the face for a digest it cannot name"
    );
}

/// A storage error carries no address, key or text from the face.
fn assert_leaks_nothing(label: &str, reply: &Reply, face_url: &str) {
    let everything = format!(
        "{} {:?}",
        String::from_utf8_lossy(reply.bytes()),
        reply.headers
    );
    for secret in [
        face_url,
        face::KEY,
        "iotadb",
        "blob face",
        "digest_mismatch",
        "unauthorized",
        "untrusted-face-text",
        "a-key-the-face-does-not-know",
    ] {
        assert!(
            !everything.contains(secret),
            "{label}: the client-visible error leaked backend details"
        );
    }
}

/// Keep the legacy name for NoRegression. Outages and corruption are 5xx,
/// but storage credential refusal is 403. Never a client 401 or a short 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_face_is_a_5xx_for_the_client_never_a_401_and_never_a_short_body() {
    let a = payload(6, 120_000);
    let d = sha256(&a);
    let push = |app: Router, repo: &'static str, data: Vec<u8>, digest: String| async move {
        let r = send(
            &app,
            Method::POST,
            &format!("/v2/{repo}/blobs/uploads/"),
            &[],
            vec![],
        )
        .await;
        let session = location_of(&r);
        let r = send(
            &app,
            Method::PATCH,
            &session,
            &[("content-type", "application/octet-stream")],
            data,
        )
        .await;
        let session = location_of(&r);
        let put = send(
            &app,
            Method::PUT,
            &format!(
                "{session}{}digest={digest}",
                if session.contains('?') { "&" } else { "?" }
            ),
            &[],
            vec![],
        )
        .await;
        (session, put)
    };

    // a face that answers 503 to the PUT: the finish is a 5xx, nothing is visible, and the same session finishes once the face is back
    let i = iota_router(None, face::KEY).await;
    i.face.state.lock().unwrap().put_status = Some(503);
    let (session, put) = push(i.app.clone(), "lib/a", a.clone(), d.clone()).await;
    println!(
        "[oci=on storage=iotadb-mock] face answers 503 to the PUT -> client gets {}",
        put.status
    );
    assert_leaks_nothing("PUT with the face answering 503", &put, &i.url);
    assert!(put.status.is_server_error(), "{}", put.status);
    let head = send(
        &i.app,
        Method::HEAD,
        &format!("/v2/lib/a/blobs/{d}"),
        &[],
        vec![],
    )
    .await;
    assert_eq!(
        head.status,
        StatusCode::NOT_FOUND,
        "nothing visible after the failed finish"
    );
    i.face.state.lock().unwrap().put_status = None;
    let retry = send(
        &i.app,
        Method::PUT,
        &format!(
            "{session}{}digest={d}",
            if session.contains('?') { "&" } else { "?" }
        ),
        &[],
        vec![],
    )
    .await;
    assert_eq!(
        retry.status,
        StatusCode::CREATED,
        "the same session finishes once the face is back (the staged bytes survived)"
    );

    // a body cut mid-GET: the transfer fails, it does not end as a short 200
    i.face.state.lock().unwrap().cut_get_after = Some(30_000);
    let cut = send(
        &i.app,
        Method::GET,
        &format!("/v2/lib/a/blobs/{d}"),
        &[],
        vec![],
    )
    .await;
    println!(
        "[oci=on storage=iotadb-mock] face cuts the GET after 30000 of 120000 bytes -> status {} body {:?}",
        cut.status,
        cut.body.as_ref().map(Vec::len)
    );
    assert!(cut.status.is_server_error());
    // A close before headers is an outage. A truncated body after headers is an integrity failure.
    if cut.status == StatusCode::SERVICE_UNAVAILABLE {
        let error: serde_json::Value = serde_json::from_slice(cut.bytes()).unwrap();
        assert_eq!(error["errors"][0]["message"], "blob backend unreachable");
    } else {
        assert!(cut.bytes().is_empty());
    }
    i.face.state.lock().unwrap().cut_get_after = None;

    // Even corruption outside the requested range prevents a successful response.
    i.face.state.lock().unwrap().flip_get_at = Some(a.len() - 1);
    for headers in [vec![], vec![("range", "bytes=0-9")]] {
        let reply = send(
            &i.app,
            Method::GET,
            &format!("/v2/lib/a/blobs/{d}"),
            &headers,
            vec![],
        )
        .await;
        assert!(reply.status.is_server_error());
        assert!(reply.bytes().is_empty());
    }
    i.face.state.lock().unwrap().flip_get_at = None;

    // Only the storage credential was rejected. Never challenge the registry client to log in.
    let shared = tempfile::tempdir().unwrap();
    {
        let good = iota_router_at(shared.path(), &i.url, face::KEY);
        let (_s, put) = push(good, "lib/w", a.clone(), d.clone()).await;
        assert_eq!(put.status, StatusCode::CREATED);
    }
    let wrong = iota_router_at(shared.path(), &i.url, "a-key-the-face-does-not-know");
    let get = send(
        &wrong,
        Method::GET,
        &format!("/v2/lib/w/blobs/{d}"),
        &[],
        vec![],
    )
    .await;
    let (_s, put) = push(wrong.clone(), "lib/w2", a.clone(), d.clone()).await;
    println!(
        "[oci=on storage=iotadb-mock] face refuses the key -> PUT {} GET {}",
        put.status, get.status
    );
    for reply in [&put, &get] {
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(!reply.headers.contains_key(header::WWW_AUTHENTICATE));
        let id = reply.h("x-request-id");
        assert_eq!(id.len(), 36);
        let body: serde_json::Value = serde_json::from_slice(reply.bytes()).unwrap();
        assert_eq!(body["errors"][0]["code"], "DENIED");
        assert_eq!(
            body["errors"][0]["message"],
            "blob backend rejected the credential"
        );
        assert_eq!(body["errors"][0]["detail"], format!("request_id={id}"));
    }
    assert_ne!(put.h("x-request-id"), get.h("x-request-id"));
    assert_leaks_nothing("PUT with a refused key", &put, &i.url);
    assert_leaks_nothing("GET with a refused key", &get, &i.url);

    // a face that is down (connection refused): the push is staged locally, the finish and every read are 5xx
    let down_dir = tempfile::tempdir().unwrap();
    {
        let live = iota_router_at(down_dir.path(), &i.url, face::KEY);
        let (_s, put) = push(live, "lib/d", a.clone(), d.clone()).await;
        assert_eq!(put.status, StatusCode::CREATED);
    }
    let dead = face::dead_url();
    let down = iota_router_at(down_dir.path(), &dead, face::KEY);
    let get = send(
        &down,
        Method::GET,
        &format!("/v2/lib/d/blobs/{d}"),
        &[],
        vec![],
    )
    .await;
    let (_s, put) = push(down.clone(), "lib/d2", a.clone(), d.clone()).await;
    println!(
        "[oci=on storage=iotadb-mock] face down -> PUT {} GET {}",
        put.status, get.status
    );
    for reply in [&put, &get] {
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(String::from_utf8_lossy(reply.bytes()).contains("blob backend unreachable"));
    }
    assert_leaks_nothing("PUT with the face down", &put, &dead);
    assert_leaks_nothing("GET with the face down", &get, &dead);
}

/// The configuration reaches the registry: `blob_backend: iotadb` puts the pushed bytes at the face (and none on the local disk), the default puts them
/// on the local disk and sends the face nothing, a key file that is not owner-only stops the open, and the face is not contacted to open (it may be down).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_registry_for_follows_service_oci_blob_backend() {
    use freighter_server::{BlobBackendKind, OciConfig};
    let running = face::start().await;
    let keys = tempfile::tempdir().unwrap();
    let key_file = write_key(keys.path(), face::KEY);
    let a = payload(8, 50_000);
    let digest = sha256(&a);
    let push = |registry: Arc<dyn summ_server::seam::Registry>| {
        let a = a.clone();
        let digest = digest.clone();
        async move {
            let state = ServiceStateBuilder::default();
            let config = state.config.clone();
            let app = router_with(
                config,
                Box::new(MockIndexProvider::default()),
                Box::new(MockStorageProvider),
                Box::new(TestAuth),
                |state| oci::from_parts(registry, state),
            );
            let r = send(&app, Method::POST, "/v2/lib/a/blobs/uploads/", &[], vec![]).await;
            let session = location_of(&r);
            let sep = if session.contains('?') { "&" } else { "?" };
            send(
                &app,
                Method::PUT,
                &format!("{session}{sep}digest={digest}"),
                &[("content-type", "application/octet-stream")],
                a,
            )
            .await
            .status
        }
    };

    let iota = OciConfig {
        enabled: true,
        data_dir: Some(keep_dir()),
        blob_backend: BlobBackendKind::Iotadb,
        iotadb_blob_url: Some(running.url.clone()),
        iotadb_blob_key_file: Some(key_file.clone()),
        ..OciConfig::default()
    };
    let registry = oci::open_registry_for(&iota, iota.data_dir.as_deref().unwrap())
        .expect("open over the face");
    assert_eq!(push(registry).await, StatusCode::CREATED);
    let stored = running
        .face
        .state
        .lock()
        .unwrap()
        .blobs
        .get(&format!("oci/blobs/sha256-{}", &digest[7..]))
        .cloned();
    println!(
        "[oci=on storage=iotadb-mock] open_registry_for(blob_backend: iotadb): the face holds {} bytes of the pushed blob",
        stored.as_ref().map_or(0, Vec::len)
    );
    assert_eq!(
        stored.as_deref(),
        Some(a.as_slice()),
        "the bytes went to the face"
    );

    let faces_before = running.face.state.lock().unwrap().log.len();
    let fs = OciConfig {
        enabled: true,
        data_dir: Some(keep_dir()),
        ..OciConfig::default()
    };
    let registry =
        oci::open_registry_for(&fs, fs.data_dir.as_deref().unwrap()).expect("open over the disk");
    assert_eq!(push(registry).await, StatusCode::CREATED);
    assert_eq!(
        running.face.state.lock().unwrap().log.len(),
        faces_before,
        "the default backend sends the face nothing"
    );

    // opening needs no running face
    let down = OciConfig {
        iotadb_blob_url: Some(face::dead_url()),
        data_dir: Some(keep_dir()),
        ..iota.clone()
    };
    assert!(
        oci::open_registry_for(&down, down.data_dir.as_deref().unwrap()).is_ok(),
        "startup does not depend on the face being up"
    );

    // a key file anyone can read stops the open, and the message does not contain the key
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let err = oci::open_registry_for(&iota, iota.data_dir.as_deref().unwrap())
        .err()
        .expect("a loose key file is refused");
    assert!(
        err.contains("chmod 600") && !err.contains(face::KEY),
        "{err}"
    );
}

/// A scratch directory that outlives its handle (the registries opened above keep files in it until the test ends).
fn keep_dir() -> std::path::PathBuf {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    std::mem::forget(dir);
    path
}
