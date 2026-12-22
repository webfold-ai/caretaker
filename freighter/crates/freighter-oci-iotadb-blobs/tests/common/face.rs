//! A strict mock of iotaDB's blob face, written from `docs/BLOB.md` (iotadb main 33ca3fa9), not from the backend under test.
//!
//! It checks what the contract says a client must do: `Authorization: Bearer <key>` on every request, a valid name, `Content-Length` and
//! `X-Content-Sha256` on a PUT (`428`/`411` otherwise), the digest verified while the body arrives (`422`, nothing stored), a HEAD 404 with a
//! `Content-Length` that is not a size, `Range` answered `206`/`416`/`200` as the contract says, DELETE removing the NAME only. Faults are
//! switched on per test: a GET cut mid-body, a PUT answered with a chosen status, a redirect, the listener taken away.
#![allow(dead_code)]
#![allow(clippy::format_collect, clippy::too_many_lines)] // a test mock: pedantic style lints, not behaviour

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, Response, StatusCode, header};
use futures_util::StreamExt as _;
use sha2::{Digest as _, Sha256};

pub const KEY: &str = "kleis-test-key-0123456789";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HeadFault {
    WrongEtag,
    WrongSize,
}

#[derive(Default)]
pub struct FaceState {
    /// name -> bytes
    pub blobs: BTreeMap<String, Vec<u8>>,
    /// bytes that stay on the "disk" after a DELETE (the face frees nothing until its offline collector runs)
    pub retained: usize,
    /// every request: (method, path, headers that matter)
    pub log: Vec<Logged>,
    /// a GET answers this many body bytes and then the connection is cut
    pub cut_get_after: Option<usize>,
    /// a PUT answers this status (after reading the body, storing nothing)
    pub put_status: Option<u16>,
    /// every request answers 307 to this URL
    pub redirect_to: Option<String>,
    /// a PUT that carries a digest header other than the content's is stored anyway (a face that does not verify): breaks nothing the backend relies on
    pub scope_less_key: Option<String>,
    /// a PUT is verified and acknowledged but its bytes are not kept (large-blob rows measure the client's memory, not the mock's)
    pub discard_bodies: bool,
    /// Regenerate the large test's repeated pieces without retaining them in memory.
    pub repeat_mib: Option<usize>,
    /// Change only the GET body, leaving the correct digest in the headers.
    pub flip_get_at: Option<usize>,
    pub extra_get_byte: bool,
    pub get_status: Option<u16>,
    pub head_fault: Option<HeadFault>,
}

#[derive(Clone, Debug)]
pub struct Logged {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub content_length: Option<String>,
    pub x_content_sha256: Option<String>,
    pub transfer_encoding: Option<String>,
    pub range: Option<String>,
}

#[derive(Clone, Default)]
pub struct Face {
    pub state: Arc<Mutex<FaceState>>,
}

fn json(status: StatusCode, code: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(format!(
            r#"{{"error":"{code}","message":"mock"}}"#
        )))
        .unwrap()
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-'))
        && !name.contains("..")
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("//")
        && !name.split('/').any(|s| s == ".")
        && !name.ends_with("/mount")
}

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn head_of(blob: &[u8]) -> axum::http::response::Builder {
    Response::builder()
        .header(header::CONTENT_LENGTH, blob.len())
        .header("x-content-sha256", sha_hex(blob))
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, format!("\"{}\"", sha_hex(blob)))
}

/// `bytes=a-b` | `a-` | `-n` against `size`: `Ok(Some((start, end_inclusive)))`, `Ok(None)` for an unusable header (serve it all), `Err(())` for 416.
fn parse_range(value: &str, size: usize) -> Result<Option<(usize, usize)>, ()> {
    let Some(spec) = value.strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    let Some((a, b)) = spec.split_once('-') else {
        return Ok(None);
    };
    let (start, end) = match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ok(None),
        (true, false) => {
            let n: usize = b.parse().map_err(|_| ())?;
            if n == 0 || size == 0 {
                return Err(());
            }
            (size.saturating_sub(n), size - 1)
        }
        (false, true) => (a.parse::<usize>().map_err(|_| ())?, size.saturating_sub(1)),
        (false, false) => {
            let (s, e): (usize, usize) = (a.parse().map_err(|_| ())?, b.parse().map_err(|_| ())?);
            if e < s {
                return Ok(None);
            }
            (s, e.min(size.saturating_sub(1)))
        }
    };
    if size == 0 || start >= size {
        return Err(());
    }
    Ok(Some((start, end)))
}

async fn handler(State(face): State<Face>, req: Request<Body>) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let headers: HeaderMap = req.headers().clone();
    let get = |n: &str| {
        headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    face.state.lock().unwrap().log.push(Logged {
        method: method.to_string(),
        path: path.clone(),
        authorization: get("authorization"),
        content_length: get("content-length"),
        x_content_sha256: get("x-content-sha256"),
        transfer_encoding: get("transfer-encoding"),
        range: get("range"),
    });
    if let Some(to) = face.state.lock().unwrap().redirect_to.clone() {
        return Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(header::LOCATION, to)
            .body(Body::empty())
            .unwrap();
    }
    // authentication runs on the head, before the path is looked at and before any body byte is read
    let auth = get("authorization");
    if auth.as_deref() != Some(&format!("Bearer {KEY}")) {
        let scope_less = face.state.lock().unwrap().scope_less_key.clone();
        if scope_less.is_some() && auth == scope_less.map(|k| format!("Bearer {k}")) {
            return json(StatusCode::FORBIDDEN, "forbidden");
        }
        let mut r = json(StatusCode::UNAUTHORIZED, "unauthorized");
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        return r;
    }
    let Some(name) = path.strip_prefix("/blob/") else {
        return json(StatusCode::NOT_FOUND, "not_found");
    };
    if !valid_name(name) {
        return json(StatusCode::BAD_REQUEST, "invalid_name");
    }
    if matches!(method, Method::HEAD | Method::GET)
        && let Some(count) = face.state.lock().unwrap().repeat_mib
    {
        let builder = Response::builder()
            .status(200)
            .header(header::CONTENT_LENGTH, count * 1024 * 1024);
        if method == Method::HEAD {
            return builder.body(Body::empty()).unwrap();
        }
        let pieces = futures_util::stream::iter(
            (0..count).map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![0xa5; 1024 * 1024]))),
        );
        return builder.body(Body::from_stream(pieces)).unwrap();
    }
    match method {
        Method::PUT => {
            let Some(digest) = get("x-content-sha256") else {
                return json(StatusCode::from_u16(428).unwrap(), "digest_required");
            };
            let digest = digest.strip_prefix("sha256:").unwrap_or(&digest).to_owned();
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return json(StatusCode::BAD_REQUEST, "bad_digest");
            }
            let Some(declared) = get("content-length").and_then(|v| v.trim().parse::<usize>().ok())
            else {
                return json(StatusCode::LENGTH_REQUIRED, "length_required");
            };
            // the body is hashed as it arrives; it is kept only when the test wants the blob stored
            let keep = !face.state.lock().unwrap().discard_bodies;
            let mut hasher = Sha256::new();
            let mut body: Vec<u8> = Vec::new();
            let mut total = 0usize;
            let mut stream = req.into_body().into_data_stream();
            while let Some(chunk) = stream.next().await {
                let Ok(chunk) = chunk else {
                    return json(StatusCode::BAD_REQUEST, "bad_request");
                };
                hasher.update(&chunk);
                total += chunk.len();
                if keep {
                    body.extend_from_slice(&chunk);
                }
            }
            if total != declared {
                return json(StatusCode::BAD_REQUEST, "bad_request");
            }
            if let Some(status) = face.state.lock().unwrap().put_status {
                return json(StatusCode::from_u16(status).unwrap(), "untrusted-face-text");
            }
            let actual: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if actual != digest {
                return json(StatusCode::UNPROCESSABLE_ENTITY, "digest_mismatch");
            }
            if keep {
                face.state
                    .lock()
                    .unwrap()
                    .blobs
                    .insert(name.to_owned(), body);
            }
            Response::builder()
                .status(StatusCode::CREATED)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ETAG, format!("\"{digest}\""))
                .body(Body::from(format!(
                    r#"{{"size":{total},"sha256":"{digest}","chunks":1}}"#
                )))
                .unwrap()
        }
        Method::HEAD => {
            let s = face.state.lock().unwrap();
            match s.blobs.get(name) {
                Some(blob) if s.head_fault == Some(HeadFault::WrongSize) => Response::builder()
                    .status(200)
                    .header(header::CONTENT_LENGTH, blob.len() + 1)
                    .body(Body::empty())
                    .unwrap(),
                Some(blob) if s.head_fault == Some(HeadFault::WrongEtag) => Response::builder()
                    .status(200)
                    .header(header::CONTENT_LENGTH, blob.len())
                    .header(header::ETAG, "\"wrong\"")
                    .body(Body::empty())
                    .unwrap(),
                Some(blob) => head_of(blob)
                    .status(StatusCode::OK)
                    .body(Body::empty())
                    .unwrap(),
                // a HEAD error has no body, and its Content-Length is the length of the JSON error it would have had
                None => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(header::CONTENT_LENGTH, 46)
                    .body(Body::empty())
                    .unwrap(),
            }
        }
        Method::GET => {
            let (blob, cut, flip, extra) = {
                let s = face.state.lock().unwrap();
                if let Some(status) = s.get_status {
                    return json(StatusCode::from_u16(status).unwrap(), "untrusted-face-text");
                }
                match s.blobs.get(name) {
                    Some(b) => (b.clone(), s.cut_get_after, s.flip_get_at, s.extra_get_byte),
                    None => return json(StatusCode::NOT_FOUND, "not_found"),
                }
            };
            let range = get("range").map(|r| parse_range(&r, blob.len()));
            let (status, mut part, content_range) = match range {
                None | Some(Ok(None)) => (StatusCode::OK, blob.clone(), None),
                Some(Ok(Some((s, e)))) => (
                    StatusCode::PARTIAL_CONTENT,
                    blob[s..=e].to_vec(),
                    Some(format!("bytes {s}-{e}/{}", blob.len())),
                ),
                Some(Err(())) => {
                    let mut r = json(StatusCode::RANGE_NOT_SATISFIABLE, "range_not_satisfiable");
                    r.headers_mut().insert(
                        header::CONTENT_RANGE,
                        format!("bytes */{}", blob.len()).parse().unwrap(),
                    );
                    return r;
                }
            };
            if let Some(byte) = flip.and_then(|pos| part.get_mut(pos)) {
                *byte ^= 1;
            }
            if extra {
                part.push(0xff);
            }
            let mut builder = head_of(&blob)
                .status(status)
                .header(header::CONTENT_LENGTH, part.len());
            // head_of set a Content-Length of the whole blob; the part's replaces it
            builder
                .headers_mut()
                .unwrap()
                .insert(header::CONTENT_LENGTH, part.len().into());
            if let Some(cr) = content_range {
                builder = builder.header(header::CONTENT_RANGE, cr);
            }
            match cut {
                Some(after) if after < part.len() => {
                    let first = Bytes::from(part[..after].to_vec());
                    let stream = futures_stream(first);
                    builder.body(Body::from_stream(stream)).unwrap()
                }
                _ => builder.body(Body::from(part)).unwrap(),
            }
        }
        Method::DELETE => {
            let mut s = face.state.lock().unwrap();
            match s.blobs.remove(name) {
                Some(b) => {
                    s.retained += b.len();
                    Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .body(Body::empty())
                        .unwrap()
                }
                None => json(StatusCode::NOT_FOUND, "not_found"),
            }
        }
        _ => json(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
    }
}

/// A body that delivers `first` and then fails, so the connection is cut mid-body against its `Content-Length`.
fn futures_stream(first: Bytes) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    futures_util::stream::iter(vec![
        Ok(first),
        Err(std::io::Error::other("the face cut the connection")),
    ])
}

/// A running face.
pub struct Running {
    pub face: Face,
    pub url: String,
}

pub async fn start() -> Running {
    let face = Face::default();
    let app = Router::new().fallback(handler).with_state(face.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    Running { face, url }
}

/// An address nothing listens on (a face that is down): a port that was free a moment ago.
pub fn dead_url() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    url
}
