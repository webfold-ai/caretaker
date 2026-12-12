//! `IotaDbBlobBackend`: OCI blob bytes held by iotaDB's native content-addressed blob face instead of the local disk.
//!
//! This implements [`summ_storage::BlobBackend`] against the client contract in iotaDB's `docs/BLOB.md` (pin: iotadb main `33ca3fa9`; the contract
//! text was read at that commit). The face is a separate HTTP/1.1 listener (`IOTADB_BLOB_PORT`); the subset used is `PUT /blob/<name>` (one whole
//! blob, with `Content-Length` and `X-Content-Sha256`), `HEAD`, `GET` (with `Range`) and `DELETE`, all with `Authorization: Bearer <kleis key>`.
//!
//! How an OCI blob maps onto it:
//! - the name is `oci/blobs/sha256-<64 lowercase hex>` (the native chunk key is BLAKE3, so the SHA-256 is the name and the face verifies it while
//!   it streams); a sha512 blob has no home here: it is refused at commit and reported absent by `stat`;
//! - **uploads are staged on the local disk** (an OCI chunked upload is a sequence of PATCH requests with a running digest, which the face does
//!   not have): `create_upload`, `resume_upload`, `rehash_upload` and `cancel_upload` are the filesystem store's, in `staging_dir`;
//! - **commit** verifies the staged bytes against the client's digest locally (a wrong digest never leaves the machine), then makes ONE streaming
//!   `PUT` with `X-Content-Sha256` set to that verified digest and `Content-Length` set (the face refuses chunked requests), then removes the
//!   staged file only once the face has acknowledged the blob (on any failure it stays, so the upload survives exactly as it does after a digest
//!   mismatch and can be finished again without sending the bytes twice). Nothing is visible at the face unless its `201` came back;
//! - `stat` is a HEAD, `open_blob` is a HEAD (so an absent blob is `NotFound` at open, not on the first read) plus ranged GETs read as the body is
//!   consumed (memory is one network buffer, not the blob). A body that ends short or runs long is an error, never a short success;
//! - a blob mount is registry metadata and needs nothing here.
//!
//! Stated limits: `delete_blob` removes the NAME only (the face frees no disk until its offline collector `iotadb-blob-gc` runs with the server
//! stopped); there are no resumable server-side sessions; the face has one listener per data directory and no replication; a blob deleted between
//! `open_blob` and the body's GET fails that transfer; the bearer key is read from an owner-only file, sent only to the configured address, never
//! through a proxy and never to a redirect target (the client is built without proxy support and does not follow redirects).
//!
//! Startup is deliberately independent of the face: `open` validates the address and reads the key file but makes no request, so the two services
//! can start in either order; while the face is down, or the key is wrong, every request that needs a blob answers a 5xx and the staging directory
//! keeps no committed upload (a `401` or `403` from the face is logged as a warning with its status, never with the key).

use std::fmt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{Stream, StreamExt as _, TryStreamExt as _};
use summ_core::{Digest, Result, SummError};
use summ_storage::{
    Blob, BlobBackend, BlobSource, BlobStore, ByteStream, DigestAlgorithm, Upload, UploadId,
};
use tokio::io::AsyncReadExt as _;

/// What the backend is configured with.
#[derive(Debug, Clone)]
pub struct IotaDbBlobConfig {
    /// Base URL of the blob face listener: `https://...`, or `http://` on a loopback address only. No path, userinfo, query or fragment.
    pub url: String,
    /// A file holding the bearer key (a kleis key with scope `iotadb:access`): an owner-only (0600) regular file, never argv or environment.
    pub key_file: PathBuf,
    /// A directory on the local disk for staged uploads.
    pub staging_dir: PathBuf,
}

/// The size of the pieces a staged file is read in when it is sent.
const SEND_CHUNK: usize = 1024 * 1024;
/// A request with no body to stream (HEAD, DELETE) is abandoned after this long.
const SHORT_REQUEST: Duration = Duration::from_secs(30);
/// The longest a connection may be silent between two reads or writes of a body. Not a limit on how long a transfer takes.
const IDLE: Duration = Duration::from_secs(60);

/// A secret that never prints.
struct Secret(String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// The blob face as a [`BlobBackend`].
pub struct IotaDbBlobBackend {
    staging: BlobStore,
    client: reqwest::Client,
    base: String,
    key: Secret,
}

impl fmt::Debug for IotaDbBlobBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IotaDbBlobBackend")
            .field("base", &self.base)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// `http` is allowed on a loopback address only; no userinfo, query, fragment or path.
fn check_url(raw: &str) -> std::result::Result<String, String> {
    let url = reqwest::Url::parse(raw).map_err(|e| format!("blob backend url {raw:?}: {e}"))?;
    let host = url.host_str().unwrap_or("");
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => {
            return Err(format!(
                "blob backend url {raw:?}: https is required (http only on a loopback address)"
            ));
        }
    }
    if host.is_empty()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!(
            "blob backend url {raw:?}: a host, and no userinfo, query or fragment"
        ));
    }
    if !(url.path() == "/" || url.path().is_empty()) {
        return Err(format!(
            "blob backend url {raw:?}: a path prefix is not supported"
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// Read the bearer key: an owner-only regular file, 8 to 1024 printable characters. The error never contains the key.
fn read_key(path: &Path) -> std::result::Result<String, String> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("blob backend key file {shown}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "blob backend key file {shown}: must be a regular file (not a symlink)"
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "blob backend key file {shown}: must not be readable by group or other (chmod 600)"
        ));
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(8192).read_to_string(&mut text))
        .map_err(|e| format!("blob backend key file {shown}: {e}"))?;
    let key = text.strip_suffix('\n').unwrap_or(&text);
    if !(8..=1024).contains(&key.len()) || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!(
            "blob backend key file {shown}: must be 8 to 1024 printable characters, no whitespace"
        ));
    }
    Ok(key.to_owned())
}

impl IotaDbBlobBackend {
    /// Open the backend: validate the address, read the key file, create the staging directory. No request is made.
    ///
    /// # Errors
    /// A message naming the problem; the registry refuses to start rather than fall back to another store.
    pub fn open(config: &IotaDbBlobConfig) -> std::result::Result<Self, String> {
        let base = check_url(&config.url)?;
        let key = read_key(&config.key_file)?;
        ocync_distribution::install_crypto_provider();
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(IDLE)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("blob backend http client: {e}"))?;
        let staging = BlobStore::open(&config.staging_dir)
            .map_err(|e| format!("blob backend staging directory: {e}"))?;
        Ok(Self {
            staging,
            client,
            base,
            key: Secret(key),
        })
    }

    fn url(&self, name: &str) -> String {
        format!("{}/blob/{name}", self.base)
    }

    fn auth(&self) -> String {
        format!("Bearer {}", self.key.0)
    }
}

/// Lower-case hex of `bytes`, written into one buffer.
fn hex_lower(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// `oci/blobs/sha256-<hex>`; `None` for a digest this backend does not store (sha512).
fn blob_name(digest: &Digest) -> Option<String> {
    match digest {
        Digest::Sha256(raw) => Some(format!("oci/blobs/sha256-{}", hex_lower(raw))),
        Digest::Sha512(_) => None,
    }
}

fn hex_of(digest: &Digest) -> Option<String> {
    blob_name(digest).and_then(|n| n.strip_prefix("oci/blobs/sha256-").map(str::to_owned))
}

fn storage(what: &str, e: impl fmt::Display) -> SummError {
    SummError::Storage(format!("iotadb blob face: {what}: {e}"))
}

/// What the face answered, as a message: the status and its error code, never the request or a key. A `401`/`403` is a configuration problem and is logged.
async fn describe(what: &str, resp: reqwest::Response) -> String {
    let status = resp.status();
    if matches!(status.as_u16(), 401 | 403) {
        tracing::warn!(%status, operation = what, "the iotaDB blob face refused the registry's key: every blob operation will fail until the key file is fixed");
    }
    let body = resp.bytes().await.unwrap_or_default();
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("error").and_then(|c| c.as_str().map(str::to_owned)));
    match code {
        Some(code) => format!("{status} ({code})"),
        None => status.to_string(),
    }
}

#[async_trait]
impl BlobBackend for IotaDbBlobBackend {
    async fn stat(&self, digest: &Digest) -> Result<Option<u64>> {
        let Some(name) = blob_name(digest) else {
            return Ok(None);
        };
        let resp = self
            .client
            .head(self.url(&name))
            .header("authorization", self.auth())
            .timeout(SHORT_REQUEST)
            .send()
            .await
            .map_err(|e| storage("HEAD", e))?;
        match resp.status().as_u16() {
            200 => {
                let len = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or_else(|| storage("HEAD", "no Content-Length"))?;
                Ok(Some(len))
            }
            // the status decides first: the face's HEAD 404 carries a Content-Length that is not the size of anything
            404 => Ok(None),
            _ => Err(storage("HEAD", describe("HEAD", resp).await)),
        }
    }

    async fn open_blob(&self, digest: &Digest) -> Result<Blob> {
        let size = self.stat(digest).await?.ok_or(SummError::NotFound)?;
        let name = blob_name(digest).ok_or(SummError::NotFound)?;
        Ok(Blob::from_source(Arc::new(RemoteBlob {
            client: self.client.clone(),
            url: self.url(&name),
            auth: self.auth(),
            size,
        })))
    }

    async fn delete_blob(&self, digest: &Digest) -> Result<bool> {
        let Some(name) = blob_name(digest) else {
            return Ok(false);
        };
        let resp = self
            .client
            .delete(self.url(&name))
            .header("authorization", self.auth())
            .timeout(SHORT_REQUEST)
            .send()
            .await
            .map_err(|e| storage("DELETE", e))?;
        match resp.status().as_u16() {
            204 => Ok(true),
            404 => Ok(false),
            _ => Err(storage("DELETE", describe("DELETE", resp).await)),
        }
    }

    async fn create_upload(&self, id: &UploadId, algorithm: DigestAlgorithm) -> Result<Upload> {
        BlobBackend::create_upload(&self.staging, id, algorithm).await
    }

    async fn resume_upload(
        &self,
        id: &UploadId,
        algorithm: DigestAlgorithm,
        offset: u64,
        hasher_state: Option<&[u8]>,
    ) -> Result<Upload> {
        BlobBackend::resume_upload(&self.staging, id, algorithm, offset, hasher_state).await
    }

    async fn rehash_upload(&self, upload: &mut Upload, algorithm: DigestAlgorithm) -> Result<()> {
        BlobBackend::rehash_upload(&self.staging, upload, algorithm).await
    }

    async fn commit_upload(&self, upload: Upload, expected: &Digest) -> Result<u64> {
        let Some(hex) = hex_of(expected) else {
            // like a digest mismatch: nothing is created and the upload (its staged bytes) survives
            return Err(SummError::InvalidDigest(
                "this blob backend stores sha256 blobs only".to_owned(),
            ));
        };
        let name = blob_name(expected).expect("sha256");
        // verified here first: a wrong digest never leaves the machine (and the staged file is dropped by the seal)
        let sealed = self.staging.seal_upload(upload, expected).await?;
        let size = sealed.size();
        // The staged file is removed only once the face has acknowledged the blob. On any failure it stays, so the session survives exactly as it does
        // for a digest mismatch and the client (or the next attempt) can finish it again without sending the bytes twice.
        self.put(&name, &hex, sealed.path(), size).await?;
        sealed.discard().await?;
        Ok(size)
    }

    async fn cancel_upload(&self, id: &UploadId) -> Result<()> {
        BlobBackend::cancel_upload(&self.staging, id).await
    }
}

impl IotaDbBlobBackend {
    /// One streaming `PUT` of the staged file, `Content-Length` and `X-Content-Sha256` set, the file read in `SEND_CHUNK` pieces.
    async fn put(&self, name: &str, hex: &str, path: &Path, size: u64) -> Result<()> {
        let file = tokio::fs::File::open(path)
            .await
            .map_err(|e| storage("opening the staged upload", e))?;
        let stream = futures_util::stream::unfold(Some(file), |state| async move {
            let mut file = state?;
            let mut buf = vec![0u8; SEND_CHUNK];
            let mut filled = 0;
            while filled < buf.len() {
                match file.read(&mut buf[filled..]).await {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) => return Some((Err(e), None)),
                }
            }
            if filled == 0 {
                return None;
            }
            buf.truncate(filled);
            Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), Some(file)))
        });
        let resp = self
            .client
            .put(self.url(name))
            .header("authorization", self.auth())
            .header("x-content-sha256", hex)
            .header("content-length", size)
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await
            .map_err(|e| storage("PUT", e))?;
        match resp.status().as_u16() {
            201 => Ok(()),
            // the staged bytes were verified against this digest a moment ago, so a refusal here is the face's or the disk's fault, not the client's
            _ => Err(storage("PUT", describe("PUT", resp).await)),
        }
    }
}

/// A blob read from the face with ranged GETs, as the body is consumed.
struct RemoteBlob {
    client: reqwest::Client,
    url: String,
    auth: String,
    size: u64,
}

impl BlobSource for RemoteBlob {
    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, start: u64, len: u64) -> ByteStream {
        if len == 0 {
            return Box::pin(futures_util::stream::empty());
        }
        let (client, url, auth, size) = (
            self.client.clone(),
            self.url.clone(),
            self.auth.clone(),
            self.size,
        );
        let whole = start == 0 && len == size;
        let first = futures_util::stream::once(async move {
            let mut request = client.get(url).header("authorization", auth);
            if !whole {
                request = request.header("range", format!("bytes={start}-{}", start + len - 1));
            }
            let resp = request.send().await.map_err(std::io::Error::other)?;
            let status = resp.status().as_u16();
            let ok = if whole {
                status == 200 || status == 206
            } else {
                status == 206
            };
            if !ok {
                let shown = describe("GET", resp).await;
                return Err(std::io::Error::other(format!(
                    "iotadb blob face: GET answered {shown}"
                )));
            }
            Ok(resp.bytes_stream().map_err(std::io::Error::other))
        });
        Box::pin(Exact {
            inner: Box::pin(first.try_flatten()),
            expect: len,
            seen: 0,
            done: false,
        })
    }
}

/// Passes chunks through and turns a body that ends short, or runs long, into an error: a short body is never wrong bytes.
struct Exact {
    inner: ByteStream,
    expect: u64,
    seen: u64,
    done: bool,
}

impl Stream for Exact {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.done {
            return Poll::Ready(None);
        }
        match self.inner.poll_next_unpin(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                self.seen += chunk.len() as u64;
                if self.seen > self.expect {
                    self.done = true;
                    return Poll::Ready(Some(Err(std::io::Error::other(
                        "iotadb blob face: the body is longer than the range",
                    ))));
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.done = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.done = true;
                if self.seen == self.expect {
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!(
                            "iotadb blob face: the body ended after {} of {} bytes",
                            self.seen, self.expect
                        ),
                    ))))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sha256_only_and_urls_are_https_or_loopback() {
        let d = Digest::Sha256([0xab; 32]);
        assert_eq!(
            blob_name(&d).unwrap(),
            format!("oci/blobs/sha256-{}", "ab".repeat(32))
        );
        assert!(blob_name(&Digest::Sha512([1; 64])).is_none());
        assert_eq!(
            check_url("http://127.0.0.1:9000").unwrap(),
            "http://127.0.0.1:9000"
        );
        assert_eq!(
            check_url("https://blobs.example/").unwrap(),
            "https://blobs.example"
        );
        for bad in [
            "http://blobs.example",
            "ftp://x",
            "https://u:p@x.example",
            "https://x.example/p",
            "https://x.example/?q=1",
            "not a url",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_body_that_ends_short_or_runs_long_is_an_error_never_wrong_bytes() {
        let chunks = |parts: Vec<&'static [u8]>| -> ByteStream {
            Box::pin(futures_util::stream::iter(
                parts.into_iter().map(|p| Ok(Bytes::from_static(p))),
            ))
        };
        let collect = |s: Exact| async move { s.collect::<Vec<_>>().await };
        let ok = collect(Exact {
            inner: chunks(vec![b"abc", b"de"]),
            expect: 5,
            seen: 0,
            done: false,
        })
        .await;
        assert!(ok.iter().all(std::result::Result::is_ok) && ok.len() == 2);
        let short = collect(Exact {
            inner: chunks(vec![b"abc"]),
            expect: 5,
            seen: 0,
            done: false,
        })
        .await;
        assert_eq!(short.len(), 2);
        assert_eq!(
            short[1].as_ref().unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        let long = collect(Exact {
            inner: chunks(vec![b"abc", b"defg"]),
            expect: 5,
            seen: 0,
            done: false,
        })
        .await;
        assert!(long.last().unwrap().is_err());
    }
}
