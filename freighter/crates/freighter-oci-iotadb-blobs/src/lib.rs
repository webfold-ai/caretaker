//! `IotaDbBlobBackend`: OCI blob bytes held by iotaDB's native content-addressed blob face instead of the local disk.
//!
//! This implements [`summ_storage::BlobBackend`] against the client contract in iotaDB's `docs/BLOB.md` (pin: iotadb main `33ca3fa9`; the contract
//! text was read at that commit). The face is a separate HTTP/1.1 listener (`IOTADB_BLOB_PORT`); the subset used is `PUT /blob/<name>` (one whole
//! blob, with `Content-Length` and `X-Content-Sha256`), `HEAD`, whole-object `GET` and `DELETE`, all with `Authorization: Bearer <kleis key>`.
//!
//! How an OCI blob maps onto it:
//! - the name is `oci/blobs/sha256-<64 lowercase hex>` (the native chunk key is BLAKE3, so the SHA-256 is the name and the face verifies it while
//!   it streams); a sha512 blob has no home here: it is refused at commit and reported absent by `stat`;
//! - **uploads are staged on the local disk** (an OCI chunked upload is a sequence of PATCH requests with a running digest, which the face does
//!   not have): `create_upload`, `resume_upload`, `rehash_upload` and `cancel_upload` are the filesystem store's, in `staging_dir`;
//! - **commit** verifies the staged bytes against the client's digest locally (a wrong digest never leaves the machine), then makes ONE streaming
//!   `PUT` with `X-Content-Sha256` set to that verified digest and `Content-Length` set (the face refuses chunked requests), then removes the
//!   staged file only after a matching HEAD and a full read-back with the expected SHA-256. Failed commits retain staged bytes for retry.
//! - `stat` is a HEAD. `open_blob` verifies a full GET into an anonymous staging file before exposing any bytes. A range is served from that
//!   same descriptor, since a partial response cannot prove a whole-object digest.
//! - a blob mount is registry metadata and needs nothing here.
//!
//! Stated limits: `delete_blob` removes the NAME only (the face frees no disk until its offline collector `iotadb-blob-gc` runs with the server
//! stopped); there are no resumable server-side sessions; the face has one listener per data directory and no replication.
//! The bearer key is read from an owner-only file, sent only to the configured address, never
//! through a proxy and never to a redirect target (the client is built without proxy support and does not follow redirects).
//!
//! Startup is deliberately independent of the face: `open` validates the address and reads the key file but makes no request, so the two services
//! can start in either order. A refused key is distinct from an unreachable face. Neither error includes the face's response body.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use sha2::{Digest as _, Sha256};
use summ_core::{Digest, Result, SummError};
use summ_storage::{Blob, BlobBackend, BlobStore, DigestAlgorithm, Upload, UploadId};
use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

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

// Never read an untrusted error body, even a field labelled "error".
fn face_error(what: &str, status: reqwest::StatusCode) -> SummError {
    if matches!(status.as_u16(), 401 | 403) {
        tracing::warn!(%status, operation = what, "blob backend rejected the credential");
        SummError::BlobCredentialRejected
    } else {
        storage(what, status)
    }
}

fn check_headers(resp: &reqwest::Response, hex: &str) -> Result<()> {
    for (name, expected) in [
        ("x-content-sha256", hex.to_owned()),
        ("etag", format!("\"{hex}\"")),
    ] {
        if resp
            .headers()
            .get_all(name)
            .iter()
            .any(|value| value.as_bytes() != expected.as_bytes())
        {
            return Err(storage("verification", "digest header mismatch"));
        }
    }
    Ok(())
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
            .map_err(|_| SummError::BlobUnavailable)?;
        match resp.status().as_u16() {
            200 => {
                check_headers(&resp, hex_of(digest).as_deref().ok_or(SummError::NotFound)?)?;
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
            _ => Err(face_error("HEAD", resp.status())),
        }
    }

    async fn open_blob(&self, digest: &Digest) -> Result<Blob> {
        let (file, size) = self.verified_snapshot(digest, u64::MAX).await?;
        Ok(Blob::from_snapshot(file, size))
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
            .map_err(|_| SummError::BlobUnavailable)?;
        match resp.status().as_u16() {
            204 => Ok(true),
            404 => Ok(false),
            _ => Err(face_error("DELETE", resp.status())),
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
        let name = format!("oci/blobs/sha256-{hex}");
        // A wrong client digest never leaves the machine.
        let sealed = self.staging.seal_upload(upload, expected).await?;
        let size = sealed.size();
        self.put(&name, &hex, sealed.path(), size).await?;
        if self.stat(expected).await? != Some(size) {
            return Err(storage("post-PUT HEAD", "missing blob or length mismatch"));
        }
        self.verify_get(expected, size, &mut tokio::io::sink())
            .await?;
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
            .map_err(|_| SummError::BlobUnavailable)?;
        match resp.status().as_u16() {
            201 => check_headers(&resp, hex),
            // the staged bytes were verified against this digest a moment ago, so a refusal here is the face's or the disk's fault, not the client's
            _ => Err(face_error("PUT", resp.status())),
        }
    }

    /// Return a private, seekable, digest-checked snapshot for the native
    /// Omnigenous weight loader. Resolve the SHA and size ceiling from an
    /// authorized manifest before calling. This stages a complete GET.
    pub async fn open_model_snapshot(
        &self,
        sha256: [u8; 32],
        max_bytes: u64,
    ) -> Result<std::fs::File> {
        let (file, _) = self
            .verified_snapshot(&Digest::Sha256(sha256), max_bytes)
            .await?;
        Ok(file)
    }

    async fn verified_snapshot(
        &self,
        digest: &Digest,
        max_bytes: u64,
    ) -> Result<(std::fs::File, u64)> {
        let size = self.stat(digest).await?.ok_or(SummError::NotFound)?;
        if size > max_bytes {
            return Err(SummError::Storage("snapshot exceeds byte budget".into()));
        }
        let root = self.staging.root().to_owned();
        let file = tokio::task::spawn_blocking(move || tempfile::tempfile_in(root))
            .await
            .map_err(|e| storage("starting snapshot", e))?
            .map_err(|e| storage("creating snapshot", e))?;
        let mut snapshot = tokio::fs::File::from_std(file);
        self.verify_get(digest, size, &mut snapshot).await?;
        use tokio::io::AsyncSeekExt as _;
        snapshot.rewind().await.map_err(|e| storage("rewinding snapshot", e))?;
        Ok((snapshot.into_std().await, size))
    }

    /// Verify the bytes themselves, including the empty object. A successful HEAD is only metadata.
    async fn verify_get(
        &self,
        digest: &Digest,
        size: u64,
        out: &mut (impl AsyncWrite + Unpin),
    ) -> Result<()> {
        let name = blob_name(digest).ok_or(SummError::NotFound)?;
        let resp = self
            .client
            .get(self.url(&name))
            .header("authorization", self.auth())
            .send()
            .await
            .map_err(|_| SummError::BlobUnavailable)?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(face_error("GET", resp.status()));
        }
        check_headers(&resp, hex_of(digest).as_deref().ok_or(SummError::NotFound)?)?;
        Self::verify_body(resp.bytes_stream(), digest, size, out).await
    }

    async fn verify_body(
        mut stream: impl Stream<Item = std::result::Result<Bytes, reqwest::Error>> + Unpin,
        digest: &Digest,
        size: u64,
        out: &mut (impl AsyncWrite + Unpin),
    ) -> Result<()> {
        let mut remaining = size;
        let mut hash = Sha256::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| storage("GET", "incomplete body"))?;
            remaining = remaining
                .checked_sub(chunk.len() as u64)
                .ok_or_else(|| storage("GET", "body too long"))?;
            hash.update(&chunk);
            out.write_all(&chunk)
                .await
                .map_err(|e| storage("writing snapshot", e))?;
        }
        if remaining != 0 {
            return Err(storage("GET", "body too short"));
        }
        if Digest::Sha256(hash.finalize().into()) != *digest {
            return Err(storage("GET", "digest mismatch"));
        }
        out.flush()
            .await
            .map_err(|e| storage("flushing snapshot", e))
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
        let digest = Digest::Sha256(Sha256::digest(b"abcde").into());
        for (last, reason) in [
            ("de", None),
            ("", Some("body too short")),
            ("defg", Some("body too long")),
        ] {
            let chunks = futures_util::stream::iter([
                Ok(Bytes::from_static(b"abc")),
                Ok(Bytes::from_static(last.as_bytes())),
            ]);
            let mut output = Vec::new();
            let result = IotaDbBlobBackend::verify_body(chunks, &digest, 5, &mut output).await;
            if let Some(reason) = reason {
                assert!(result.unwrap_err().to_string().contains(reason));
                assert_eq!(output, b"abc");
            } else {
                result.unwrap();
                assert_eq!(output, b"abcde");
            }
        }
    }
}

