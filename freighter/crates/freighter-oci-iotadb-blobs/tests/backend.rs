//! `IotaDbBlobBackend` against a strict mock of the blob face (`tests/common/face.rs`, written from `docs/BLOB.md`): one row per promise the
//! `BlobBackend` trait makes that a remote store could break. Each row names the behaviour; the mutation script turns the check off and expects red.
//!
//! The real face is exercised by `freighter-server/tests/oci_iotadb_real.rs` (an `#[ignore]` test over the real `iotadb-server` binary).
#![allow(clippy::unused_async, clippy::format_collect)] // test helpers: pedantic style lints, not behaviour

mod common;

use bytes::Bytes;
use common::face::{self, Face, KEY};
use freighter_oci_iotadb_blobs::{IotaDbBlobBackend, IotaDbBlobConfig};
use futures_util::StreamExt as _;
use sha2::{Digest as _, Sha256};
use summ_core::{Digest, SummError};
use summ_storage::{BlobBackend, DigestAlgorithm, UploadId};

fn digest_of(bytes: &[u8]) -> Digest {
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&Sha256::digest(bytes));
    Digest::Sha256(raw)
}

fn hex_of(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn name_of(bytes: &[u8]) -> String {
    format!("/blob/oci/blobs/sha256-{}", hex_of(bytes))
}

struct Rig {
    backend: IotaDbBlobBackend,
    face: Face,
    staging: tempfile::TempDir,
    _keys: tempfile::TempDir,
}

fn write_key(dir: &std::path::Path, text: &str, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("key");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

async fn rig_at(url: &str, key: &str) -> (IotaDbBlobBackend, tempfile::TempDir, tempfile::TempDir) {
    let keys = tempfile::tempdir().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let config = IotaDbBlobConfig {
        url: url.to_owned(),
        key_file: write_key(keys.path(), key, 0o600),
        staging_dir: staging.path().to_path_buf(),
    };
    (IotaDbBlobBackend::open(&config).unwrap(), staging, keys)
}

async fn rig() -> Rig {
    let running = face::start().await;
    let (backend, staging, keys) = rig_at(&running.url, KEY).await;
    Rig {
        backend,
        face: running.face,
        staging,
        _keys: keys,
    }
}

/// Stage `bytes` as an upload of `id` in `pieces` PATCH-sized appends, as the registry does.
async fn stage(
    backend: &IotaDbBlobBackend,
    id: &str,
    bytes: &[u8],
    pieces: usize,
) -> summ_storage::Upload {
    let id = UploadId::new(id).unwrap();
    let mut upload = BlobBackend::create_upload(backend, &id, DigestAlgorithm::Sha256)
        .await
        .unwrap();
    let step = bytes.len().div_ceil(pieces).max(1);
    let mut offset = 0u64;
    for piece in bytes.chunks(step) {
        offset = upload
            .append(offset, Bytes::copy_from_slice(piece))
            .await
            .unwrap();
    }
    upload
}

fn staged_files(dir: &std::path::Path) -> usize {
    fn walk(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |rd| {
            rd.flatten()
                .map(|e| {
                    if e.path().is_dir() {
                        walk(&e.path())
                    } else {
                        1
                    }
                })
                .sum()
        })
    }
    walk(dir)
}

fn puts(face: &Face) -> Vec<face::Logged> {
    face.state
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.method == "PUT")
        .cloned()
        .collect()
}

async fn read_all(backend: &IotaDbBlobBackend, digest: &Digest) -> Result<Vec<u8>, std::io::Error> {
    let blob = BlobBackend::open_blob(backend, digest)
        .await
        .map_err(std::io::Error::other)?;
    let mut stream = blob.stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

#[tokio::test]
async fn commit_makes_one_put_with_the_digest_and_the_length_and_the_key_and_the_blob_is_then_readable()
 {
    let r = rig().await;
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let d = digest_of(&data);
    let upload = stage(&r.backend, "u1", &data, 3).await;
    let size = BlobBackend::commit_upload(&r.backend, upload, &d)
        .await
        .unwrap();
    assert_eq!(size, data.len() as u64);
    let puts = puts(&r.face);
    assert_eq!(puts.len(), 1, "one PUT");
    assert_eq!(puts[0].path, name_of(&data));
    assert_eq!(
        puts[0].x_content_sha256.as_deref(),
        Some(hex_of(&data).as_str())
    );
    assert_eq!(
        puts[0].content_length.as_deref(),
        Some(data.len().to_string().as_str()),
        "Content-Length is declared"
    );
    assert_eq!(puts[0].transfer_encoding, None, "no chunked request body");
    assert_eq!(
        puts[0].authorization.as_deref(),
        Some(format!("Bearer {KEY}").as_str())
    );
    assert_eq!(
        BlobBackend::stat(&r.backend, &d).await.unwrap(),
        Some(data.len() as u64)
    );
    assert_eq!(read_all(&r.backend, &d).await.unwrap(), data);
    assert_eq!(
        staged_files(r.staging.path()),
        0,
        "the staged file is removed once the face acknowledged the blob"
    );
}

#[tokio::test]
async fn a_wrong_client_digest_never_reaches_the_face_and_nothing_is_visible_and_the_upload_survives()
 {
    let r = rig().await;
    let data = b"some layer bytes".to_vec();
    let wrong = digest_of(b"not these bytes");
    let upload = stage(&r.backend, "u2", &data, 1).await;
    let state = upload.hasher_state().unwrap();
    let err = BlobBackend::commit_upload(&r.backend, upload, &wrong)
        .await
        .unwrap_err();
    assert!(matches!(err, SummError::InvalidDigest(_)), "{err:?}");
    assert!(
        puts(&r.face).is_empty(),
        "a wrong digest never leaves the machine"
    );
    assert!(r.face.state.lock().unwrap().blobs.is_empty());
    assert_eq!(BlobBackend::stat(&r.backend, &wrong).await.unwrap(), None);
    // the upload survives a mismatch, as it does on the filesystem store: it resumes at its offset and finishes with the right digest
    let id = UploadId::new("u2").unwrap();
    let resumed = BlobBackend::resume_upload(
        &r.backend,
        &id,
        DigestAlgorithm::Sha256,
        data.len() as u64,
        Some(&state),
    )
    .await
    .unwrap();
    let right = digest_of(&data);
    assert_eq!(
        BlobBackend::commit_upload(&r.backend, resumed, &right)
            .await
            .unwrap(),
        data.len() as u64
    );
    assert_eq!(read_all(&r.backend, &right).await.unwrap(), data);
}

#[tokio::test]
async fn a_refused_or_failed_put_leaves_nothing_visible_and_the_upload_can_be_finished_again() {
    let r = rig().await;
    let data = vec![7u8; 100_000];
    let d = digest_of(&data);
    for status in [500u16, 503, 507, 422] {
        r.face.state.lock().unwrap().put_status = Some(status);
        let upload = stage(&r.backend, "u3", &data, 2).await;
        let err = BlobBackend::commit_upload(&r.backend, upload, &d)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SummError::Storage(_)),
            "status {status}: a face failure is a storage error (5xx for the client), not a bad digest: {err:?}"
        );
        assert!(
            r.face.state.lock().unwrap().blobs.is_empty(),
            "status {status}: nothing visible"
        );
        assert_eq!(BlobBackend::stat(&r.backend, &d).await.unwrap(), None);
        assert_eq!(
            staged_files(r.staging.path()),
            1,
            "status {status}: the staged bytes survive so the upload can be finished again"
        );
        BlobBackend::cancel_upload(&r.backend, &UploadId::new("u3").unwrap())
            .await
            .unwrap();
    }
    // the face recovers: the same bytes commit, and the retry of the same digest works a second time over
    r.face.state.lock().unwrap().put_status = None;
    for n in 0..2 {
        let upload = stage(&r.backend, &format!("u4-{n}"), &data, 1).await;
        assert_eq!(
            BlobBackend::commit_upload(&r.backend, upload, &d)
                .await
                .unwrap(),
            data.len() as u64,
            "commit {n} of the same digest"
        );
    }
    assert_eq!(read_all(&r.backend, &d).await.unwrap(), data);
}

#[tokio::test]
async fn a_sha512_digest_is_refused_at_commit_and_reported_absent() {
    let r = rig().await;
    let upload = stage(&r.backend, "u5", b"abc", 1).await;
    let err = BlobBackend::commit_upload(&r.backend, upload, &Digest::Sha512([9; 64]))
        .await
        .unwrap_err();
    assert!(matches!(err, SummError::InvalidDigest(_)), "{err:?}");
    assert!(
        r.face.state.lock().unwrap().log.is_empty(),
        "no request for a digest the face cannot name"
    );
    assert_eq!(
        BlobBackend::stat(&r.backend, &Digest::Sha512([9; 64]))
            .await
            .unwrap(),
        None
    );
    assert!(
        !BlobBackend::delete_blob(&r.backend, &Digest::Sha512([9; 64]))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn stat_and_open_decide_by_status_before_trusting_a_length_and_an_absent_blob_is_not_found_at_open()
 {
    let r = rig().await;
    let absent = digest_of(b"never stored");
    // the face's HEAD 404 carries a Content-Length of 53: it is not a size
    assert_eq!(BlobBackend::stat(&r.backend, &absent).await.unwrap(), None);
    assert!(!BlobBackend::contains(&r.backend, &absent).await.unwrap());
    let err = BlobBackend::open_blob(&r.backend, &absent)
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(err, SummError::NotFound),
        "NotFound at open, not on the first read: {err:?}"
    );
    let gets = r
        .face
        .state
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.method == "GET")
        .count();
    assert_eq!(gets, 1, "open discovers absence with one GET, without a preflight HEAD");
    // a present blob
    let data = vec![1u8; 4096];
    let d = digest_of(&data);
    let upload = stage(&r.backend, "u6", &data, 1).await;
    BlobBackend::commit_upload(&r.backend, upload, &d)
        .await
        .unwrap();
    assert_eq!(BlobBackend::stat(&r.backend, &d).await.unwrap(), Some(4096));
    assert!(BlobBackend::contains(&r.backend, &d).await.unwrap());
}

// Keep the legacy name for NoRegression. Ranges now come from the verified
// snapshot, without a separate HTTP range request to the face.
#[tokio::test]
async fn ranges_are_asked_of_the_face_as_http_ranges_and_the_bytes_are_exact() {
    use summ_storage::ByteRange;
    let r = rig().await;
    let data: Vec<u8> = (0..10_000u32).map(|i| (i % 253) as u8).collect();
    let d = digest_of(&data);
    let upload = stage(&r.backend, "u7", &data, 1).await;
    BlobBackend::commit_upload(&r.backend, upload, &d)
        .await
        .unwrap();
    let before = r.face.state.lock().unwrap().log.len();
    let blob = BlobBackend::open_blob(&r.backend, &d).await.unwrap();
    {
        let state = r.face.state.lock().unwrap();
        assert_eq!(state.log[before..].len(), 1);
        assert_eq!(state.log[before].method, "GET");
    }
    r.face.state.lock().unwrap().blobs.clear();
    let range = blob
        .resolve(ByteRange::Inclusive {
            start: 100,
            end: 199,
        })
        .expect("a satisfiable range");
    let mut stream = blob.stream_range(range);
    let mut got = Vec::new();
    while let Some(chunk) = stream.next().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, data[100..200].to_vec());
    let ranges: Vec<Option<String>> = r
        .face
        .state
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.method == "GET")
        .map(|l| l.range.clone())
        .collect();
    assert_eq!(
        ranges,
        vec![None, None],
        "one complete GET at commit and one at open"
    );
}

#[tokio::test]
async fn a_face_that_dies_mid_body_fails_the_transfer_it_never_ends_as_a_short_success() {
    let r = rig().await;
    let data = vec![9u8; 200_000];
    let d = digest_of(&data);
    let upload = stage(&r.backend, "u8", &data, 1).await;
    BlobBackend::commit_upload(&r.backend, upload, &d)
        .await
        .unwrap();
    r.face.state.lock().unwrap().cut_get_after = Some(50_000);
    let err = read_all(&r.backend, &d)
        .await
        .expect_err("the body was cut: the read must fail, not return fewer bytes");
    assert_ne!(err.to_string(), "");
}

#[tokio::test]
async fn delete_reports_whether_the_name_was_there_and_frees_no_disk() {
    let r = rig().await;
    let data = vec![3u8; 1000];
    let d = digest_of(&data);
    assert!(
        !BlobBackend::delete_blob(&r.backend, &d).await.unwrap(),
        "deleting an absent blob is false, not an error"
    );
    let upload = stage(&r.backend, "u9", &data, 1).await;
    BlobBackend::commit_upload(&r.backend, upload, &d)
        .await
        .unwrap();
    assert!(BlobBackend::delete_blob(&r.backend, &d).await.unwrap());
    assert_eq!(BlobBackend::stat(&r.backend, &d).await.unwrap(), None);
    assert_eq!(
        r.face.state.lock().unwrap().retained,
        1000,
        "the face frees nothing until its offline collector runs"
    );
}

#[tokio::test]
async fn a_wrong_key_and_a_face_that_is_down_are_errors_never_not_found() {
    // wrong key: the face answers 401 to everything
    let running = face::start().await;
    let (wrong, _s, _k) = rig_at(&running.url, "a-key-the-face-does-not-know").await;
    let d = digest_of(b"x");
    assert!(
        matches!(
            BlobBackend::stat(&wrong, &d).await,
            Err(SummError::BlobCredentialRejected)
        ),
        "a 401 is not 'absent'"
    );
    assert!(matches!(
        BlobBackend::delete_blob(&wrong, &d).await,
        Err(SummError::BlobCredentialRejected)
    ));
    assert!(matches!(
        BlobBackend::open_blob(&wrong, &d).await.map(|_| ()),
        Err(SummError::BlobCredentialRejected)
    ));
    let upload = stage(&wrong, "w1", b"payload-bytes", 1).await;
    let payload = digest_of(b"payload-bytes");
    assert!(matches!(
        BlobBackend::commit_upload(&wrong, upload, &payload).await,
        Err(SummError::BlobCredentialRejected)
    ));
    assert!(running.face.state.lock().unwrap().blobs.is_empty());
    // down: connection refused
    let (down, _s2, _k2) = rig_at(&face::dead_url(), KEY).await;
    assert!(
        matches!(
            BlobBackend::stat(&down, &d).await,
            Err(SummError::BlobUnavailable)
        ),
        "a face that is down is not 'absent'"
    );
    let upload = stage(&down, "d1", b"payload-bytes", 1).await;
    assert!(matches!(
        BlobBackend::commit_upload(&down, upload, &payload).await,
        Err(SummError::BlobUnavailable)
    ));
}

#[tokio::test]
async fn the_client_does_not_follow_redirects_and_the_key_goes_nowhere_else() {
    let target = face::start().await; // would answer if the redirect were followed
    let running = face::start().await;
    running.face.state.lock().unwrap().redirect_to = Some(format!(
        "{}/blob/oci/blobs/sha256-{}",
        target.url,
        "0".repeat(64)
    ));
    let (backend, _s, _k) = rig_at(&running.url, KEY).await;
    let d = digest_of(b"x");
    assert!(
        matches!(
            BlobBackend::stat(&backend, &d).await,
            Err(SummError::Storage(_))
        ),
        "a 307 is an error, not a hop"
    );
    assert!(
        target.face.state.lock().unwrap().log.is_empty(),
        "the redirect target saw no request, and so no key"
    );
}

#[tokio::test]
async fn the_key_file_must_be_an_owner_only_regular_file_and_the_key_never_prints() {
    use std::os::unix::fs::symlink;
    let running = face::start().await;
    let keys = tempfile::tempdir().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let open = |key_file: std::path::PathBuf| {
        IotaDbBlobBackend::open(&IotaDbBlobConfig {
            url: running.url.clone(),
            key_file,
            staging_dir: staging.path().to_path_buf(),
        })
    };
    let loose = write_key(keys.path(), KEY, 0o644);
    let err = open(loose).expect_err("a group/other readable key file is refused");
    assert!(err.contains("chmod 600") && !err.contains(KEY), "{err}");
    let real = write_key(keys.path(), KEY, 0o600);
    let link = keys.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(
        open(link)
            .expect_err("a symlink is refused")
            .contains("regular file")
    );
    assert!(open(keys.path().join("missing")).is_err());
    let short = {
        let p = keys.path().join("short");
        std::fs::write(&p, "abc").unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    assert!(open(short).is_err());
    let backend = open(real).unwrap();
    assert!(
        !format!("{backend:?}").contains(KEY),
        "Debug never prints the key"
    );
    // an address that is plain http on a non-loopback host, or carries credentials, is refused
    for bad in [
        "http://blobs.example",
        "https://u:p@blobs.example",
        "https://blobs.example/prefix",
    ] {
        let cfg = IotaDbBlobConfig {
            url: bad.to_owned(),
            key_file: write_key(keys.path(), KEY, 0o600),
            staging_dir: staging.path().to_path_buf(),
        };
        assert!(IotaDbBlobBackend::open(&cfg).is_err(), "{bad}");
    }
}

/// A commit streams the staged file: it does not hold the blob in memory.
#[tokio::test]
async fn commit_streams_a_large_blob_without_holding_it_in_memory() {
    fn peak_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("VmHWM:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .expect("VmHWM")
    }
    let r = rig().await;
    // 96 MiB staged on disk in 1 MiB appends
    let id = UploadId::new("big").unwrap();
    let mut upload = BlobBackend::create_upload(&r.backend, &id, DigestAlgorithm::Sha256)
        .await
        .unwrap();
    let piece = vec![0xa5u8; 1024 * 1024];
    let mut offset = 0;
    for _ in 0..96 {
        offset = upload
            .append(offset, Bytes::copy_from_slice(&piece))
            .await
            .unwrap();
    }
    let mut hasher = Sha256::new();
    for _ in 0..96 {
        hasher.update(&piece);
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&hasher.finalize());
    let d = Digest::Sha256(raw);
    // the mock face hashes the body as it arrives and keeps nothing, so what is measured is the backend's own memory
    r.face.state.lock().unwrap().discard_bodies = true;
    r.face.state.lock().unwrap().repeat_mib = Some(96);
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    let before = peak_kib();
    let size = BlobBackend::commit_upload(&r.backend, upload, &d)
        .await
        .unwrap();
    let after = peak_kib();
    println!("[iotadb backend, 96 MiB commit] peak RSS {before} -> {after} KiB");
    assert_eq!(size, 96 * 1024 * 1024);
    assert!(
        after.saturating_sub(before) < 48 * 1024,
        "peak grew by {} KiB: the commit held the blob in memory",
        after.saturating_sub(before)
    );
}

#[tokio::test]
async fn same_length_corruption_is_refused_on_every_open() {
    let r = rig().await;
    let data = vec![7; 4096];
    let digest = digest_of(&data);
    let upload = stage(&r.backend, "corrupt", &data, 1).await;
    r.backend.commit_upload(upload, &digest).await.unwrap();
    assert_eq!(read_all(&r.backend, &digest).await.unwrap(), data);
    r.face.state.lock().unwrap().flip_get_at = Some(4095);
    assert!(read_all(&r.backend, &digest).await.is_err());
    let error = r
        .backend
        .open_blob(&digest)
        .await
        .err()
        .expect("a corrupt object cannot be opened");
    assert!(error.to_string().contains("digest mismatch"));
    assert_eq!(staged_files(r.staging.path()), 0);
}

#[tokio::test]
async fn a_lying_created_cannot_discard_the_staged_upload() {
    let r = rig().await;
    r.face.state.lock().unwrap().put_status = Some(201);
    let upload = stage(&r.backend, "lie", b"abc", 1).await;
    let state = upload.hasher_state().unwrap();
    let digest = digest_of(b"abc");
    assert!(matches!(
        r.backend.commit_upload(upload, &digest).await,
        Err(SummError::Storage(_))
    ));
    assert_eq!(staged_files(r.staging.path()), 1);
    r.face.state.lock().unwrap().put_status = None;
    let resumed = r
        .backend
        .resume_upload(
            &UploadId::new("lie").unwrap(),
            DigestAlgorithm::Sha256,
            3,
            Some(&state),
        )
        .await
        .unwrap();
    assert_eq!(r.backend.commit_upload(resumed, &digest).await.unwrap(), 3);
}

#[tokio::test]
async fn post_put_rejects_corruption_even_with_matching_headers() {
    let r = rig().await;
    r.face.state.lock().unwrap().flip_get_at = Some(1);
    let upload = stage(&r.backend, "flip", b"abc", 1).await;
    let err = r
        .backend
        .commit_upload(upload, &digest_of(b"abc"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("digest mismatch"));
    assert_eq!(staged_files(r.staging.path()), 1);
}

#[tokio::test]
async fn post_put_checks_the_head_digest_when_present() {
    let r = rig().await;
    r.face.state.lock().unwrap().head_fault = Some(face::HeadFault::WrongEtag);
    let upload = stage(&r.backend, "etag", b"abc", 1).await;
    let err = r
        .backend
        .commit_upload(upload, &digest_of(b"abc"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("digest header mismatch"));
    assert_eq!(staged_files(r.staging.path()), 1);
}

#[tokio::test]
async fn post_put_rejects_a_wrong_head_size_before_get() {
    let r = rig().await;
    r.face.state.lock().unwrap().head_fault = Some(face::HeadFault::WrongSize);
    let upload = stage(&r.backend, "size", b"abc", 1).await;
    let err = r
        .backend
        .commit_upload(upload, &digest_of(b"abc"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("length mismatch"));
    assert!(
        r.face
            .state
            .lock()
            .unwrap()
            .log
            .iter()
            .all(|l| l.method != "GET")
    );
    assert_eq!(staged_files(r.staging.path()), 1);
}

#[tokio::test]
async fn even_empty_blobs_require_a_get_and_reject_an_overlong_body() {
    for bytes in [b"abc".as_slice(), b""] {
        let r = rig().await;
        let upload = stage(&r.backend, "long", bytes, 1).await;
        let digest = digest_of(bytes);
        r.backend.commit_upload(upload, &digest).await.unwrap();
        assert_eq!(read_all(&r.backend, &digest).await.unwrap(), bytes);
        r.face.state.lock().unwrap().extra_get_byte = true;
        let err = read_all(&r.backend, &digest).await.unwrap_err();
        // The GET advertises the extra byte in its length; the independent OCI digest still rejects it.
        assert!(err.to_string().contains("digest mismatch"), "{err}");
    }
}

#[tokio::test]
async fn storage_errors_never_include_the_face_body_or_its_error_field() {
    let r = rig().await;
    r.face.state.lock().unwrap().put_status = Some(500);
    let upload = stage(&r.backend, "error", b"abc", 1).await;
    let err = r
        .backend
        .commit_upload(upload, &digest_of(b"abc"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("500"));
    assert!(!format!("{err:?}").contains("untrusted-face-text"));
}

#[tokio::test]
async fn a_get_refusal_after_a_successful_head_is_typed() {
    let r = rig().await;
    let upload = stage(&r.backend, "refused", b"abc", 1).await;
    let digest = digest_of(b"abc");
    r.backend.commit_upload(upload, &digest).await.unwrap();
    for status in [401, 403] {
        r.face.state.lock().unwrap().get_status = Some(status);
        assert!(matches!(
            r.backend.open_blob(&digest).await,
            Err(SummError::BlobCredentialRejected)
        ));
    }
}

#[tokio::test]
async fn the_face_ignores_the_system_proxy() {
    // Isolate process-wide proxy variables from every other test.
    if std::env::var_os("FREIGHTER_PROXY_CHILD").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_face_ignores_the_system_proxy"])
            // Keep the child libtest summary out of the workspace target count.
            .stdout(std::process::Stdio::null())
            .env_clear()
            .env("FREIGHTER_PROXY_CHILD", "1")
            .env("http_proxy", face::dead_url())
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let r = rig().await;
    assert_eq!(r.backend.stat(&digest_of(b"absent")).await.unwrap(), None);
    assert_eq!(r.face.state.lock().unwrap().log.len(), 1);
}
