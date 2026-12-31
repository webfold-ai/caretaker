//! Real native blob-face qualification for upstream EROFS/Nydus artifacts.
use bytes::Bytes;
use freighter_oci_iotadb_blobs::{IotaDbBlobBackend, IotaDbBlobConfig};
use futures_util::StreamExt;
use sha2::{Digest as _, Sha256};
use std::{path::PathBuf, time::Instant};
use summ_core::Digest;
use summ_storage::{BlobBackend, DigestAlgorithm, UploadId};

#[tokio::test]
#[ignore = "requires real iotaDB blob face and upstream-generated images"]
async fn verified_filesystem_artifacts() {
    let staging = tempfile::tempdir().unwrap();
    let backend = IotaDbBlobBackend::open(&IotaDbBlobConfig {
        url: std::env::var("IOTADB_BLOB_URL").unwrap(),
        key_file: PathBuf::from(std::env::var_os("IOTADB_KEY_FILE").unwrap()),
        staging_dir: staging.path().to_path_buf(),
    })
    .unwrap();
    for (i, kind) in ["EROFS", "NYDUS"].into_iter().enumerate() {
        let bytes = std::fs::read(std::env::var_os(kind).unwrap()).unwrap();
        let digest = Digest::Sha256(Sha256::digest(&bytes).into());
        let t = Instant::now();
        if std::env::var_os("READ_ONLY").is_none() {
            let mut upload = backend
                .create_upload(
                    &UploadId::new(&format!("filesystem-{i}")).unwrap(),
                    DigestAlgorithm::Sha256,
                )
                .await
                .unwrap();
            let mut offset = 0;
            for piece in bytes.chunks(1024 * 1024) {
                offset = upload
                    .append(offset, Bytes::copy_from_slice(piece))
                    .await
                    .unwrap();
            }
            assert_eq!(
                backend.commit_upload(upload, &digest).await.unwrap(),
                bytes.len() as u64
            );
        }
        let upload_ms = t.elapsed().as_secs_f64() * 1000.;
        let t = Instant::now();
        let blob = backend.open_blob(&digest).await.unwrap();
        let mut stream = blob.stream();
        let mut h = Sha256::new();
        let mut read = 0usize;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.unwrap();
            read += chunk.len();
            h.update(chunk);
        }
        assert_eq!(read, bytes.len());
        assert_eq!(h.finalize()[..], Sha256::digest(&bytes)[..]);
        println!(
            "{kind},{read},{upload_ms:.3},{:.3},{}",
            t.elapsed().as_secs_f64() * 1000.,
            std::env::var_os("READ_ONLY").is_some()
        );
    }
}
