//! Optional atomic JSON state snapshot for the existing review queue.
//!
//! This persists the queue's existing serde model; it does not introduce a
//! second review schema or replace the signed evidence stream.

use std::io::Write;
use std::path::PathBuf;

use thiserror::Error;

use crate::queue::ReviewQueue;

const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ReviewQueueStore {
    path: PathBuf,
    parent: PathBuf,
}

#[derive(Debug, Error)]
pub enum ReviewQueueStoreError {
    #[error("review state path is invalid: {0}")]
    InvalidPath(String),
    #[error("review state file exceeds the {MAX_STATE_BYTES} byte limit")]
    TooLarge,
    #[error("reading review state: {0}")]
    Io(#[from] std::io::Error),
    #[error("review state JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
}

impl ReviewQueueStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<(Self, ReviewQueue), ReviewQueueStoreError> {
        let configured = path.into();
        let file_name = configured
            .file_name()
            .ok_or_else(|| ReviewQueueStoreError::InvalidPath("missing filename".to_owned()))?;
        let parent = configured
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let parent = parent.canonicalize()?;
        let path = parent.join(file_name);
        let queue = match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(ReviewQueueStoreError::InvalidPath(
                    "state path must be a regular file, not a symlink".to_owned(),
                ));
            }
            Ok(metadata) if metadata.len() > MAX_STATE_BYTES => {
                return Err(ReviewQueueStoreError::TooLarge);
            }
            Ok(_) => {
                let bytes = std::fs::read(&path)?;
                serde_json::from_slice(&bytes)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => ReviewQueue::default(),
            Err(error) => return Err(ReviewQueueStoreError::Io(error)),
        };
        Ok((Self { path, parent }, queue))
    }

    /// Persist a complete queue snapshot via fsync + same-directory rename.
    /// The tempfile is private by default (0600 on Unix).
    pub fn save(&self, queue: &ReviewQueue) -> Result<(), ReviewQueueStoreError> {
        let bytes = serde_json::to_vec(queue)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(ReviewQueueStoreError::TooLarge);
        }
        let mut temporary = tempfile::Builder::new()
            .prefix("caretaker-review-")
            .tempfile_in(&self.parent)?;
        temporary.write_all(&bytes)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(&self.path)
            .map_err(|error| ReviewQueueStoreError::Io(error.error))?;
        std::fs::File::open(&self.parent)?.sync_all()?;
        Ok(())
    }
}
