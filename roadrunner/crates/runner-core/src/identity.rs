//! Persistent runner identity. Adapted from cirun-agent's `bootstrap::get_agent_info` (see
//! `THIRD-PARTY-NOTICES.md`): a UUID generated once and written to a file, so a runner keeps the
//! same identity with the control plane across process restarts instead of re-registering as a
//! "new" runner every time it comes up.

use std::path::Path;

use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("failed to read runner id file {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write runner id file {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Load the runner's persistent id from `path`, generating and persisting a fresh one if the
/// file is missing or empty. A corrupt-but-present file (unreadable as UTF-8, or some other I/O
/// error beyond "not found") is a real error, not silently overwritten — a runner id changing
/// unexpectedly means the control plane loses track of any leases still bound to the old id.
pub fn load_or_create_runner_id(path: &Path) -> Result<String, IdentityError> {
    match std::fs::read_to_string(path) {
        Ok(existing) => {
            let trimmed = existing.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(IdentityError::Read {
                path: path.display().to_string(),
                source: e,
            })
        }
    }
    let id = Uuid::now_v7().to_string();
    std::fs::write(path, &id).map_err(|e| IdentityError::Write {
        path: path.display().to_string(),
        source: e,
    })?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_file_gets_a_fresh_id_written_to_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("runner_id");
        let id = load_or_create_runner_id(&path).expect("must create a fresh id");
        assert!(!id.is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).expect("read back").trim(),
            id
        );
    }

    #[test]
    fn an_existing_file_is_reused_verbatim() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("runner_id");
        std::fs::write(&path, "existing-id-123\n").expect("seed file");
        let id = load_or_create_runner_id(&path).expect("must load existing id");
        assert_eq!(id, "existing-id-123");
    }

    #[test]
    fn repeated_calls_against_a_missing_file_are_idempotent_after_the_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("runner_id");
        let first = load_or_create_runner_id(&path).expect("first call creates");
        let second = load_or_create_runner_id(&path).expect("second call reuses");
        assert_eq!(first, second);
    }

    #[test]
    fn an_empty_existing_file_is_treated_as_missing_and_regenerated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("runner_id");
        std::fs::write(&path, "").expect("seed empty file");
        let id = load_or_create_runner_id(&path).expect("must regenerate");
        assert!(!id.is_empty());
    }
}
