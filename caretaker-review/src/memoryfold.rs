//! Read-only review-context recall through the existing Webfold MemoryFold CLI.
//!
//! Each repository's existing `.webfold/memory.kvlog` remains authoritative;
//! caretaker does not create a second memory schema or store.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use caretaker_domain::RepositoryId;
use serde::Deserialize;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::instrument;

const MAX_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_CONTEXT_BYTES: usize = 8 * 1024;
const MAX_HIT_CHARS: usize = 2_000;

#[derive(Debug, Clone)]
pub struct MemoryFoldReviewContext {
    executable: PathBuf,
    repository_root: PathBuf,
    timeout: Duration,
}

#[derive(Debug, Error)]
pub enum MemoryFoldError {
    #[error("MemoryFold CLI is unavailable: {0}")]
    Executable(String),
    #[error("MemoryFold repository root is unavailable: {0}")]
    RepositoryRoot(String),
    #[error("starting MemoryFold recall: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("MemoryFold recall exceeded its {0:?} timeout")]
    Timeout(Duration),
    #[error("MemoryFold recall output exceeded {MAX_OUTPUT_BYTES} bytes")]
    OutputTooLarge,
    #[error("MemoryFold recall failed with status {0}")]
    ProcessExit(String),
    #[error("MemoryFold returned invalid JSON: {0}")]
    InvalidOutput(#[from] serde_json::Error),
}

#[derive(Debug, Deserialize)]
struct MemoryHit {
    source_id: Option<String>,
    text: Option<String>,
}

impl MemoryFoldReviewContext {
    pub fn new(
        executable: impl Into<PathBuf>,
        repository_root: impl Into<PathBuf>,
        timeout: Duration,
    ) -> Result<Self, MemoryFoldError> {
        let executable = executable
            .into()
            .canonicalize()
            .map_err(|error| MemoryFoldError::Executable(error.to_string()))?;
        if !executable.is_file() {
            return Err(MemoryFoldError::Executable(
                "configured path is not a file".to_owned(),
            ));
        }
        let repository_root = repository_root
            .into()
            .canonicalize()
            .map_err(|error| MemoryFoldError::RepositoryRoot(error.to_string()))?;
        if !repository_root.is_dir() {
            return Err(MemoryFoldError::RepositoryRoot(
                "configured path is not a directory".to_owned(),
            ));
        }
        Ok(Self {
            executable,
            repository_root,
            timeout,
        })
    }

    /// Recall at most four prior notes for a repository. Missing memory is a
    /// normal empty result; only an existing, operator-provisioned AOF is read.
    #[instrument(skip(self), err)]
    pub async fn recall(&self, repository_id: &RepositoryId, query: &str) -> Result<String, MemoryFoldError> {
        let repository = self
            .repository_root
            .join(repository_id.as_str())
            .canonicalize()
            .map_err(|error| MemoryFoldError::RepositoryRoot(error.to_string()))?;
        if !repository.starts_with(&self.repository_root) || !repository.is_dir() {
            return Err(MemoryFoldError::RepositoryRoot(
                "repository path escapes the configured root or is not a directory".to_owned(),
            ));
        }
        let aof = repository.join(".webfold/memory.kvlog");
        match aof.canonicalize() {
            Ok(path) if path.starts_with(&repository) && path.is_file() => {}
            Ok(_) => {
                return Err(MemoryFoldError::RepositoryRoot(
                    "MemoryFold AOF escapes the configured repository".to_owned(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(error) => return Err(MemoryFoldError::RepositoryRoot(error.to_string())),
        };
        let query = bounded_text(query, 2_048);
        if query.trim().is_empty() {
            return Ok(String::new());
        }
        let mut command = Command::new(&self.executable);
        command
            .arg("memory")
            .arg("recall")
            .arg("--repo")
            .arg(repository)
            .arg("--query")
            .arg(query)
            .arg("--k")
            .arg("4")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(MemoryFoldError::Spawn)?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| MemoryFoldError::ProcessExit("stdout pipe was not created".to_owned()))?;
        let output_task = tokio::spawn(async move {
            let mut output = Vec::new();
            stdout
                .take((MAX_OUTPUT_BYTES + 1) as u64)
                .read_to_end(&mut output)
                .await
                .map_err(MemoryFoldError::Spawn)?;
            if output.len() > MAX_OUTPUT_BYTES {
                return Err(MemoryFoldError::OutputTooLarge);
            }
            Ok::<_, MemoryFoldError>(output)
        });
        let status = match tokio::time::timeout(self.timeout, child.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(error)) => return Err(MemoryFoldError::Spawn(error)),
            Err(_) => {
                let _ = child.kill().await;
                output_task.abort();
                return Err(MemoryFoldError::Timeout(self.timeout));
            }
        };
        let output = output_task
            .await
            .map_err(|error| MemoryFoldError::ProcessExit(error.to_string()))??;
        if !status.success() {
            return Err(MemoryFoldError::ProcessExit(
                status
                    .code()
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "terminated by signal".to_owned()),
            ));
        }
        let hits: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&output)?;
        let mut rendered = String::new();
        for (key, value) in hits {
            if !key.starts_with("hit_") {
                continue;
            }
            let hit: MemoryHit = serde_json::from_value(value)?;
            let Some(text) = hit.text.filter(|text| !text.trim().is_empty()) else {
                continue;
            };
            let source_id = hit.source_id.unwrap_or_else(|| "unknown".to_owned());
            let entry = format!("[{source_id}] {}\n", bounded_text(&text, MAX_HIT_CHARS));
            if rendered.len().saturating_add(entry.len()) > MAX_CONTEXT_BYTES {
                break;
            }
            rendered.push_str(&entry);
        }
        Ok(rendered)
    }
}

fn bounded_text(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}
