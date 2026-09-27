//! Bounded changed-line map for grounding forge review comments.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use caretaker_domain::GitSha;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::instrument;

const MAX_DIFF_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum DiffError {
    #[error("process PATH is unavailable")]
    MissingPath,
    #[error("starting git diff: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("git diff exceeded {MAX_DIFF_BYTES} bytes")]
    TooLarge,
    #[error("git diff timed out after {0:?}")]
    Timeout(Duration),
    #[error("git diff failed (status {0})")]
    Failed(String),
    #[error("git diff output was not UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

#[instrument(skip(workspace), err)]
pub async fn changed_line_ranges(
    workspace: &Path,
    base: &GitSha,
    head: &GitSha,
    timeout: Duration,
) -> Result<BTreeMap<String, Vec<(u32, u32)>>, DiffError> {
    let path = std::env::var_os("PATH").ok_or(DiffError::MissingPath)?;
    let mut command = Command::new("git");
    command
        .args([
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--unified=0",
            base.as_str(),
            head.as_str(),
        ])
        .current_dir(workspace)
        .env_clear()
        .env("PATH", path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(DiffError::Spawn)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| DiffError::Failed("stdout pipe was not created".to_owned()))?;
    let reader = tokio::spawn(async move {
        let mut bytes = Vec::new();
        stdout
            .take((MAX_DIFF_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(DiffError::Spawn)?;
        if bytes.len() > MAX_DIFF_BYTES {
            return Err(DiffError::TooLarge);
        }
        Ok::<_, DiffError>(bytes)
    });
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => return Err(DiffError::Spawn(error)),
        Err(_) => {
            let _ = child.kill().await;
            reader.abort();
            return Err(DiffError::Timeout(timeout));
        }
    };
    let bytes = reader
        .await
        .map_err(|error| DiffError::Failed(error.to_string()))??;
    if !status.success() {
        return Err(DiffError::Failed(
            status
                .code()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "terminated by signal".to_owned()),
        ));
    }
    let diff = String::from_utf8(bytes)?;
    Ok(parse_changed_line_ranges(&diff))
}

/// Return bounded, NUL-delimited paths touched by the pinned diff. This is
/// used for proof-relevance routing where deleted files and renames also
/// matter, even when they have no new-side line ranges.
#[instrument(skip(workspace), err)]
pub async fn changed_paths(
    workspace: &Path,
    base: &GitSha,
    head: &GitSha,
    timeout: Duration,
) -> Result<std::collections::BTreeSet<String>, DiffError> {
    const MAX_PATH_OUTPUT_BYTES: usize = 1024 * 1024;
    let path = std::env::var_os("PATH").ok_or(DiffError::MissingPath)?;
    let mut command = Command::new("git");
    command
        .args([
            "diff",
            "--no-ext-diff",
            "--name-only",
            "-z",
            base.as_str(),
            head.as_str(),
            "--",
        ])
        .current_dir(workspace)
        .env_clear()
        .env("PATH", path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(DiffError::Spawn)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| DiffError::Failed("stdout pipe was not created".to_owned()))?;
    let reader = tokio::spawn(async move {
        let mut bytes = Vec::new();
        stdout
            .take((MAX_PATH_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(DiffError::Spawn)?;
        if bytes.len() > MAX_PATH_OUTPUT_BYTES {
            return Err(DiffError::TooLarge);
        }
        Ok::<_, DiffError>(bytes)
    });
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => return Err(DiffError::Spawn(error)),
        Err(_) => {
            let _ = child.kill().await;
            reader.abort();
            return Err(DiffError::Timeout(timeout));
        }
    };
    let bytes = reader
        .await
        .map_err(|error| DiffError::Failed(error.to_string()))??;
    if !status.success() {
        return Err(DiffError::Failed(
            status
                .code()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "terminated by signal".to_owned()),
        ));
    }
    let mut changed = std::collections::BTreeSet::new();
    for path in bytes.split(|byte| *byte == 0).filter(|path| !path.is_empty()) {
        changed.insert(
            std::str::from_utf8(path)
                .map_err(|error| DiffError::Failed(error.to_string()))?
                .to_owned(),
        );
    }
    Ok(changed)
}

fn parse_changed_line_ranges(diff: &str) -> BTreeMap<String, Vec<(u32, u32)>> {
    let mut changed = BTreeMap::<String, Vec<(u32, u32)>>::new();
    let mut path: Option<String> = None;
    for line in diff.lines() {
        if let Some(new_path) = line.strip_prefix("+++ b/") {
            path = Some(new_path.to_owned());
            continue;
        }
        if line.starts_with("+++ /dev/null") {
            path = None;
            continue;
        }
        if !line.starts_with("@@ ") {
            continue;
        }
        let Some((_, new_side)) = line.split_once(" +") else {
            continue;
        };
        let Some(spec) = new_side.split_whitespace().next() else {
            continue;
        };
        let Some(spec) = spec.trim_end_matches('@').strip_prefix('+') else {
            continue;
        };
        let mut parts = spec.splitn(2, ',');
        let Some(start) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let count = parts
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(1);
        if count > 0 {
            if let Some(path) = &path {
                changed
                    .entry(path.clone())
                    .or_default()
                    .push((start, start.saturating_add(count.saturating_sub(1))));
            }
        }
    }
    changed
}

pub fn line_is_changed(changed: &BTreeMap<String, Vec<(u32, u32)>>, path: &str, line: u32) -> bool {
    changed
        .get(path)
        .is_some_and(|ranges| ranges.iter().any(|(start, end)| (*start..=*end).contains(&line)))
}
