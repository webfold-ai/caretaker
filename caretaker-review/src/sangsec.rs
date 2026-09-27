//! Optional Sangsec source-signature scan, scoped to added/changed diff lines.
//!
//! The operator supplies an explicitly configured `sangsec-scan` executable. Repository files
//! are data only: the scanner is invoked with a fixed argv and a cleared
//! environment, never through a shell.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use caretaker_domain::{
    FindingDisposition, FindingOrigin, FindingSeverity, ProducerIdentity, ReviewFinding, ReviewPath,
    ReviewRun,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::instrument;

const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
// Match the archive extractor's per-file ceiling so every accepted source file
// remains within Sangsec's bounded single-file read.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FINDINGS: usize = 10_000;

#[derive(Debug, Clone)]
pub struct SangsecReviewEngine {
    executable: PathBuf,
    rules_dir: Option<PathBuf>,
    timeout: Duration,
}

#[derive(Debug, Error)]
pub enum SangsecReviewError {
    #[error("Sangsec executable is unavailable: {0}")]
    Executable(String),
    #[error("Sangsec rules directory is unavailable: {0}")]
    RulesDirectory(String),
    #[error("PATH is unavailable")]
    MissingPath,
    #[error("starting Sangsec scan: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("Sangsec scan exceeded its {0:?} timeout")]
    Timeout(Duration),
    #[error("Sangsec scan failed with status {0}")]
    ProcessExit(String),
    #[error("Sangsec output exceeded {MAX_OUTPUT_BYTES} bytes")]
    OutputTooLarge,
    #[error("Sangsec reported more than {MAX_FINDINGS} findings")]
    TooManyFindings,
    #[error("Sangsec returned invalid JSONL: {0}")]
    InvalidOutput(#[from] serde_json::Error),
    #[error("reading the changed-line diff failed: {0}")]
    Diff(String),
    #[error("reading a scanned source file failed: {0}")]
    Source(String),
    #[error("Sangsec finding path is outside the reviewed tree: {0}")]
    OutsideWorkspace(String),
    #[error("Sangsec finding path is invalid: {0}")]
    InvalidPath(String),
}

#[derive(Debug, Deserialize)]
struct RawFinding {
    file: String,
    rule: String,
    offset: usize,
}

impl SangsecReviewEngine {
    pub fn new(
        executable: impl Into<PathBuf>,
        rules_dir: Option<PathBuf>,
        timeout: Duration,
    ) -> Result<Self, SangsecReviewError> {
        let executable = executable
            .into()
            .canonicalize()
            .map_err(|error| SangsecReviewError::Executable(error.to_string()))?;
        if !executable.is_file() {
            return Err(SangsecReviewError::Executable(
                "configured path is not a file".to_owned(),
            ));
        }
        let rules_dir = rules_dir
            .map(|path| {
                let canonical = path
                    .canonicalize()
                    .map_err(|error| SangsecReviewError::RulesDirectory(error.to_string()))?;
                if !canonical.is_dir() {
                    return Err(SangsecReviewError::RulesDirectory(
                        "configured path is not a directory".to_owned(),
                    ));
                }
                Ok(canonical)
            })
            .transpose()?;
        Ok(Self {
            executable,
            rules_dir,
            timeout,
        })
    }

    /// Append findings only when their source line is part of an added or
    /// modified hunk in this exact base/head pair.
    #[instrument(skip(self, run), err)]
    pub async fn review(
        &self,
        run: &mut ReviewRun,
        workspace: &Path,
        base_sha: &str,
        head_sha: &str,
    ) -> Result<(), SangsecReviewError> {
        let workspace = workspace
            .canonicalize()
            .map_err(|error| SangsecReviewError::Source(error.to_string()))?;
        let changed = changed_line_ranges(&workspace, base_sha, head_sha, self.timeout).await?;
        if changed.is_empty() {
            return Ok(());
        }

        let path = std::env::var_os("PATH").ok_or(SangsecReviewError::MissingPath)?;
        let mut command = Command::new(&self.executable);
        command
            .arg(&workspace)
            .arg("--max-bytes")
            .arg(MAX_FILE_BYTES.to_string())
            .env_clear()
            .env("PATH", path)
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        if let Some(rules_dir) = &self.rules_dir {
            command.arg("--rules").arg(rules_dir);
        }

        let mut child = command.spawn().map_err(SangsecReviewError::Spawn)?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SangsecReviewError::ProcessExit("stdout pipe was not created".to_owned()))?;
        let output_task = tokio::spawn(async move {
            let mut output = Vec::new();
            stdout
                .take((MAX_OUTPUT_BYTES + 1) as u64)
                .read_to_end(&mut output)
                .await
                .map_err(|error| SangsecReviewError::ProcessExit(error.to_string()))?;
            if output.len() > MAX_OUTPUT_BYTES {
                return Err(SangsecReviewError::OutputTooLarge);
            }
            Ok::<_, SangsecReviewError>(output)
        });
        let status = match tokio::time::timeout(self.timeout, child.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(error)) => return Err(SangsecReviewError::Spawn(error)),
            Err(_) => {
                let _ = child.kill().await;
                output_task.abort();
                return Err(SangsecReviewError::Timeout(self.timeout));
            }
        };
        let output = output_task
            .await
            .map_err(|error| SangsecReviewError::ProcessExit(error.to_string()))?
            .map_err(|error| match error {
                SangsecReviewError::OutputTooLarge => SangsecReviewError::OutputTooLarge,
                other => SangsecReviewError::ProcessExit(other.to_string()),
            })?;
        if !matches!(status.code(), Some(0 | 1)) {
            return Err(SangsecReviewError::ProcessExit(
                status
                    .code()
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "terminated by signal".to_owned()),
            ));
        }
        let findings = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(serde_json::from_slice::<RawFinding>)
            .collect::<Result<Vec<_>, _>>()?;
        if findings.len() > MAX_FINDINGS {
            return Err(SangsecReviewError::TooManyFindings);
        }

        let mut source_cache = BTreeMap::<String, Vec<u8>>::new();
        for finding in findings {
            let absolute = PathBuf::from(&finding.file);
            let relative = absolute
                .strip_prefix(&workspace)
                .map_err(|_| SangsecReviewError::OutsideWorkspace(finding.file.clone()))?;
            let relative_text = relative
                .to_str()
                .ok_or_else(|| SangsecReviewError::InvalidPath(finding.file.clone()))?
                .replace(std::path::MAIN_SEPARATOR, "/");
            let Some(ranges) = changed.get(&relative_text) else {
                continue;
            };
            if !source_cache.contains_key(&relative_text) {
                let content = tokio::fs::read(&absolute)
                    .await
                    .map_err(|error| SangsecReviewError::Source(error.to_string()))?;
                source_cache.insert(relative_text.clone(), content);
            }
            let content = source_cache
                .get(&relative_text)
                .ok_or_else(|| SangsecReviewError::Source("source cache entry disappeared".to_owned()))?;
            if finding.offset > content.len() {
                continue;
            }
            let line = content[..finding.offset]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count() as u32
                + 1;
            if !ranges.iter().any(|(start, end)| (*start..=*end).contains(&line)) {
                continue;
            }
            let path = ReviewPath::new(relative_text.clone())
                .map_err(|_| SangsecReviewError::InvalidPath(relative_text.clone()))?;
            let fingerprint_input = format!("{}\0{}\0{}", path.as_str(), finding.rule, finding.offset);
            run.findings.push(ReviewFinding {
                id: caretaker_domain::ReviewFindingId::generate(),
                fingerprint: hex::encode(Sha256::digest(fingerprint_input.as_bytes())),
                path,
                start_line: line,
                end_line: line,
                severity: FindingSeverity::Medium,
                category: "security-signature".to_owned(),
                title: format!("Sangsec signature: {}", finding.rule),
                explanation: "Sangsec matched a configured source signature on a changed line. Matched pattern text is omitted.".to_owned(),
                origin: FindingOrigin::SecurityAgent,
                producer: ProducerIdentity {
                    name: "sangsec-scan".to_owned(),
                    version: None,
                    config_digest: None,
                },
                disposition: FindingDisposition::Open,
            });
        }
        Ok(())
    }
}

async fn changed_line_ranges(
    workspace: &Path,
    base_sha: &str,
    head_sha: &str,
    timeout: Duration,
) -> Result<BTreeMap<String, Vec<(u32, u32)>>, SangsecReviewError> {
    let path = std::env::var_os("PATH").ok_or(SangsecReviewError::MissingPath)?;
    let mut command = Command::new("git");
    command
        .arg("diff")
        .arg("--no-color")
        .arg("--no-ext-diff")
        .arg("--unified=0")
        .arg(base_sha)
        .arg(head_sha)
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
    let output = tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| SangsecReviewError::Timeout(timeout))?
        .map_err(SangsecReviewError::Spawn)?;
    if !output.status.success() {
        return Err(SangsecReviewError::Diff(
            output
                .status
                .code()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "terminated by signal".to_owned()),
        ));
    }
    let diff =
        String::from_utf8(output.stdout).map_err(|error| SangsecReviewError::Diff(error.to_string()))?;
    Ok(parse_changed_line_ranges(&diff))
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
        if count == 0 {
            continue;
        }
        if let Some(path) = &path {
            changed
                .entry(path.clone())
                .or_default()
                .push((start, start.saturating_add(count.saturating_sub(1))));
        }
    }
    changed
}
