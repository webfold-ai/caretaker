//! Review execution adapters. The first engine delegates deterministic diff
//! analysis to the existing Syndesi CLI and maps its line findings into the
//! caretaker review contract.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use std::{fs, io};

use caretaker_domain::{
    Digest, FindingDisposition, FindingOrigin, FindingSeverity, ProducerIdentity, ReviewFinding,
    ReviewFindingId, ReviewPath, ReviewRun, ReviewRunId, ReviewRunState,
};
use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::instrument;

pub mod diff;
pub mod memoryfold;
pub mod model;
pub mod proof;
pub mod queue;
pub mod routing;
pub mod sangsec;
pub mod store;

pub use caretaker_domain::review::ReviewRun as ReviewResult;
pub use caretaker_domain::review::{FormalVerificationReport, FormalVerificationStatus};
pub use caretaker_domain::{ChangeId, GitSha, RepositoryId};
pub use queue::{ReviewCandidate, ReviewQueue};

const SYNDESI_VERSION: &str = "external-configured";
const MAX_REVIEW_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_REVIEW_FINDINGS: usize = 10_000;
const MAX_REMOTE_REVIEW_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ReviewRequest {
    pub change_id: ChangeId,
    pub repository_id: RepositoryId,
    pub base_sha: GitSha,
    pub head_sha: GitSha,
    /// Local analyzer commits materialized from the immutable forge SHAs.
    /// These differ when source archives are used because archive downloads
    /// do not contain the forge's Git objects.
    pub analysis_base_sha: GitSha,
    pub analysis_head_sha: GitSha,
    pub policy_digest: Digest,
    pub workspace: PathBuf,
}

/// Internal authenticated HTTP client for a separately deployed review worker.
#[derive(Debug, Clone)]
pub struct RemoteReviewEngine {
    endpoint: String,
    token: String,
    client: reqwest::Client,
}

#[derive(Debug, thiserror::Error)]
pub enum RemoteReviewError {
    #[error("review worker endpoint must use http or https and have no query or fragment")]
    InvalidEndpoint,
    #[error("review worker request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("review worker returned an invalid review: {0}")]
    InvalidReview(#[from] serde_json::Error),
    #[error("review worker response exceeded {MAX_REMOTE_REVIEW_BYTES} bytes")]
    ResponseTooLarge,
}

impl RemoteReviewEngine {
    pub fn new(endpoint: impl Into<String>, token: impl Into<String>) -> Result<Self, RemoteReviewError> {
        let endpoint = endpoint.into();
        let url = url::Url::parse(&endpoint).map_err(|_| RemoteReviewError::InvalidEndpoint)?;
        if !matches!(url.scheme(), "http" | "https") || url.query().is_some() || url.fragment().is_some() {
            return Err(RemoteReviewError::InvalidEndpoint);
        }
        let loopback_http = url.scheme() == "http"
            && url.host_str().is_some_and(|host| {
                host.eq_ignore_ascii_case("localhost")
                    || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
            });
        if url.scheme() != "https" && !loopback_http {
            return Err(RemoteReviewError::InvalidEndpoint);
        }
        let token = token.into();
        if token.trim().is_empty() {
            return Err(RemoteReviewError::InvalidEndpoint);
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(360))
            .build()?;
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            token,
            client,
        })
    }

    pub async fn review(&self, request: ReviewRequest) -> Result<ReviewRun, RemoteReviewError> {
        let response = self
            .client
            .post(format!("{}/v1/reviews", self.endpoint))
            .bearer_auth(&self.token)
            .json(&request)
            .send()
            .await?
            .error_for_status()?;
        if response
            .content_length()
            .is_some_and(|length| length > MAX_REMOTE_REVIEW_BYTES as u64)
        {
            return Err(RemoteReviewError::ResponseTooLarge);
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > MAX_REMOTE_REVIEW_BYTES {
                return Err(RemoteReviewError::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[derive(Debug, Clone)]
pub struct SyndesiReviewEngine {
    executable: PathBuf,
    timeout: Duration,
}

/// Owns an operator-configured root for disposable review workspaces. It can
/// also resolve legacy operator-provisioned mirrors, but forge URLs are never
/// followed from webhook payloads.
#[derive(Debug, Clone)]
pub struct ReviewWorkspaceResolver {
    root: PathBuf,
}

#[derive(Debug, Error)]
pub enum ReviewEngineError {
    #[error("review workspace is unavailable: {0}")]
    Workspace(String),
    #[error("review source archive is invalid or exceeds extraction limits: {0}")]
    Archive(String),
    #[error("Syndesi executable is unavailable: {0}")]
    Executable(String),
    #[error("process PATH is unavailable")]
    MissingPath,
    #[error("invalid {side} commit SHA")]
    InvalidSha { side: &'static str },
    #[error("starting Syndesi review process: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("Syndesi review exceeded its {0:?} timeout")]
    Timeout(Duration),
    #[error("Syndesi review output exceeded {MAX_REVIEW_OUTPUT_BYTES} bytes")]
    OutputTooLarge,
    #[error("Syndesi returned more than {MAX_REVIEW_FINDINGS} findings")]
    TooManyFindings,
    #[error("Syndesi review process exited unsuccessfully (status {0})")]
    ProcessExit(String),
    #[error("Syndesi returned invalid review JSON: {0}")]
    InvalidOutput(#[from] serde_json::Error),
    #[error("Syndesi produced an invalid finding path: {0}")]
    InvalidPath(String),
}

#[derive(Debug, Deserialize)]
struct SyndesiFinding {
    path: String,
    line: u32,
    rule: String,
    category: String,
    severity: String,
    message: String,
}

impl SyndesiReviewEngine {
    /// Create an engine for an explicitly configured Syndesi executable.
    #[instrument(skip_all, err)]
    pub fn new(executable: impl Into<PathBuf>, timeout: Duration) -> Result<Self, ReviewEngineError> {
        let executable = executable.into();
        if executable.as_os_str().is_empty() {
            return Err(ReviewEngineError::Executable(
                "configured path is empty".to_owned(),
            ));
        }
        let executable = executable
            .canonicalize()
            .map_err(|error| ReviewEngineError::Executable(error.to_string()))?;
        if !executable.is_file() {
            return Err(ReviewEngineError::Executable(
                "configured path is not a file".to_owned(),
            ));
        }
        Ok(Self { executable, timeout })
    }

    /// Review a tree materialized from exact forge `base_sha..head_sha` values.
    /// The analyzer refs may be synthetic local commits because archives do
    /// not contain the provider's original Git objects.
    #[instrument(skip_all, err)]
    pub async fn review(&self, request: ReviewRequest) -> Result<ReviewRun, ReviewEngineError> {
        validate_sha(request.base_sha.as_str(), "base")?;
        validate_sha(request.head_sha.as_str(), "head")?;
        validate_sha(request.analysis_base_sha.as_str(), "analysis base")?;
        validate_sha(request.analysis_head_sha.as_str(), "analysis head")?;
        let workspace = canonical_workspace(&request.workspace)?;
        let path = std::env::var_os("PATH").ok_or(ReviewEngineError::MissingPath)?;
        let started_at = Utc::now();
        let mut command = Command::new(&self.executable);
        command
            .arg("gateway")
            .arg("review")
            .arg("--from")
            .arg(request.analysis_base_sha.as_str())
            .arg("--to")
            .arg(request.analysis_head_sha.as_str())
            .arg("--json")
            .current_dir(workspace)
            // Do not pass forge tokens, model credentials, or attacker-set
            // Git configuration variables into the analyzer process.
            .env_clear()
            .env("PATH", path)
            .env("NO_COLOR", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(ReviewEngineError::Spawn)?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ReviewEngineError::ProcessExit("stdout pipe was not created".to_owned()))?;
        let output_task = tokio::spawn(async move {
            let mut output = Vec::new();
            stdout
                .take((MAX_REVIEW_OUTPUT_BYTES + 1) as u64)
                .read_to_end(&mut output)
                .await
                .map_err(ReviewEngineError::Spawn)?;
            if output.len() > MAX_REVIEW_OUTPUT_BYTES {
                return Err(ReviewEngineError::OutputTooLarge);
            }
            Ok::<_, ReviewEngineError>(output)
        });
        let status = match tokio::time::timeout(self.timeout, child.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(error)) => return Err(ReviewEngineError::Spawn(error)),
            Err(_) => {
                let _ = child.kill().await;
                output_task.abort();
                return Err(ReviewEngineError::Timeout(self.timeout));
            }
        };
        let output = output_task
            .await
            .map_err(|error| ReviewEngineError::ProcessExit(error.to_string()))??;
        if !status.success() {
            return Err(ReviewEngineError::ProcessExit(
                status
                    .code()
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "terminated by signal".to_owned()),
            ));
        }
        let raw_findings: Vec<SyndesiFinding> = serde_json::from_slice(&output)?;
        if raw_findings.len() > MAX_REVIEW_FINDINGS {
            return Err(ReviewEngineError::TooManyFindings);
        }
        let findings = raw_findings
            .into_iter()
            .map(map_finding)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ReviewRun {
            id: ReviewRunId::generate(),
            change_id: request.change_id,
            repository_id: request.repository_id,
            base_sha: request.base_sha,
            head_sha: request.head_sha,
            policy_digest: request.policy_digest,
            state: ReviewRunState::Completed,
            formal_verification: None,
            findings,
            started_at,
            completed_at: Some(Utc::now()),
        })
    }
}

impl ReviewWorkspaceResolver {
    #[instrument(skip_all, err)]
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, ReviewEngineError> {
        let root = root
            .into()
            .canonicalize()
            .map_err(|error| ReviewEngineError::Workspace(error.to_string()))?;
        if !root.is_dir() {
            return Err(ReviewEngineError::Workspace(
                "configured workspace root is not a directory".to_owned(),
            ));
        }
        Ok(Self { root })
    }

    #[instrument(skip(self), err)]
    pub fn resolve(
        &self,
        repository_id: &caretaker_domain::RepositoryId,
    ) -> Result<PathBuf, ReviewEngineError> {
        let path = self
            .root
            .join(repository_id.as_str())
            .canonicalize()
            .map_err(|error| ReviewEngineError::Workspace(error.to_string()))?;
        if !path.starts_with(&self.root) || !path.is_dir() {
            return Err(ReviewEngineError::Workspace(
                "repository workspace escapes its configured root or is not a directory".to_owned(),
            ));
        }
        if !path.join(".git").exists() {
            return Err(ReviewEngineError::Workspace(
                "repository workspace is not a Git checkout".to_owned(),
            ));
        }
        Ok(path)
    }

    /// Create a unique disposable source workspace under the operator-owned
    /// root. The directory is removed when the returned TempDir is dropped.
    #[instrument(skip(self), err)]
    pub fn create_temporary(&self) -> Result<tempfile::TempDir, ReviewEngineError> {
        tempfile::Builder::new()
            .prefix("caretaker-review-")
            .tempdir_in(&self.root)
            .map_err(|error| ReviewEngineError::Workspace(error.to_string()))
    }

    /// Canonicalize an incoming worker path and reject paths outside the
    /// operator-owned shared workspace root.
    pub fn ensure_in_root(&self, workspace: &Path) -> Result<PathBuf, ReviewEngineError> {
        let path = workspace
            .canonicalize()
            .map_err(|error| ReviewEngineError::Workspace(error.to_string()))?;
        if !path.starts_with(&self.root) || !path.is_dir() || !path.join(".git").exists() {
            return Err(ReviewEngineError::Workspace(
                "workspace is outside the configured root or is not a Git checkout".to_owned(),
            ));
        }
        Ok(path)
    }
}

/// Extract a forge tar.gz archive without honoring links, devices, or paths
/// outside the single repository root directory. The forge response is
/// untrusted even though its URL was built from an authenticated API object.
#[instrument(skip_all, err)]
pub fn extract_repository_archive(compressed: &[u8], destination: &Path) -> Result<(), ReviewEngineError> {
    const MAX_ENTRIES: usize = 50_000;
    const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

    fs::create_dir_all(destination).map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
    let decoder = flate2::read::GzDecoder::new(io::Cursor::new(compressed));
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
    let mut total_bytes = 0u64;
    let mut entry_count = 0usize;
    for entry in entries {
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_ENTRIES {
            return Err(ReviewEngineError::Archive(
                "archive has too many entries".to_owned(),
            ));
        }
        let mut entry = entry.map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
        let raw_path = entry
            .path()
            .map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
        let raw_path = raw_path
            .to_str()
            .ok_or_else(|| ReviewEngineError::Archive("archive path is not UTF-8".to_owned()))?;
        if raw_path.contains('\\') || raw_path.contains(':') {
            return Err(ReviewEngineError::Archive(
                "archive path uses a platform-specific separator".to_owned(),
            ));
        }
        let mut components = std::path::Path::new(raw_path).components();
        if !matches!(components.next(), Some(std::path::Component::Normal(_))) {
            return Err(ReviewEngineError::Archive(
                "archive entry has no repository root".to_owned(),
            ));
        }
        let relative = components.collect::<PathBuf>();
        if relative.as_os_str().is_empty() {
            continue;
        }
        if relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
            || relative
                .components()
                .next()
                .is_some_and(|component| component.as_os_str() == ".git")
        {
            return Err(ReviewEngineError::Archive(
                "archive entry escapes or targets Git metadata".to_owned(),
            ));
        }
        let output = destination.join(relative);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(&output).map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
        } else if kind.is_file() {
            let declared = entry
                .header()
                .size()
                .map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
            if declared > MAX_FILE_BYTES || total_bytes.saturating_add(declared) > MAX_TOTAL_BYTES {
                return Err(ReviewEngineError::Archive(
                    "archive expands beyond extraction limits".to_owned(),
                ));
            }
            total_bytes += declared;
            let parent = output
                .parent()
                .ok_or_else(|| ReviewEngineError::Archive("archive file has no parent".to_owned()))?;
            fs::create_dir_all(parent).map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)
                .map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
            let copied = io::copy(&mut entry, &mut file)
                .map_err(|error| ReviewEngineError::Archive(error.to_string()))?;
            if copied != declared {
                return Err(ReviewEngineError::Archive(
                    "archive entry size did not match its header".to_owned(),
                ));
            }
        } else {
            return Err(ReviewEngineError::Archive(
                "archive contains a link or special file".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_sha(value: &str, side: &'static str) -> Result<(), ReviewEngineError> {
    value
        .parse::<caretaker_domain::GitSha>()
        .map(|_| ())
        .map_err(|_| ReviewEngineError::InvalidSha { side })
}

fn canonical_workspace(path: &Path) -> Result<PathBuf, ReviewEngineError> {
    let canonical = path
        .canonicalize()
        .map_err(|error| ReviewEngineError::Workspace(error.to_string()))?;
    if !canonical.is_dir() {
        return Err(ReviewEngineError::Workspace(
            "path does not name a directory".to_owned(),
        ));
    }
    Ok(canonical)
}

fn map_finding(finding: SyndesiFinding) -> Result<ReviewFinding, ReviewEngineError> {
    let path =
        ReviewPath::new(finding.path.clone()).map_err(|_| ReviewEngineError::InvalidPath(finding.path))?;
    let severity = match finding.severity.to_ascii_lowercase().as_str() {
        "critical" => FindingSeverity::Critical,
        "high" => FindingSeverity::High,
        "medium" => FindingSeverity::Medium,
        "low" => FindingSeverity::Low,
        _ => FindingSeverity::Informational,
    };
    let fingerprint_input = format!(
        "{}\0{}\0{}\0{}",
        path.as_str(),
        finding.line,
        finding.rule,
        finding.message
    );
    let fingerprint = hex::encode(Sha256::digest(fingerprint_input.as_bytes()));
    Ok(ReviewFinding {
        id: ReviewFindingId::generate(),
        fingerprint,
        path,
        start_line: finding.line.max(1),
        end_line: finding.line.max(1),
        severity,
        category: finding.category,
        title: finding.rule,
        explanation: finding.message,
        origin: FindingOrigin::DeterministicRule,
        producer: ProducerIdentity {
            name: "syndesi-code-review".to_owned(),
            version: Some(SYNDESI_VERSION.to_owned()),
            config_digest: None,
        },
        disposition: FindingDisposition::Open,
    })
}
