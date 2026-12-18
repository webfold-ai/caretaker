//! Where everything lands under a repository: the artefact, the evidence stream, the receipts, the copies.
//!
//! ```text
//! policy/harness-policy.toml                  the artefact (committed; a change is a pull request)
//! .caretaker/policy/evidence.jsonl            the signed policy records, one JSON line each (the stream)
//! .caretaker/policy/receipts/<receipt>.json   one receipt per `policy sign` / `policy apply`
//! .caretaker/policy/signed/<sha256>.toml      the bytes each `signed` record was about
//! .caretaker/policy/applied/<sha256>.toml     the bytes in force; what `policy load --digest` reads
//! ```
//!
//! `.caretaker/` is git-ignored in this workspace and is a repository's own evidence directory: nothing here
//! is committed, and nothing here is trusted without a signature.

use std::io::BufRead;
use std::path::{Path, PathBuf};

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::{
    PolicyReceipt, HARNESS_POLICY_PATH, POLICY_EVIDENCE_DIR, POLICY_EVIDENCE_FILE,
};
use caretaker_domain::identifier::PolicyReceiptId;
use caretaker_evidence::SignedEvidence;
use tracing::instrument;

use crate::EngineError;

/// The paths a policy command reads and writes, relative to the repository root.
#[derive(Debug, Clone)]
pub struct PolicyPaths {
    pub repo: PathBuf,
    pub policy_path: PathBuf,
    pub evidence_dir: PathBuf,
}

impl PolicyPaths {
    /// The defaults: `policy/harness-policy.toml` and `.caretaker/policy`.
    pub fn new(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            policy_path: PathBuf::from(HARNESS_POLICY_PATH),
            evidence_dir: PathBuf::from(POLICY_EVIDENCE_DIR),
        }
    }

    /// Read the artefact at another path, relative to the repository root.
    #[must_use]
    pub fn with_policy_path(mut self, rel: impl Into<PathBuf>) -> Self {
        self.policy_path = rel.into();
        self
    }

    /// Keep the evidence under another directory, relative to the repository root.
    #[must_use]
    pub fn with_evidence_dir(mut self, rel: impl Into<PathBuf>) -> Self {
        self.evidence_dir = rel.into();
        self
    }

    /// The artefact's path as a record names it: the relative path.
    pub fn policy_label(&self) -> String {
        self.policy_path.display().to_string()
    }

    pub fn policy_file(&self) -> PathBuf {
        self.repo.join(&self.policy_path)
    }

    pub fn evidence_root(&self) -> PathBuf {
        self.repo.join(&self.evidence_dir)
    }

    pub fn evidence_file(&self) -> PathBuf {
        self.evidence_root().join(POLICY_EVIDENCE_FILE)
    }

    pub fn receipts_dir(&self) -> PathBuf {
        self.evidence_root().join("receipts")
    }

    pub fn signed_dir(&self) -> PathBuf {
        self.evidence_root().join("signed")
    }

    pub fn applied_dir(&self) -> PathBuf {
        self.evidence_root().join("applied")
    }

    pub fn receipt_file(&self, id: &PolicyReceiptId) -> PathBuf {
        self.receipts_dir().join(format!("{id}.json"))
    }

    /// A content-addressed copy: `<dir>/<hex>.toml`, named by the artefact's digest.
    pub fn copy_file(&self, digest: &Digest, dir: &Path) -> PathBuf {
        let hex = digest.hex().map(str::to_owned).unwrap_or_else(|| "0".repeat(64));
        dir.join(format!("{hex}.toml"))
    }
}

fn io(path: &Path, error: std::io::Error) -> EngineError {
    EngineError::Io {
        path: path.display().to_string(),
        error,
    }
}

fn read(path: &Path) -> Result<Vec<u8>, EngineError> {
    std::fs::read(path).map_err(|e| io(path, e))
}

/// The artefact's exact bytes. A missing artefact is an error (the command cannot run), never a receipt.
#[instrument(err, skip_all, fields(path = %paths.policy_file().display()))]
pub fn read_artefact(paths: &PolicyPaths) -> Result<Vec<u8>, EngineError> {
    read(&paths.policy_file())
}

/// Write a receipt as pretty JSON, creating the directory.
#[instrument(err, skip_all, fields(path = %paths.receipt_file(&receipt.receipt_id).display()))]
pub fn write_receipt(paths: &PolicyPaths, receipt: &PolicyReceipt) -> Result<PathBuf, EngineError> {
    let file = paths.receipt_file(&receipt.receipt_id);
    write(&file, serde_json::to_string_pretty(receipt)?.as_bytes())
}

fn write(file: &Path, bytes: &[u8]) -> Result<PathBuf, EngineError> {
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
    }
    std::fs::write(file, bytes).map_err(|e| io(file, e))?;
    Ok(file.to_path_buf())
}

/// Read a receipt by id; a missing one is `ReceiptNotFound`.
#[instrument(err, skip_all, fields(path = %paths.receipt_file(id).display()))]
pub fn read_receipt(paths: &PolicyPaths, id: &PolicyReceiptId) -> Result<PolicyReceipt, EngineError> {
    let file = paths.receipt_file(id);
    match std::fs::read(&file) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(EngineError::ReceiptNotFound {
            id: id.to_string(),
            dir: paths.receipts_dir().display().to_string(),
        }),
        Err(e) => Err(io(&file, e)),
    }
}

/// Every receipt under the receipts directory, parsed; a `.json` file that does not parse is an error, a file
/// of another suffix is not a receipt.
#[instrument(err, skip_all, fields(dir = %paths.receipts_dir().display()))]
pub fn receipts(paths: &PolicyPaths) -> Result<Vec<PolicyReceipt>, EngineError> {
    let dir = paths.receipts_dir();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(&dir, e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| io(&dir, e))?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let bytes = read(&path)?;
        let receipt: PolicyReceipt = serde_json::from_slice(&bytes).map_err(|e| {
            io(
                &path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()),
            )
        })?;
        out.push(receipt);
    }
    out.sort_by(|a, b| {
        a.recorded_at
            .cmp(&b.recorded_at)
            .then_with(|| a.receipt_id.cmp(&b.receipt_id))
    });
    Ok(out)
}

/// Store a content-addressed copy of the artefact's bytes.
#[instrument(err, skip_all, fields(path = %file.display()))]
pub fn write_copy(file: &Path, bytes: &[u8]) -> Result<(), EngineError> {
    write(file, bytes).map(|_| ())
}

/// Read a content-addressed copy; `None` when it is missing.
#[instrument(err, skip_all, fields(path = %file.display()))]
pub fn read_copy(file: &Path) -> Result<Option<Vec<u8>>, EngineError> {
    match std::fs::read(file) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(file, e)),
    }
}

/// One line of the evidence stream.
#[derive(Debug, Clone)]
pub struct StreamLine {
    pub line_no: u64,
    /// The line exactly as it sits in the file, without its newline: what the record digest is taken over.
    pub raw: String,
    /// The parsed signed record; `None` for a line that is not a `SignedEvidence`.
    pub signed: Option<SignedEvidence>,
}

/// Read the evidence stream. A missing file is an empty stream: nothing has been recorded yet.
#[instrument(err, skip_all, fields(path = %file.display()))]
pub fn read_stream(file: &Path) -> Result<Vec<StreamLine>, EngineError> {
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(file, e)),
    };
    let mut lines = Vec::new();
    for (idx, line) in bytes.lines().enumerate() {
        let line = line.map_err(|e| io(file, e))?;
        let raw = line;
        if raw.trim().is_empty() {
            continue;
        }
        let signed = serde_json::from_str(&raw).ok();
        lines.push(StreamLine {
            line_no: u64::try_from(idx + 1).unwrap_or(u64::MAX),
            raw,
            signed,
        });
    }
    Ok(lines)
}

/// Append one signed record to the stream, creating the file and its directory. The line is written whole, with
/// its newline, through a single `write_all`: a record is either in the stream or not, never half.
#[instrument(err, skip_all, fields(path = %file.display()))]
pub fn append_line(file: &Path, line: &str) -> Result<(), EngineError> {
    use std::io::Write as _;
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
    }
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .map_err(|e| io(file, e))?;
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    out.write_all(&bytes).map_err(|e| io(file, e))?;
    out.sync_all().map_err(|e| io(file, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::harness_policy::{PolicyStep, ReceiptOutcome, StepStatus};
    use caretaker_evidence::{EvidenceEvent, ReconcileTickResult, Signer};

    /// A real signed line, the bytes `JsonlFileSink` would write.
    fn signed_line() -> String {
        let event = EvidenceEvent::ReconcileTick(ReconcileTickResult::new(0, 0, 0));
        serde_json::to_string(&Signer::generate().unwrap().sign(&event)).unwrap()
    }

    #[test]
    fn the_paths_are_relative_to_the_repository() {
        let p = PolicyPaths::new("/repo");
        assert_eq!(p.policy_label(), "policy/harness-policy.toml");
        assert_eq!(p.policy_file(), PathBuf::from("/repo/policy/harness-policy.toml"));
        assert_eq!(
            p.evidence_file(),
            PathBuf::from("/repo/.caretaker/policy/evidence.jsonl")
        );
        assert!(p.receipts_dir().ends_with("receipts"));
        let d: Digest = serde_json::from_str("\"sha256:ab\"").unwrap();
        assert!(p.copy_file(&d, &p.applied_dir()).ends_with("applied/ab.toml"));
        let p = p
            .with_policy_path("policy/other.toml")
            .with_evidence_dir(".caretaker/policy-x");
        assert_eq!(p.evidence_root(), PathBuf::from("/repo/.caretaker/policy-x"));
    }

    #[test]
    fn a_missing_artefact_is_an_error_and_a_missing_stream_is_empty_and_a_missing_receipt_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let p = PolicyPaths::new(dir.path());
        assert!(matches!(read_artefact(&p), Err(EngineError::Io { .. })));
        assert!(read_stream(&p.evidence_file()).unwrap().is_empty());
        assert!(matches!(
            read_receipt(&p, &PolicyReceiptId::generate()),
            Err(EngineError::ReceiptNotFound { .. })
        ));
        assert!(read_copy(&p.applied_dir().join("nope.toml")).unwrap().is_none());
    }

    #[test]
    fn the_stream_round_trips_line_by_line_and_skips_blanks() {
        let dir = tempfile::tempdir().unwrap();
        let p = PolicyPaths::new(dir.path());
        let file = p.evidence_file();
        append_line(&file, &signed_line()).unwrap();
        append_line(&file, "not json").unwrap();
        append_line(&file, &signed_line()).unwrap();
        let lines = read_stream(&file).unwrap();
        assert_eq!(lines.len(), 3, "a line that is not JSON is kept, not dropped");
        assert_eq!(lines[0].line_no, 1);
        assert_eq!(lines[2].line_no, 3);
        assert!(lines[0].signed.is_some());
        assert!(lines[1].signed.is_none());
        assert_eq!(lines[1].raw, "not json");
        // A blank line written by other tooling is skipped, and the numbering still counts it.
        std::fs::write(&file, format!("{}\n\n{}\n", signed_line(), signed_line())).unwrap();
        let lines = read_stream(&file).unwrap();
        assert_eq!((lines.len(), lines[1].line_no), (2, 3));
        assert!(file.is_file() && p.evidence_root().is_dir());
    }

    #[test]
    fn a_receipt_and_a_copy_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = PolicyPaths::new(dir.path());
        let r = PolicyReceipt {
            schema_version: 1,
            receipt_id: PolicyReceiptId::generate(),
            outcome: ReceiptOutcome::Applied,
            reason: "ok".to_owned(),
            command: "apply".to_owned(),
            repository: "-".to_owned(),
            policy_path: p.policy_label(),
            policy_digest: Some(Digest::sha256_hex(&"ab".repeat(32))),
            diff_digest: None,
            review: None,
            actor: "service:policy-evaluator".parse().unwrap(),
            signing_key_id: None,
            record: None,
            record_digest: None,
            previous_policy_digest: None,
            previous_record_digest: None,
            recorded_at: chrono::Utc::now(),
            steps: vec![PolicyStep {
                stage: "apply".to_owned(),
                status: StepStatus::Ok,
                digest: None,
                detail: String::new(),
            }],
        };
        let file = write_receipt(&p, &r).unwrap();
        assert!(file.is_file());
        assert_eq!(read_receipt(&p, &r.receipt_id).unwrap(), r);
        assert_eq!(receipts(&p).unwrap(), vec![r.clone()]);
        std::fs::write(p.receipts_dir().join("notes.txt"), "not a receipt").unwrap();
        assert_eq!(receipts(&p).unwrap().len(), 1);
        std::fs::write(p.receipts_dir().join("broken.json"), "{").unwrap();
        assert!(matches!(receipts(&p), Err(EngineError::Io { .. })));
        let copy = p.applied_dir().join("x.toml");
        write_copy(&copy, b"bytes").unwrap();
        assert_eq!(read_copy(&copy).unwrap().as_deref(), Some(b"bytes".as_slice()));
    }
}
