//! `CorpusforgeScan` and `CorpusforgeAibom`: the corpus-governance gates, run through the
//! `corpusforge` CLI that owns them instead of re-implementing detection here.
//!
//! | Command | Fails when |
//! |---|---|
//! | [`ProfileCommand::CorpusforgeScan`](crate::ProfileCommand::CorpusforgeScan) | `corpusforge scan <path> --quiet` exits 2 (a secret or PII finding), or cannot run, or exits with anything but 0 |
//! | [`ProfileCommand::CorpusforgeAibom`](crate::ProfileCommand::CorpusforgeAibom) | `corpusforge aibom -o <file>` cannot run, fails, or writes something that is not a JSON object |
//!
//! The program is the profile's `program`, else `CARETAKER_CORPUSFORGE`, else `corpusforge` on
//! `PATH`. A binary that is not installed is a **failure**, never a skip: a gate that silently
//! passes when its tool is missing is not a gate.
//!
//! Scan paths default to the checkout root. The scan is what corpusforge's own `is_textlike`
//! filter reads, so binary media is skipped by corpusforge, not by a list here.

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use tracing::instrument;

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};

use super::{failed, gate_evidence, run_captured, scratch_dir};
use crate::{Driver, VerificationResult};

/// The program's environment variable when the profile does not name one.
pub const PROGRAM_ENV: &str = "CARETAKER_CORPUSFORGE";
/// The default program, resolved on `PATH`.
pub const PROGRAM: &str = "corpusforge";
/// The scan's per-path timeout.
const SCAN_TIMEOUT: Duration = Duration::from_secs(600);
/// The AIBOM's timeout (it shells out to the BOM generator).
const AIBOM_TIMEOUT: Duration = Duration::from_secs(300);
/// The CLI's own default read cap per file.
const MAX_BYTES: usize = 8 * 1024 * 1024;

/// `program` from the profile, else the environment, else the default.
#[must_use]
pub fn program(configured: Option<&str>) -> String {
    configured
        .map(str::to_owned)
        .or_else(|| std::env::var(PROGRAM_ENV).ok().filter(|v| !v.is_empty()))
        .unwrap_or_else(|| PROGRAM.to_owned())
}

/// The finding count out of the CLI's summary line
/// (`corpusforge scan: 3 file(s), 2 finding(s) {"EMAIL_ADDRESS": 2}`). Zero when the line has no
/// count - the exit code is the authority, this is only what the gate reports.
#[must_use]
pub fn parse_findings(summary: &str) -> usize {
    let Some(idx) = summary.find(" finding(s)") else {
        return 0;
    };
    summary[..idx]
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// `CorpusforgeScan`: the secret/PII gate over the named paths (default the checkout root).
#[derive(Debug, Clone, Default)]
pub struct ScanDriver {
    paths: Vec<String>,
    program: Option<String>,
}

impl ScanDriver {
    #[must_use]
    pub fn new(paths: Vec<String>, program: Option<String>) -> Self {
        Self { paths, program }
    }
}

#[async_trait]
impl Driver for ScanDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::SecretScan
    }

    #[instrument(skip(self, _runner, subject), fields(paths = self.paths.len()))]
    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let program = program(self.program.as_deref());
        let paths = if self.paths.is_empty() {
            vec![".".to_owned()]
        } else {
            self.paths.clone()
        };
        let mut lines = Vec::new();
        // The exit code is the authority (corpusforge: 0 clean, 2 findings, else an error); the
        // summary count is corroboration only, so an exit 2 with a "0 finding(s)" summary still
        // fails, and an exit 0 whose summary reports findings is a contradiction and fails too.
        let mut findings = 0usize;
        let mut problems: Vec<String> = Vec::new();
        for path in &paths {
            let args = vec![
                "scan".to_owned(),
                path.clone(),
                "--quiet".to_owned(),
                "--max-bytes".to_owned(),
                MAX_BYTES.to_string(),
            ];
            match run_captured(&program, &args, workdir, &[], SCAN_TIMEOUT).await {
                Err(e) => {
                    return Ok(failed(
                        subject,
                        EvidenceKind::SecretScan,
                        "corpusforge scan",
                        e,
                        started,
                    ));
                }
                Ok(out) => {
                    let summary = out.message();
                    let n = parse_findings(&summary);
                    match out.code {
                        Some(0) => {
                            if n > 0 {
                                problems
                                    .push(format!("{path}: exit 0 but the summary reports {n} finding(s)"));
                            }
                            findings += n;
                        }
                        Some(2) => {
                            // Findings, whatever the summary parses to.
                            findings += n.max(1);
                            problems.push(format!("{path}: exit 2 (findings)"));
                        }
                        code => {
                            return Ok(failed(
                                subject,
                                EvidenceKind::SecretScan,
                                "corpusforge scan",
                                format!("`{program} scan {path}` exited with {code:?}: {summary}"),
                                started,
                            ));
                        }
                    }
                    lines.push(format!("{path}: {summary}"));
                }
            }
        }
        let summary = format!(
            "corpusforge scan: {} path(s), {findings} finding(s)\n{}\n{}",
            paths.len(),
            lines.join("\n"),
            problems.join("\n")
        );
        if findings > 0 || !problems.is_empty() {
            Ok(failed(
                subject,
                EvidenceKind::SecretScan,
                "corpusforge scan",
                summary,
                started,
            ))
        } else {
            Ok(gate_evidence(
                subject,
                EvidenceKind::SecretScan,
                "corpusforge scan",
                EvidenceStatus::Passed,
                summary,
                started,
            ))
        }
    }
}

/// `CorpusforgeAibom`: generate the AI bill of materials and require a JSON object.
#[derive(Debug, Clone, Default)]
pub struct AibomDriver {
    program: Option<String>,
}

impl AibomDriver {
    #[must_use]
    pub fn new(program: Option<String>) -> Self {
        Self { program }
    }
}

#[async_trait]
impl Driver for AibomDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Sbom
    }

    #[instrument(skip(self, _runner, subject))]
    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let program = program(self.program.as_deref());
        let out: PathBuf = scratch_dir(workdir).join("corpusforge-aibom.json");
        if let Some(parent) = out.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return Ok(failed(
                    subject,
                    EvidenceKind::Sbom,
                    "corpusforge aibom",
                    format!("cannot create {}: {e}", parent.display()),
                    started,
                ));
            }
        }
        let args = vec!["aibom".to_owned(), "-o".to_owned(), out.display().to_string()];
        match run_captured(&program, &args, workdir, &[], AIBOM_TIMEOUT).await {
            Err(e) => Ok(failed(
                subject,
                EvidenceKind::Sbom,
                "corpusforge aibom",
                e,
                started,
            )),
            Ok(p) if !p.success() => Ok(failed(
                subject,
                EvidenceKind::Sbom,
                "corpusforge aibom",
                format!("`{program} aibom` exited with {:?}: {}", p.code, p.message()),
                started,
            )),
            Ok(_) => match std::fs::read(&out) {
                Err(e) => Ok(failed(
                    subject,
                    EvidenceKind::Sbom,
                    "corpusforge aibom",
                    format!("cannot read {}: {e}", out.display()),
                    started,
                )),
                Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(serde_json::Value::Object(map)) => Ok(gate_evidence(
                        subject,
                        EvidenceKind::Sbom,
                        "corpusforge aibom",
                        EvidenceStatus::Passed,
                        format!(
                            "corpusforge aibom: {} bytes, {} top-level key(s): {}",
                            bytes.len(),
                            map.len(),
                            map.keys().cloned().collect::<Vec<_>>().join(", ")
                        ),
                        started,
                    )),
                    Ok(_) => Ok(failed(
                        subject,
                        EvidenceKind::Sbom,
                        "corpusforge aibom",
                        "the AIBOM is not a JSON object".to_owned(),
                        started,
                    )),
                    Err(e) => Ok(failed(
                        subject,
                        EvidenceKind::Sbom,
                        "corpusforge aibom",
                        format!("the AIBOM is not valid JSON: {e}"),
                        started,
                    )),
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::gates::testkit;

    fn subject() -> EvaluationSubject {
        use caretaker_domain::{
            digest::Digest,
            identifier::{GitSha, PatchId, RepositoryId},
        };
        EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("4fe2b0c"),
            base_sha: GitSha::new("3c5e8ca"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("policy"),
            profile_digest: Digest::sha256_hex("profile"),
            environment: None,
        }
    }

    fn executable(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A fake corpusforge: `scan` prints a summary and exits with `$1`; `aibom` writes the body.
    fn fake(dir: &Path, scan_exit: i32, aibom_body: &str) -> String {
        let p = dir.join("corpusforge");
        executable(
            &p,
            &format!(
                "#!/bin/sh\ncase \"$1\" in\n  scan) echo 'corpusforge scan: 1 file(s), 0 finding(s) {{}}' >&2; exit {scan_exit};;\n  aibom) shift; while [ \"$1\" != \"-o\" ] && [ $# -gt 0 ]; do shift; done; shift; printf '%s' '{aibom_body}' > \"$1\"; exit 0;;\n  *) exit 9;;\nesac\n"
            ),
        );
        p.display().to_string()
    }

    async fn run(driver: &dyn Driver, dir: &Path) -> Evidence {
        let runner = CargoRunner::new(Default::default());
        driver.execute(&subject(), &runner, dir).await.unwrap()
    }

    #[tokio::test]
    async fn a_clean_scan_passes_and_reports_its_count() {
        let dir = testkit::scratch();
        let program = fake(dir.path(), 0, "{}");
        let ev = run(&ScanDriver::new(vec![], Some(program)), dir.path()).await;
        assert_eq!(ev.kind, EvidenceKind::SecretScan);
        assert_eq!(ev.status, EvidenceStatus::Passed);
        assert!(ev.summary.contains("0 finding(s)"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn exit_2_is_authoritative_even_when_the_summary_says_zero() {
        let dir = testkit::scratch();
        let p = dir.path().join("corpusforge");
        executable(
            &p,
            "#!/bin/sh\necho 'corpusforge scan: 1 file(s), 0 finding(s) {}' >&2\nexit 2\n",
        );
        let ev = run(
            &ScanDriver::new(vec![], Some(p.display().to_string())),
            dir.path(),
        )
        .await;
        assert_eq!(
            ev.status,
            EvidenceStatus::Failed,
            "a non-zero exit must fail regardless of the parsed count: {}",
            ev.summary
        );
        assert!(ev.summary.contains("exit 2"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn findings_fail_the_gate() {
        let dir = testkit::scratch();
        let p = dir.path().join("corpusforge");
        executable(
            &p,
            "#!/bin/sh\necho 'corpusforge scan: 1 file(s), 3 finding(s) {\"SECRET\": 3}' >&2\nexit 2\n",
        );
        let ev = run(
            &ScanDriver::new(vec![], Some(p.display().to_string())),
            dir.path(),
        )
        .await;
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert_eq!(parse_findings(&ev.summary), 3, "{}", ev.summary);
    }

    #[tokio::test]
    async fn a_missing_program_is_a_failure_not_a_skip() {
        let dir = testkit::scratch();
        let ev = run(
            &ScanDriver::new(vec![], Some(dir.path().join("absent").display().to_string())),
            dir.path(),
        )
        .await;
        assert_eq!(ev.status, EvidenceStatus::Failed);
    }

    #[tokio::test]
    async fn a_tool_error_other_than_findings_is_a_failure() {
        let dir = testkit::scratch();
        let program = fake(dir.path(), 5, "{}");
        let ev = run(&ScanDriver::new(vec![], Some(program)), dir.path()).await;
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert!(ev.summary.contains("exited with Some(5)"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn aibom_must_be_a_json_object() {
        let dir = testkit::scratch();
        let program = fake(dir.path(), 0, "{\"components\": []}");
        let ev = run(&AibomDriver::new(Some(program)), dir.path()).await;
        assert_eq!(ev.kind, EvidenceKind::Sbom);
        assert_eq!(ev.status, EvidenceStatus::Passed);
        assert!(ev.summary.contains("components"), "{}", ev.summary);

        let dir2 = testkit::scratch();
        let program = fake(dir2.path(), 0, "[1,2]");
        let ev = run(&AibomDriver::new(Some(program)), dir2.path()).await;
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert!(ev.summary.contains("not a JSON object"), "{}", ev.summary);
    }
}
