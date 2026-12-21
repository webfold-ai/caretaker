//! Mechanical gates that cannot be waived by prose.
//!
//! Three failures kept recurring: work built on an outdated base, two copies of one git crate in a
//! dependency graph because pins disagree, and a dependency bump that broke tests being shipped
//! (or handed back as a question) instead of fixed. Each gets a driver here:
//!
//! | Command | Fails when |
//! |---|---|
//! | [`ProfileCommand::Pins`](crate::ProfileCommand::Pins) | a git pin is stale, a remote is unreachable, or `Cargo.lock` holds two commits of one git source |
//! | [`ProfileCommand::BaseFresh`](crate::ProfileCommand::BaseFresh) | the base branch's tip is not an ancestor of `HEAD` (or it cannot be fetched) |
//! | [`ProfileCommand::NoRegression`](crate::ProfileCommand::NoRegression) | a test that passed at the base fails, is ignored or disappears at `HEAD`, or `HEAD` does not compile |
//! | `ReleaseConfig`, `DocClaim`, `InstalledBinary` | opt-in release gates, see [`release`] |
//! | `PublishTarball` | a package tarball built for publish differs from its manifest (extra or missing member, hash, version, licence file) or holds an unsafe member, see [`tarball`] |
//! | `ResearchClaims` | an opt-in gate: a published claim row lacks the fields WF-RD-001 requires, see [`research`] |
//! | `CorpusforgeScan`, `CorpusforgeAibom` | corpusforge finds a secret/PII, or its AIBOM is not a JSON object, see [`corpusforge`] |
//! | `CisBench` | a CIS-style control table is not read-only, or a control fails / cannot be evaluated (a skip is never a pass), see [`cis`] |
//! | `DependencyAdvisories` | an advisory is cleared only by a trusted VEX statement for the exact product, see [`advisory`] |
//!
//! Every gate that cannot establish its answer (no `origin`, no network, a timeout, a git error)
//! yields [`EvidenceStatus::Failed`], never a pass and never an error the caller might ignore.
//! The `caretaker-gates` validators ([`gate_set`]) add `ReviewLoop`, `SecurityFindings`,
//! `CoverageLedger` and `BuildBox`, each fed by an input file under `.caretaker/` (or a path in the profile).
//!
//! There is no waiver flag, no allow-list and no `--skip`: that is the point.

pub mod advisory;
pub mod base_fresh;
pub mod cis;
pub mod corpusforge;
pub mod gate_set;
pub mod pins_gate;
pub mod regression;
pub mod release;
pub mod research;
pub mod tarball;
#[cfg(test)]
pub(crate) mod testkit;

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::process::Command;

use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Conclusion, Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity},
    identifier::EvidenceId,
    ProfileId,
};

/// How long any single `git` call may take (a fetch is the slow one).
pub(crate) const GIT_TIMEOUT: Duration = Duration::from_secs(120);

/// What a finished child process left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcOutput {
    /// `None` when the process was killed by a signal.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl ProcOutput {
    pub(crate) fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// stderr when there is any, else stdout: the part worth showing a person.
    pub(crate) fn message(&self) -> String {
        let text = if self.stderr.trim().is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        text.trim().to_owned()
    }
}

fn base_command(program: &str, args: &[String], dir: &Path, env: &[(String, String)]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        // A gate must never block on a credential prompt, and a `GIT_DIR` inherited from a hook
        // would point git at some other repository than `dir`.
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd
}

/// Run `program args…` in `dir`, capturing stdout and stderr separately.
///
/// # Errors
/// A human-readable reason when the process cannot be started or exceeds `timeout`.
pub(crate) async fn run_captured(
    program: &str,
    args: &[String],
    dir: &Path,
    env: &[(String, String)],
    timeout: Duration,
) -> Result<ProcOutput, String> {
    let mut cmd = base_command(program, args, dir, env);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let shown = format!("{program} {}", args.join(" "));
    match tokio::time::timeout(timeout, cmd.output()).await {
        Err(_) => Err(format!("`{shown}` did not finish within {}s", timeout.as_secs())),
        Ok(Err(e)) => Err(format!("cannot run `{shown}` in {}: {e}", dir.display())),
        Ok(Ok(out)) => Ok(ProcOutput {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }),
    }
}

/// Run `program args…` in `dir` with stdout and stderr written to ONE file, so the text keeps the
/// order cargo and the test binaries produced it in (the `Running …` lines are on stderr, the
/// `test … ok` lines on stdout, and the second is meaningless without the first). Returns the exit
/// code and that text.
///
/// # Errors
/// A human-readable reason when the log cannot be created, the process cannot be started or it
/// exceeds `timeout`.
pub(crate) async fn run_merged(
    program: &str,
    args: &[String],
    dir: &Path,
    env: &[(String, String)],
    timeout: Duration,
    log: &Path,
) -> Result<(Option<i32>, String), String> {
    if let Some(parent) = log.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let file = std::fs::File::create(log).map_err(|e| format!("cannot create {}: {e}", log.display()))?;
    let twin = file
        .try_clone()
        .map_err(|e| format!("cannot duplicate {}: {e}", log.display()))?;
    let mut cmd = base_command(program, args, dir, env);
    cmd.stdout(Stdio::from(file)).stderr(Stdio::from(twin));
    let shown = format!("{program} {}", args.join(" "));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot run `{shown}` in {}: {e}", dir.display()))?;
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Err(_) => {
            let _ = child.kill().await;
            return Err(format!("`{shown}` did not finish within {}s", timeout.as_secs()));
        }
        Ok(Err(e)) => return Err(format!("`{shown}` could not be waited on: {e}")),
        Ok(Ok(status)) => status,
    };
    let bytes = std::fs::read(log).map_err(|e| format!("cannot read {}: {e}", log.display()))?;
    Ok((status.code(), String::from_utf8_lossy(&bytes).into_owned()))
}

/// `git <args>` in `dir`.
pub(crate) async fn git(dir: &Path, args: &[&str]) -> Result<ProcOutput, String> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    run_captured("git", &args, dir, &[], GIT_TIMEOUT).await
}

/// `git <args>`, which must exit 0; stdout trimmed.
pub(crate) async fn git_ok(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = git(dir, args).await?;
    if out.success() {
        Ok(out.stdout.trim().to_owned())
    } else {
        Err(format!("`git {}` failed: {}", args.join(" "), out.message()))
    }
}

/// An evidence row for a gate. `Passed` carries `Success`; anything else carries `Failure`.
pub(crate) fn gate_evidence(
    subject: &EvaluationSubject,
    kind: EvidenceKind,
    producer: &str,
    status: EvidenceStatus,
    summary: String,
    started_at: DateTime<Utc>,
) -> Evidence {
    Evidence {
        id: EvidenceId::generate(),
        subject: subject.clone(),
        producer: ProducerIdentity {
            name: producer.to_owned(),
            version: None,
            config_digest: None,
        },
        profile_id: ProfileId::new("caretaker-default".to_owned()),
        kind,
        status,
        conclusion: Some(if status == EvidenceStatus::Passed {
            Conclusion::Success
        } else {
            Conclusion::Failure
        }),
        started_at,
        completed_at: Some(Utc::now()),
        artifacts: Vec::new(),
        summary,
        details_url: None,
        attestation: None,
        labels: Default::default(),
    }
}

/// A failing evidence row: the gate ran, and it could not be satisfied.
pub(crate) fn failed(
    subject: &EvaluationSubject,
    kind: EvidenceKind,
    producer: &str,
    summary: String,
    started_at: DateTime<Utc>,
) -> Evidence {
    gate_evidence(
        subject,
        kind,
        producer,
        EvidenceStatus::Failed,
        summary,
        started_at,
    )
}

/// `.caretaker/` under `workdir`: the gates' scratch space (never `/tmp`).
pub(crate) fn scratch_dir(workdir: &Path) -> std::path::PathBuf {
    workdir.join(".caretaker")
}
