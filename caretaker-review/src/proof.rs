//! Proof-specialist contract for reviewed Rust changes.
//!
//! This module validates agent-proposed proof plans and evaluates pinned
//! tool receipts. It does not execute repository code; the caller must run
//! Charon/Aeneas/Lean/Z3 through a sandboxed executor.

use caretaker_domain::{GitSha, ReviewPath};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::instrument;

const MAX_Z3_OUTPUT_BYTES: usize = 64 * 1024;
const Z3_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Debug, Error)]
pub enum ProofExecutionError {
    #[error("required proof executable is unavailable: {0}")]
    Unavailable(String),
    #[error("proof source is unavailable or outside the reviewed workspace")]
    InvalidSource,
    #[error("proof execution exceeded {0:?}")]
    Timeout(Duration),
    #[error("proof tool output exceeded {MAX_Z3_OUTPUT_BYTES} bytes")]
    OutputTooLarge,
    #[error("proof sandbox could not start: {0}")]
    Sandbox(std::io::Error),
    #[error("proof tool failed with status {0}")]
    Failed(String),
    #[error("Z3 output did not contain exactly one satisfiability result")]
    InvalidZ3Output,
    #[error("reading proof source: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
struct Z3Toolchain {
    z3: PathBuf,
    bubblewrap: PathBuf,
    prlimit: PathBuf,
}

impl Z3Toolchain {
    fn from_env() -> Result<Self, ProofExecutionError> {
        let required = |key: &str| {
            std::env::var_os(key)
                .map(PathBuf::from)
                .ok_or_else(|| ProofExecutionError::Unavailable(format!("{key} is not configured")))
        };
        let canonical_file = |key: &str| {
            let path = required(key)?;
            let path = path
                .canonicalize()
                .map_err(|error| ProofExecutionError::Unavailable(format!("{key}: {error}")))?;
            if !path.is_file() {
                return Err(ProofExecutionError::Unavailable(format!("{key} is not a file")));
            }
            Ok(path)
        };
        Ok(Self {
            z3: canonical_file("CARETAKER_PROOF_Z3_EXECUTABLE")?,
            bubblewrap: canonical_file("CARETAKER_PROOF_SANDBOX_EXECUTABLE")?,
            prlimit: canonical_file("CARETAKER_PROOF_PRLIMIT_EXECUTABLE")?,
        })
    }

    fn wrap(&self, workspace: &Path, args: &[String]) -> Command {
        let mut command = Command::new(&self.bubblewrap);
        command
            .arg("--die-with-parent")
            .arg("--unshare-all")
            .arg("--ro-bind")
            .arg("/")
            .arg("/")
            .arg("--tmpfs")
            .arg("/home")
            .arg("--tmpfs")
            .arg("/root")
            .arg("--dev")
            .arg("/dev")
            .arg("--proc")
            .arg("/proc")
            .arg("--tmpfs")
            .arg("/tmp")
            .arg("--ro-bind")
            .arg(workspace)
            .arg("/workspace")
            .arg("--chdir")
            .arg("/workspace")
            .arg("--clearenv")
            .arg("--setenv")
            .arg("PATH")
            .arg("/usr/bin:/bin")
            .arg("--")
            .arg(&self.prlimit)
            .arg("--as=2147483648")
            .arg("--cpu=30")
            .arg("--nproc=32")
            .arg("--fsize=67108864")
            .arg("--")
            .arg(&self.z3)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }
}

/// Execute only an SMT-LIB diagnostic obligation. A SAT answer is a
/// counterexample candidate for that formula; it is not a Rust proof.
#[instrument(skip(plan, workspace), err)]
pub async fn execute_z3_diagnostic(
    plan: &ProofPlan,
    workspace: &Path,
) -> Result<(ProofAssessment, ProofStageReceipt), ProofExecutionError> {
    plan.validate()
        .map_err(|error| ProofExecutionError::Failed(error.to_string()))?;
    if plan.route != ProofRoute::Z3Diagnostic {
        return Err(ProofExecutionError::Failed("route is not Z3-only".to_owned()));
    }
    let toolchain = Z3Toolchain::from_env()?;
    let workspace = workspace
        .canonicalize()
        .map_err(|_| ProofExecutionError::InvalidSource)?;
    let stage = plan
        .stages
        .iter()
        .find(|stage| stage.tool == ProofTool::Z3)
        .ok_or_else(|| ProofExecutionError::Failed("validated Z3 stage is missing".to_owned()))?;
    let input = stage.input.as_ref().ok_or(ProofExecutionError::InvalidSource)?;
    let source = workspace.join(input.as_str());
    let metadata = std::fs::symlink_metadata(&source).map_err(|_| ProofExecutionError::InvalidSource)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 16 * 1024 * 1024 {
        return Err(ProofExecutionError::InvalidSource);
    }
    let source = source
        .canonicalize()
        .map_err(|_| ProofExecutionError::InvalidSource)?;
    if !source.starts_with(&workspace) {
        return Err(ProofExecutionError::InvalidSource);
    }
    let bytes = std::fs::read(&source)?;
    let artifact_digest = caretaker_domain::Digest(format!("sha256:{}", hex::encode(Sha256::digest(&bytes))));

    let version = run_z3_command(&toolchain, &workspace, &["-version".to_owned()]).await?;
    let version = String::from_utf8_lossy(&version)
        .trim()
        .chars()
        .take(256)
        .collect::<String>();
    if version.is_empty() {
        return Err(ProofExecutionError::InvalidZ3Output);
    }
    let smt_path = format!("/workspace/{}", input.as_str());
    let output = run_z3_command(
        &toolchain,
        &workspace,
        &["-T:30".to_owned(), "-smt2".to_owned(), smt_path],
    )
    .await?;
    let output = String::from_utf8_lossy(&output);
    let results: Vec<Z3Outcome> = output
        .lines()
        .filter_map(|line| match line.trim() {
            "sat" => Some(Z3Outcome::Sat),
            "unsat" => Some(Z3Outcome::Unsat),
            "unknown" => Some(Z3Outcome::Unknown),
            _ => None,
        })
        .collect();
    if results.len() != 1 {
        return Err(ProofExecutionError::InvalidZ3Output);
    }
    let z3_outcome = results[0];
    let receipt = ProofStageReceipt {
        tool: ProofTool::Z3,
        head_sha: plan.head_sha.clone(),
        artifact_path: input.clone(),
        tool_version: version,
        outcome: StageOutcome::Passed,
        input_digest: Some(artifact_digest.clone()),
        artifact_digest: Some(artifact_digest),
        z3_outcome: Some(z3_outcome),
    };
    let assessment = plan
        .assess(std::slice::from_ref(&receipt))
        .map_err(|error| ProofExecutionError::Failed(error.to_string()))?;
    Ok((assessment, receipt))
}

async fn run_z3_command(
    toolchain: &Z3Toolchain,
    workspace: &Path,
    args: &[String],
) -> Result<Vec<u8>, ProofExecutionError> {
    let mut command = toolchain.wrap(workspace, args);
    let mut child = command.spawn().map_err(ProofExecutionError::Sandbox)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ProofExecutionError::Failed("sandbox stdout pipe is unavailable".to_owned()))?;
    let output = tokio::spawn(async move {
        let mut bytes = Vec::new();
        stdout
            .take((MAX_Z3_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > MAX_Z3_OUTPUT_BYTES {
            return Err(ProofExecutionError::OutputTooLarge);
        }
        Ok::<_, ProofExecutionError>(bytes)
    });
    let status = match tokio::time::timeout(Z3_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => return Err(ProofExecutionError::Sandbox(error)),
        Err(_) => {
            let _ = child.kill().await;
            output.abort();
            return Err(ProofExecutionError::Timeout(Z3_TIMEOUT));
        }
    };
    let output = output
        .await
        .map_err(|error| ProofExecutionError::Failed(error.to_string()))??;
    if !status.success() {
        return Err(ProofExecutionError::Failed(
            status
                .code()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "terminated by signal".to_owned()),
        ));
    }
    Ok(output)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofObligation {
    pub id: String,
    pub target: ProofTarget,
    pub source: ReviewPath,
    /// Human-authored theorem file that states and proves the claim over the
    /// generated Aeneas model. It is required for Rust-function obligations.
    #[serde(default)]
    pub proof_file: Option<ReviewPath>,
    /// Fully qualified Lean theorem name checked for this obligation.
    #[serde(default)]
    pub proof_theorem: Option<String>,
    pub symbol: String,
    pub claim: String,
}

/// The semantic object a proof plan is allowed to make claims about.
/// Z3 verifies only an SMT formula; it is never treated as a Rust verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofTarget {
    RustFunction,
    SmtFormula,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofRoute {
    AeneasLean,
    Z3Diagnostic,
    AeneasLeanWithZ3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofTool {
    Charon,
    Aeneas,
    Lean,
    Z3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStage {
    pub tool: ProofTool,
    /// Repository-relative input/output paths. Aeneas and Lake outputs are
    /// directories; Charon/Z3 use file inputs. The executor resolves these
    /// inside its isolated workspace; agents never provide command strings.
    pub input: Option<ReviewPath>,
    pub output: Option<ReviewPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofPlan {
    pub head_sha: GitSha,
    pub route: ProofRoute,
    pub obligations: Vec<ProofObligation>,
    pub stages: Vec<ProofStage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    Passed,
    Failed,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Z3Outcome {
    Sat,
    Unsat,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStageReceipt {
    pub tool: ProofTool,
    pub head_sha: GitSha,
    /// Exact plan path whose content digest was observed by the executor.
    pub artifact_path: ReviewPath,
    pub tool_version: String,
    pub outcome: StageOutcome,
    /// Digest of the exact preceding-stage artifact consumed by Aeneas or
    /// Lean. This prevents a passing receipt from silently referring to a
    /// different translation than the one produced in this run.
    pub input_digest: Option<caretaker_domain::Digest>,
    pub artifact_digest: Option<caretaker_domain::Digest>,
    /// Present only for a Z3 stage. SAT is a counterexample candidate for
    /// the encoded formula; it does not by itself prove the Rust mapping.
    pub z3_outcome: Option<Z3Outcome>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofStatus {
    ProvenByLeanKernel,
    CounterexampleCandidate,
    ConflictingEvidence,
    Unproven,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofAssessment {
    pub status: ProofStatus,
    pub kernel_verified: bool,
    pub z3_outcome: Option<Z3Outcome>,
    pub head_sha: GitSha,
}

#[derive(Debug, Error)]
pub enum ProofPlanError {
    #[error("proof target SHA is invalid")]
    InvalidSha,
    #[error("proof plan has no obligations")]
    EmptyObligations,
    #[error("proof obligation {0:?} is incomplete or duplicated")]
    InvalidObligation(String),
    #[error("proof target types do not match the required tool route")]
    InvalidTargetRoute,
    #[error("proof stages do not match the fixed sequence required by {0:?}")]
    InvalidStageSequence(ProofRoute),
    #[error("receipt set contains a duplicate, unexpected, or wrong-SHA tool result")]
    InvalidReceipts,
}

impl ProofPlan {
    /// Validate untrusted specialist output against the fixed, non-shell tool
    /// pipeline. Charon → Aeneas → Lean is mandatory for a kernel-backed
    /// result; a Z3-only plan is diagnostic and cannot become `Proven`.
    #[instrument(skip(self), err)]
    pub fn validate(&self) -> Result<(), ProofPlanError> {
        self.head_sha
            .as_str()
            .parse::<GitSha>()
            .map_err(|_| ProofPlanError::InvalidSha)?;
        if self.obligations.is_empty() {
            return Err(ProofPlanError::EmptyObligations);
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut has_rust = false;
        let mut has_smt = false;
        for obligation in &self.obligations {
            if obligation.id.trim().is_empty()
                || obligation.symbol.trim().is_empty()
                || obligation.claim.trim().is_empty()
                || !ids.insert(obligation.id.as_str())
            {
                return Err(ProofPlanError::InvalidObligation(obligation.id.clone()));
            }
            let valid_source = match obligation.target {
                ProofTarget::RustFunction => {
                    has_rust = true;
                    obligation.source.as_str().ends_with(".rs")
                        && obligation.proof_file.as_ref().is_some_and(|path| {
                            path.as_str().starts_with(".caretaker/proofs/")
                                && path.as_str().ends_with(".lean")
                        })
                        && obligation.proof_theorem.as_deref().is_some_and(valid_lean_name)
                }
                ProofTarget::SmtFormula => {
                    has_smt = true;
                    obligation.source.as_str().ends_with(".smt2")
                        && obligation.proof_file.is_none()
                        && obligation.proof_theorem.is_none()
                }
            };
            if !valid_source {
                return Err(ProofPlanError::InvalidObligation(obligation.id.clone()));
            }
        }
        let route_matches_targets = match self.route {
            ProofRoute::AeneasLean => has_rust && !has_smt,
            ProofRoute::Z3Diagnostic => !has_rust && has_smt,
            ProofRoute::AeneasLeanWithZ3 => has_rust && has_smt,
        };
        if !route_matches_targets {
            return Err(ProofPlanError::InvalidTargetRoute);
        }
        let expected = expected_tools(self.route);
        let actual: Vec<_> = self.stages.iter().map(|stage| stage.tool).collect();
        if actual != expected {
            return Err(ProofPlanError::InvalidStageSequence(self.route));
        }
        for stage in &self.stages {
            let shape_is_valid = match stage.tool {
                ProofTool::Charon => {
                    stage.input.is_none()
                        && stage.output.as_ref().is_some_and(|path| {
                            path.as_str().starts_with(".caretaker/proofs/generated/")
                                && path.as_str().ends_with(".llbc")
                        })
                }
                ProofTool::Aeneas => {
                    stage
                        .input
                        .as_ref()
                        .is_some_and(|path| path.as_str().ends_with(".llbc"))
                        && stage.output.as_ref().is_some_and(|path| {
                            path.as_str().starts_with(".caretaker/proofs/generated/")
                                && !path.as_str().ends_with('/')
                                && !path.as_str().ends_with(".lean")
                        })
                }
                ProofTool::Lean => {
                    stage.input.as_ref().is_some_and(|path| {
                        path.as_str().starts_with(".caretaker/proofs/generated/")
                            && !path.as_str().ends_with(".lean")
                    }) && stage
                        .output
                        .as_ref()
                        .is_some_and(|path| path.as_str().starts_with(".caretaker/proofs/generated/"))
                }
                ProofTool::Z3 => {
                    stage
                        .input
                        .as_ref()
                        .is_some_and(|path| path.as_str().ends_with(".smt2"))
                        && stage.output.is_none()
                }
            };
            if !shape_is_valid {
                return Err(ProofPlanError::InvalidStageSequence(self.route));
            }
        }
        let stage_for = |tool| self.stages.iter().find(|stage| stage.tool == tool);
        let charon_output = stage_for(ProofTool::Charon).and_then(|stage| stage.output.as_ref());
        let aeneas = stage_for(ProofTool::Aeneas);
        let lean = stage_for(ProofTool::Lean);
        if let (Some(charon_output), Some(aeneas), Some(lean)) = (charon_output, aeneas, lean) {
            if aeneas.input.as_ref() != Some(charon_output) || lean.input.as_ref() != aeneas.output.as_ref() {
                return Err(ProofPlanError::InvalidStageSequence(self.route));
            }
        }
        if let Some(z3) = stage_for(ProofTool::Z3) {
            let input = z3.input.as_ref();
            if !self.obligations.iter().any(|obligation| {
                obligation.target == ProofTarget::SmtFormula && Some(&obligation.source) == input
            }) {
                return Err(ProofPlanError::InvalidTargetRoute);
            }
        }
        Ok(())
    }

    /// Evaluate receipts against this exact proof plan and head SHA.
    #[instrument(skip(self, receipts), err)]
    pub fn assess(&self, receipts: &[ProofStageReceipt]) -> Result<ProofAssessment, ProofPlanError> {
        self.validate()?;
        let expected = expected_tools(self.route);
        if receipts.len() != expected.len() {
            return Err(ProofPlanError::InvalidReceipts);
        }
        let mut by_tool = std::collections::BTreeMap::new();
        for (receipt, expected_tool) in receipts.iter().zip(&expected) {
            let stage = self
                .stages
                .iter()
                .find(|stage| stage.tool == *expected_tool)
                .ok_or(ProofPlanError::InvalidReceipts)?;
            let expected_artifact = stage.output.as_ref().or(stage.input.as_ref());
            if receipt.head_sha != self.head_sha
                || receipt.tool != *expected_tool
                || expected_artifact != Some(&receipt.artifact_path)
                || receipt.tool_version.trim().is_empty()
                || (receipt.outcome == StageOutcome::Passed && receipt.artifact_digest.is_none())
                || (receipt.tool == ProofTool::Z3
                    && ((receipt.outcome == StageOutcome::Passed) != receipt.z3_outcome.is_some()))
                || (receipt.tool != ProofTool::Z3 && receipt.z3_outcome.is_some())
                || by_tool.insert(receipt.tool, receipt).is_some()
            {
                return Err(ProofPlanError::InvalidReceipts);
            }
        }
        if expected.iter().any(|tool| !by_tool.contains_key(tool)) {
            return Err(ProofPlanError::InvalidReceipts);
        }
        for (tool, previous_tool) in [
            (ProofTool::Aeneas, ProofTool::Charon),
            (ProofTool::Lean, ProofTool::Aeneas),
        ] {
            let receipt = by_tool.get(&tool).ok_or(ProofPlanError::InvalidReceipts)?;
            if receipt.outcome == StageOutcome::Passed {
                let previous = by_tool
                    .get(&previous_tool)
                    .ok_or(ProofPlanError::InvalidReceipts)?;
                if previous.outcome != StageOutcome::Passed
                    || receipt.input_digest != previous.artifact_digest
                    || receipt.input_digest.is_none()
                {
                    return Err(ProofPlanError::InvalidReceipts);
                }
            }
        }
        let z3_outcome = by_tool
            .get(&ProofTool::Z3)
            .filter(|receipt| receipt.outcome == StageOutcome::Passed)
            .and_then(|receipt| receipt.z3_outcome);
        let kernel_verified = matches!(self.route, ProofRoute::AeneasLean | ProofRoute::AeneasLeanWithZ3)
            && [ProofTool::Charon, ProofTool::Aeneas, ProofTool::Lean]
                .iter()
                .all(|tool| {
                    by_tool
                        .get(tool)
                        .is_some_and(|receipt| receipt.outcome == StageOutcome::Passed)
                });
        let status = if kernel_verified && z3_outcome == Some(Z3Outcome::Sat) {
            ProofStatus::ConflictingEvidence
        } else if kernel_verified {
            ProofStatus::ProvenByLeanKernel
        } else if z3_outcome == Some(Z3Outcome::Sat) {
            ProofStatus::CounterexampleCandidate
        } else {
            ProofStatus::Unproven
        };
        Ok(ProofAssessment {
            status,
            kernel_verified,
            z3_outcome,
            head_sha: self.head_sha.clone(),
        })
    }
}

fn valid_lean_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|segment| {
            let mut chars = segment.chars();
            chars
                .next()
                .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
                && chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
        })
}

fn expected_tools(route: ProofRoute) -> Vec<ProofTool> {
    match route {
        ProofRoute::AeneasLean => vec![ProofTool::Charon, ProofTool::Aeneas, ProofTool::Lean],
        ProofRoute::Z3Diagnostic => vec![ProofTool::Z3],
        ProofRoute::AeneasLeanWithZ3 => {
            vec![
                ProofTool::Charon,
                ProofTool::Aeneas,
                ProofTool::Lean,
                ProofTool::Z3,
            ]
        }
    }
}
