//! The CIS-style benchmark runner: one read-only executor over control tables.
//!
//! kube-bench, linux-bench and docker-bench are the same program - a YAML control table plus a
//! runner that executes each control's audit command, extracts a named value and compares it.
//! This module writes that runner once. The control tables are data under
//! `caretaker-verification/controls/`, derived from the upstream checks at the commits recorded in
//! each table and in the repository `NOTICE`; the CIS benchmark prose is not carried, only the
//! control ids and the check logic re-expressed as read-only predicates.
//!
//! # Safety is structural, not a promise
//!
//! The upstream audit commands are arbitrary shell. This runner has no shell: an audit is a
//! pipeline of argv stages, tokenised here, and every stage is screened before anything runs.
//!
//! - The program must be a bare name on `PATH` (never a path) from [`READ_ONLY_PROGRAMS`].
//! - Shell metacharacters (`; & > < $ \` ( ) { }`) are refused, so there is no redirect, no
//!   command substitution and no second command.
//! - Write forms are refused by subcommand: `docker` may only `inspect`, `info`, `ps` or
//!   `version`; `sysctl` may not write or load; `find` may not `-delete`/`-exec`; `sort` may not
//!   `-o`.
//! - Absolute-path arguments are rewritten under the host root (the fixture host in tests, `/`
//!   on a real host) and a path that escapes that root is refused.
//!
//! A control that cannot be evaluated - the program is not installed, the docker socket is
//! absent, there is no Kubernetes cluster, the audit timed out - is `Skipped` with the reason
//! recorded. It is never a pass: [`EvidenceStatus::counts_as_passed`] already enforces that.
//!
//! # Table shape
//!
//! The kube-bench schema, kept as data:
//!
//! ```yaml
//! controls: { version, id, text, type }
//! groups:
//!   - id, text, checks:
//!       - id, text, audit
//!         tests: { test_items: [ { flag|path|env, set, compare: { op, value } } ], bin_op: and|or }
//!         remediation, scored, type: manual|skip, severity, upstream: { repo, commit, control }
//! ```
//!
//! One row out per control, as the existing [`Evidence`] record.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;
use tracing::instrument;

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    digest::Digest,
    evaluation::EvaluationSubject,
    evidence::{ArtifactRef, Conclusion, Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity},
    identifier::EvidenceId,
    ProfileId,
};

use crate::{Driver, VerificationError, VerificationResult};

/// How long one audit stage may take before the control is skipped as unevaluable.
const STAGE_TIMEOUT: Duration = Duration::from_secs(30);

/// The only programs an audit stage may run. Every one is a read, and each has its argument
/// shapes checked in [`screen_stage`]. This is deliberately the set the shipped tables use - a
/// program nobody uses is a surface nobody needs.
pub const READ_ONLY_PROGRAMS: &[&str] = &["cat", "docker", "getent", "grep", "stat"];

/// The docker subcommands that only read. `ps` is not here: no shipped control uses it.
pub const READ_ONLY_DOCKER_SUBCOMMANDS: &[&str] = &["info", "inspect", "version"];

/// A benchmark family. `Kubernetes` is data only: there is no cluster to execute against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CisTarget {
    Linux,
    Docker,
    Kubernetes,
}

impl CisTarget {
    /// The name used in labels and the default controls path.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Docker => "docker",
            Self::Kubernetes => "k8s",
        }
    }
}

/// Where a control table came from. Attribution travels with the data row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamRef {
    pub repo: String,
    pub commit: String,
    pub control: String,
}

/// The table header.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlsMeta {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub id: String,
    #[serde(default, alias = "description")]
    pub text: String,
    #[serde(default, rename = "type")]
    pub kind: String,
}

/// One vendored control table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlsFile {
    #[serde(default)]
    pub controls: ControlsMeta,
    #[serde(default)]
    pub groups: Vec<Group>,
}

/// A CIS group (a numbered section of the benchmark).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    #[serde(default)]
    pub id: String,
    #[serde(default, alias = "description")]
    pub text: String,
    #[serde(default)]
    pub checks: Vec<Check>,
}

/// One control: an audit command, the expected value(s), and how it is scored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    #[serde(default)]
    pub id: String,
    #[serde(default, alias = "description")]
    pub text: String,
    #[serde(default)]
    pub audit: Option<String>,
    #[serde(default)]
    pub tests: Option<Tests>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub scored: Option<bool>,
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub upstream: Option<UpstreamRef>,
    /// Nested checks in the upstream schema are a grouping device, not a control of their own.
    #[serde(default, skip_serializing)]
    pub checks: Vec<Check>,
}

/// The expected values for a control.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tests {
    #[serde(default)]
    pub test_items: Vec<TestItem>,
    #[serde(default)]
    pub bin_op: Option<BinOp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BinOp {
    And,
    Or,
}

/// One extracted value and the comparison it must satisfy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestItem {
    #[serde(default)]
    pub flag: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub set: Option<bool>,
    #[serde(default)]
    pub compare: Option<Compare>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compare {
    pub op: CompareOp,
    pub value: String,
}

/// The six comparison operators of the upstream engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompareOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
    Has,
    Bitmask,
}

/// The host a table runs against: a filesystem root and the docker socket under it.
///
/// `root` is `/` on a real host and a fixture tree in tests. Every absolute path an audit names is
/// resolved under it, so the same table and the same runner serve both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CisHost {
    pub root: PathBuf,
    pub docker_socket: PathBuf,
}

impl Default for CisHost {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            docker_socket: PathBuf::from("/var/run/docker.sock"),
        }
    }
}

impl CisHost {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, docker_socket: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            docker_socket: docker_socket.into(),
        }
    }
}

/// The inventory file: where the host's root and docker socket are.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CisInventory {
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub docker_socket: Option<String>,
}

impl CisInventory {
    /// The host view, with relative paths resolved against `workdir`.
    #[must_use]
    pub fn resolve(&self, workdir: &Path) -> CisHost {
        let resolve = |raw: Option<&str>, default: &str| match raw {
            Some(value) => {
                let path = Path::new(value);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    workdir.join(path)
                }
            }
            None => PathBuf::from(default),
        };
        CisHost {
            root: resolve(self.root.as_deref(), "/"),
            docker_socket: resolve(self.docker_socket.as_deref(), "/var/run/docker.sock"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CisError {
    #[error("control {control}: {reason}")]
    Refused { control: String, reason: String },
    #[error("controls file: {reason}")]
    Parse { reason: String },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl From<serde_norway::Error> for CisError {
    fn from(e: serde_norway::Error) -> Self {
        Self::Parse {
            reason: e.to_string(),
        }
    }
}

/// Parse one control table.
///
/// # Errors
/// The YAML is malformed or does not match the table schema.
pub fn parse_controls(yaml: &str) -> Result<ControlsFile, CisError> {
    Ok(serde_norway::from_str(yaml)?)
}

/// Read one control table.
///
/// # Errors
/// The file cannot be read, or does not parse.
pub fn load_controls(path: &Path) -> Result<ControlsFile, CisError> {
    let text = std::fs::read_to_string(path)?;
    parse_controls(&text)
}

/// The embedded tables, so the gate works from an installed binary with no data directory.
pub const LINUX_CONTROLS: &str = include_str!("../../controls/cis-linux/definitions.yaml");
pub const DOCKER_CONTROLS: &str = include_str!("../../controls/cis-docker/definitions.yaml");
pub const K8S_CONTROLS: &str = include_str!("../../controls/cis-k8s/definitions.yaml");

/// The built-in table for a target.
///
/// # Errors
/// An embedded table no longer parses (a build-time defect).
pub fn builtin_controls(target: CisTarget) -> Result<ControlsFile, CisError> {
    let yaml = match target {
        CisTarget::Linux => LINUX_CONTROLS,
        CisTarget::Docker => DOCKER_CONTROLS,
        CisTarget::Kubernetes => K8S_CONTROLS,
    };
    parse_controls(yaml)
}

/// A parsed audit pipeline: argv stages joined by `|`, never a shell.
pub type Pipeline = Vec<Vec<String>>;

/// Screen every audit in the table before any of them runs.
///
/// # Errors
/// A control names a program, subcommand, shell metacharacter or path form the runner refuses.
/// The error always names the control id.
pub fn screen_controls(controls: &ControlsFile) -> Result<(), CisError> {
    for check in controls.checks() {
        if let Some(audit) = check.audit.as_deref().filter(|a| !a.trim().is_empty()) {
            screen_audit(&check.id, audit)?;
        }
        if let Some(tests) = &check.tests {
            for item in &tests.test_items {
                if let Some(pattern) = &item.path {
                    regex::RegexBuilder::new(pattern)
                        .multi_line(true)
                        .build()
                        .map_err(|e| CisError::Refused {
                            control: check.id.clone(),
                            reason: format!("invalid extraction regex {pattern:?}: {e}"),
                        })?;
                }
            }
        }
    }
    Ok(())
}

/// Screen one audit command and return its pipeline.
///
/// # Errors
/// [`CisError::Refused`] naming `control_id`, when the command is not a read-only pipeline of
/// allow-listed programs.
pub fn screen_audit(control_id: &str, audit: &str) -> Result<Pipeline, CisError> {
    let refused = |reason: String| CisError::Refused {
        control: control_id.to_owned(),
        reason,
    };
    let pipeline = split_pipeline(audit).map_err(refused)?;
    for stage in &pipeline {
        let program = stage.first().ok_or_else(|| refused("empty stage".to_owned()))?;
        if program.contains('/') {
            return Err(refused(format!(
                "program {program:?} is a path; only a bare name on PATH is allowed"
            )));
        }
        if !READ_ONLY_PROGRAMS.contains(&program.as_str()) {
            return Err(refused(format!(
                "program {program:?} is not read-only; allowed: {}",
                READ_ONLY_PROGRAMS.join(", ")
            )));
        }
        screen_stage(program, &stage[1..]).map_err(refused)?;
    }
    Ok(pipeline)
}

fn screen_stage(program: &str, args: &[String]) -> Result<(), String> {
    match program {
        "cat" => screen_cat(args),
        "grep" => screen_grep(args),
        "stat" => screen_stat(args),
        "getent" => screen_getent(args),
        "docker" => screen_docker(args),
        other => Err(format!("program {other:?} has no argument-shape screen")),
    }
}

/// `cat`: path operands only, no flags.
fn screen_cat(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("cat with no path".to_owned());
    }
    for a in args {
        if a.starts_with('-') {
            return Err(format!("`cat {a}` is a flag; cat takes paths only"));
        }
    }
    Ok(())
}

/// `grep`: a small flag set, one pattern (positional or `-e`), then file operands.
fn screen_grep(args: &[String]) -> Result<(), String> {
    const FLAGS: &[&str] = &["-E", "-F", "-i", "-q", "-v", "-c", "-n", "-s"];
    let mut have_pattern = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-e" {
            if args.get(i + 1).is_none() {
                return Err("grep -e with no pattern".to_owned());
            }
            have_pattern = true;
            i += 2;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            if !FLAGS.contains(&a.as_str()) {
                return Err(format!(
                    "`grep {a}` is not allowed; allowed flags: {}",
                    FLAGS.join(", ")
                ));
            }
            i += 1;
            continue;
        }
        if !have_pattern {
            have_pattern = true;
        }
        i += 1;
    }
    if !have_pattern {
        return Err("grep with no pattern".to_owned());
    }
    Ok(())
}

/// `stat`: `-c FORMAT` (or `--format=FORMAT`), `-L`, then path operands.
fn screen_stat(args: &[String]) -> Result<(), String> {
    let mut i = 0;
    let mut paths = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "-c" || a == "--format" || a == "--printf" {
            if args.get(i + 1).is_none() {
                return Err(format!("stat {a} with no format"));
            }
            i += 2;
            continue;
        }
        if a == "-L" || a.starts_with("--format=") || a.starts_with("--printf=") {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return Err(format!(
                "`stat {a}` is not allowed; use -c FORMAT, -L or --format=FORMAT"
            ));
        }
        paths += 1;
        i += 1;
    }
    if paths == 0 {
        return Err("stat with no path".to_owned());
    }
    Ok(())
}

/// `getent`: a NSS database name, then optional keys - nothing that could be a path or a flag.
fn screen_getent(args: &[String]) -> Result<(), String> {
    const DATABASES: &[&str] = &[
        "group",
        "hosts",
        "networks",
        "passwd",
        "protocols",
        "services",
        "shadow",
    ];
    let Some(database) = args.first() else {
        return Err("getent with no database".to_owned());
    };
    if !DATABASES.contains(&database.as_str()) {
        return Err(format!(
            "`getent {database}` is not an allowed database; allowed: {}",
            DATABASES.join(", ")
        ));
    }
    for a in &args[1..] {
        if a.starts_with('-') || a.contains('/') {
            return Err(format!("`getent {a}` is not a plain key"));
        }
    }
    Ok(())
}

/// `docker`: no global flags (so no `-H` to another host), and a read-only subcommand with
/// named flags only.
fn screen_docker(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first() else {
        return Err("docker without a subcommand".to_owned());
    };
    if sub.starts_with('-') {
        return Err(format!(
            "`docker {sub}` is a global flag; none are allowed (the inventory owns the socket)"
        ));
    }
    if !READ_ONLY_DOCKER_SUBCOMMANDS.contains(&sub.as_str()) {
        return Err(format!(
            "`docker {sub}` is not read-only; allowed: {}",
            READ_ONLY_DOCKER_SUBCOMMANDS.join(", ")
        ));
    }
    let rest = &args[1..];
    match sub.as_str() {
        "info" | "version" => {
            if !rest.is_empty() {
                return Err(format!("`docker {sub}` takes no arguments here"));
            }
        }
        "inspect" => {
            const FLAGS: &[&str] = &["-f", "--format", "-s", "--size", "--type"];
            const TYPES: &[&str] = &["container", "image", "network", "node", "service", "volume"];
            let mut operands = 0usize;
            let mut i = 0;
            while i < rest.len() {
                let a = &rest[i];
                if a == "-f" || a == "--format" || a == "--type" {
                    let Some(value) = rest.get(i + 1) else {
                        return Err(format!("docker inspect {a} with no value"));
                    };
                    if a == "--type" && !TYPES.contains(&value.as_str()) {
                        return Err(format!(
                            "docker inspect --type {value:?} is not one of {}",
                            TYPES.join(", ")
                        ));
                    }
                    i += 2;
                    continue;
                }
                if a == "-s" || a == "--size" {
                    i += 1;
                    continue;
                }
                if a.starts_with('-') {
                    return Err(format!(
                        "`docker inspect {a}` is not allowed; allowed flags: {}",
                        FLAGS.join(", ")
                    ));
                }
                operands += 1;
                i += 1;
            }
            if operands == 0 {
                return Err("docker inspect with no target".to_owned());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Split an audit string into stages of argv tokens. No shell: quotes group, `|` separates,
/// everything else is literal. Shell metacharacters are refused.
fn split_pipeline(audit: &str) -> Result<Pipeline, String> {
    let mut stages: Pipeline = Vec::new();
    let mut stage: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = audit.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        token.push(next);
                    }
                } else {
                    token.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    in_token = true;
                }
                '|' => {
                    if in_token {
                        stage.push(std::mem::take(&mut token));
                        in_token = false;
                    }
                    if stage.is_empty() {
                        return Err("empty pipeline stage".to_owned());
                    }
                    stages.push(std::mem::take(&mut stage));
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        token.push(next);
                        in_token = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        stage.push(std::mem::take(&mut token));
                        in_token = false;
                    }
                }
                ';' | '&' | '>' | '<' | '`' | '$' | '(' | ')' | '{' | '}' => {
                    return Err(format!(
                        "shell metacharacter `{c}` is not allowed in an audit command"
                    ));
                }
                _ => {
                    token.push(c);
                    in_token = true;
                }
            },
        }
    }
    if quote.is_some() {
        return Err("unterminated quote".to_owned());
    }
    if in_token {
        stage.push(token);
    }
    if !stage.is_empty() {
        stages.push(stage);
    }
    if stages.is_empty() {
        return Err("empty audit command".to_owned());
    }
    Ok(stages)
}

/// Lexically normalise an absolute path (no symlink resolution, no filesystem access).
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => out.push(component),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Resolve a path argument under the host root and refuse an escape, whether the argument is
/// absolute, relative (`..`) or a symlink out of the root. The returned path is the lexical
/// path under the root; the check canonicalises the deepest existing ancestor.
fn rooted(root: &Path, arg: &str) -> Result<PathBuf, String> {
    let root = normalize(root);
    let relative = arg.trim_start_matches('/');
    let joined = if Path::new(arg).is_absolute() {
        normalize(&root.join(relative))
    } else {
        normalize(&root.join(arg))
    };
    if !joined.starts_with(&root) {
        return Err(format!("path {arg:?} escapes the host root {}", root.display()));
    }
    // Lexical normalisation cannot see a symlink, so walk to the deepest existing ancestor and
    // canonicalise it: a link inside the root that points outside is an escape too.
    let canonical_root = std::fs::canonicalize(&root)
        .map_err(|e| format!("cannot resolve host root {}: {e}", root.display()))?;
    let mut probe = joined.as_path();
    loop {
        match std::fs::canonicalize(probe) {
            Ok(real) => {
                if !real.starts_with(&canonical_root) {
                    return Err(format!(
                        "path {arg:?} resolves to {} outside the host root {}",
                        real.display(),
                        canonical_root.display()
                    ));
                }
                break;
            }
            Err(_) => match probe.parent() {
                Some(parent) if parent.starts_with(&root) => probe = parent,
                _ => break,
            },
        }
    }
    Ok(joined)
}

/// Which argument positions name filesystem paths for `program`. Option values (a `stat`
/// format, a `grep -e` pattern) are never paths.
fn path_positions(program: &str, args: &[String]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    match program {
        "cat" => {
            while i < args.len() {
                if !args[i].starts_with('-') {
                    out.push(i);
                }
                i += 1;
            }
        }
        "stat" => {
            while i < args.len() {
                let a = &args[i];
                if a == "-c" || a == "--format" || a == "--printf" {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    out.push(i);
                    i += 1;
                }
            }
        }
        // grep: the pattern (positional or after -e) is not a path; the rest are files.
        "grep" => {
            let mut have_pattern = false;
            while i < args.len() {
                let a = &args[i];
                if a == "-e" {
                    have_pattern = true;
                    i += 2;
                    continue;
                }
                if a.starts_with('-') && a.len() > 1 {
                    i += 1;
                    continue;
                }
                if have_pattern {
                    out.push(i);
                } else {
                    have_pattern = true;
                }
                i += 1;
            }
        }
        _ => {}
    }
    out
}

/// The grep pattern position when it is positional: an absolute-looking regex there is not a
/// path to root.
fn pattern_position(program: &str, args: &[String]) -> Option<usize> {
    if program == "grep" && !args.iter().any(|a| a == "-e") {
        args.iter().position(|a| !a.starts_with('-'))
    } else {
        None
    }
}

/// Root every path argument of one stage and refuse an absolute-looking string anywhere else.
fn root_stage_args(root: &Path, program: &str, args: &[String]) -> Result<Vec<String>, String> {
    let positions = path_positions(program, args);
    let pattern = pattern_position(program, args);
    let mut out = Vec::with_capacity(args.len());
    for (i, arg) in args.iter().enumerate() {
        if positions.contains(&i) {
            out.push(rooted(root, arg)?.to_string_lossy().into_owned());
        } else if arg.starts_with('/') && Some(i) != pattern {
            return Err(format!(
                "argument {arg:?} is an absolute path in a position the runner does not root; \
                 refusing to read outside the host root"
            ));
        } else {
            out.push(arg.clone());
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditOutput {
    stdout: String,
    code: Option<i32>,
    stderr: String,
}

/// Run one screened pipeline against the host, feeding each stage into the next.
async fn run_pipeline(host: &CisHost, stages: &[Vec<String>]) -> Result<AuditOutput, String> {
    let mut input: Option<Vec<u8>> = None;
    let mut last = AuditOutput {
        stdout: String::new(),
        code: Some(0),
        stderr: String::new(),
    };
    for (index, stage) in stages.iter().enumerate() {
        let program = stage.first().ok_or_else(|| "empty pipeline stage".to_owned())?;
        let args = root_stage_args(&host.root, program, &stage[1..])?;
        let mut cmd = Command::new(program);
        cmd.args(&args)
            .current_dir(&host.root)
            .env("LC_ALL", "C")
            .stdin(if index == 0 { Stdio::null() } else { Stdio::piped() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if program == "docker" {
            cmd.env("DOCKER_HOST", format!("unix://{}", host.docker_socket.display()));
        }
        let shown = stage.join(" ");
        let mut child = cmd.spawn().map_err(|e| format!("cannot run `{shown}`: {e}"))?;
        if let (Some(bytes), Some(mut stdin)) = (input.take(), child.stdin.take()) {
            stdin
                .write_all(&bytes)
                .await
                .map_err(|e| format!("cannot feed `{shown}`: {e}"))?;
            drop(stdin);
        }
        let output = match tokio::time::timeout(STAGE_TIMEOUT, child.wait_with_output()).await {
            Err(_) => {
                return Err(format!(
                    "`{shown}` did not finish within {}s",
                    STAGE_TIMEOUT.as_secs()
                ))
            }
            Ok(Err(e)) => return Err(format!("`{shown}` could not be waited on: {e}")),
            Ok(Ok(output)) => output,
        };
        last = AuditOutput {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        };
        // A stage before the last one that fails produced no usable data: the control cannot be
        // evaluated (a grep at the end exiting 1 is a legitimate "no match").
        if index + 1 < stages.len() && last.code != Some(0) {
            return Err(format!(
                "`{shown}` exited {:?} before the pipeline finished{}",
                last.code,
                if last.stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", last.stderr.trim())
                }
            ));
        }
        input = Some(output.stdout);
    }
    Ok(last)
}

/// One extracted value set for a test item.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Observation {
    values: Vec<String>,
}

impl Observation {
    fn present(&self) -> bool {
        !self.values.is_empty()
    }
}

/// Extract a test item's values from an audit's stdout.
fn observe(item: &TestItem, output: &str) -> Observation {
    let mut values = Vec::new();
    if let Some(pattern) = &item.path {
        // Multi-line, so `^(\d+)$` means one value per output line, as the upstream tables assume.
        if let Ok(re) = regex::RegexBuilder::new(pattern).multi_line(true).build() {
            for caps in re.captures_iter(output) {
                let value = caps
                    .get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str().trim().to_owned())
                    .unwrap_or_default();
                if !value.is_empty() {
                    values.push(value);
                }
            }
        }
    }
    if let Some(flag) = &item.flag {
        values.extend(extract_flag(output, flag));
    }
    if let Some(name) = &item.env {
        if let Ok(value) = std::env::var(name) {
            if !value.is_empty() {
                values.push(value);
            }
        }
    }
    Observation { values }
}

/// The values of `flag` in audit output: `--flag=value`, `--flag value`, `flag: value`,
/// `flag=value`, or a bare `--flag` (which yields `true`).
fn extract_flag(output: &str, flag: &str) -> Vec<String> {
    let mut values = Vec::new();
    let long = format!("--{flag}");
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(&long) {
            let rest = rest.trim();
            if let Some(value) = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':')) {
                push_value(&mut values, value);
            } else if !rest.is_empty() && !rest.starts_with('-') {
                push_value(&mut values, rest);
            } else {
                values.push("true".to_owned());
            }
        } else if let Some((key, value)) = line.split_once(':') {
            if key.trim() == flag {
                push_value(&mut values, value);
            }
        } else if let Some((key, value)) = line.split_once('=') {
            if key.trim() == flag {
                push_value(&mut values, value);
            }
        }
    }
    values
}

fn push_value(values: &mut Vec<String>, raw: &str) {
    let value = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if !value.is_empty() {
        values.push(value.to_owned());
    }
}

/// Parse a bitmask operand. Permission strings (`644`, `0660`) are octal; anything else is
/// decimal. The comparison keeps only the bits the expected mask allows:
/// `actual & expected == actual`, so a more restrictive permission passes.
fn parse_mask(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    let looks_like_permissions =
        (3..=4).contains(&raw.len()) && raw.chars().all(|c| ('0'..='7').contains(&c));
    if looks_like_permissions {
        u64::from_str_radix(raw, 8).map_err(|e| format!("{raw:?} is not an octal mask: {e}"))
    } else {
        raw.parse::<u64>()
            .map_err(|e| format!("{raw:?} is not a mask: {e}"))
    }
}

/// Apply one comparison.
fn compare(op: CompareOp, expected: &str, actual: &str) -> Result<bool, String> {
    let (expected, actual) = (expected.trim(), actual.trim());
    match op {
        CompareOp::Eq => Ok(actual == expected),
        CompareOp::Has => Ok(actual.contains(expected)),
        CompareOp::Gt | CompareOp::Gte | CompareOp::Lt | CompareOp::Lte => {
            let a: f64 = actual.parse().map_err(|_| format!("{actual:?} is not numeric"))?;
            let e: f64 = expected
                .parse()
                .map_err(|_| format!("{expected:?} is not numeric"))?;
            Ok(match op {
                CompareOp::Gt => a > e,
                CompareOp::Gte => a >= e,
                CompareOp::Lt => a < e,
                CompareOp::Lte => a <= e,
                _ => return Err("not an ordering operator".to_owned()),
            })
        }
        CompareOp::Bitmask => {
            let a = parse_mask(actual)?;
            let e = parse_mask(expected)?;
            Ok(a & e == a)
        }
    }
}

/// Does one test item pass?
fn item_passes(item: &TestItem, observation: &Observation) -> Result<bool, String> {
    match item.set {
        Some(false) => {
            if observation.present() {
                return Ok(false);
            }
        }
        Some(true) if !observation.present() => return Ok(false),
        _ => {}
    }
    if let Some(cmp) = &item.compare {
        if observation.values.is_empty() {
            return Ok(false);
        }
        for value in &observation.values {
            if !compare(cmp.op, &cmp.value, value)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if item.set.is_some() {
        return Ok(true);
    }
    Ok(observation.present())
}

/// Does the control's test block pass?
fn tests_pass(tests: &Tests, output: &str) -> Result<bool, String> {
    if tests.test_items.is_empty() {
        return Ok(false);
    }
    let mut verdicts = Vec::with_capacity(tests.test_items.len());
    for item in &tests.test_items {
        verdicts.push(item_passes(item, &observe(item, output))?);
    }
    Ok(match tests.bin_op.unwrap_or(BinOp::And) {
        BinOp::And => verdicts.iter().all(|v| *v),
        BinOp::Or => verdicts.iter().any(|v| *v),
    })
}

/// The upstream result vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Warn,
    Info,
    Manual,
    Skip,
}

impl Verdict {
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Manual => "MANUAL",
            Self::Skip => "SKIP",
        }
    }

    fn status(self) -> EvidenceStatus {
        match self {
            Self::Pass => EvidenceStatus::Passed,
            Self::Fail => EvidenceStatus::Failed,
            Self::Warn | Self::Info => EvidenceStatus::Neutral,
            Self::Manual | Self::Skip => EvidenceStatus::Skipped,
        }
    }

    fn conclusion(self) -> Conclusion {
        match self {
            Self::Pass => Conclusion::Success,
            Self::Fail => Conclusion::Failure,
            Self::Warn | Self::Info | Self::Manual | Self::Skip => Conclusion::Neutral,
        }
    }
}

/// One control's outcome before it becomes an `Evidence` row.
#[derive(Debug, Clone)]
struct ControlOutcome {
    verdict: Verdict,
    reason: Option<String>,
    audit_output: Option<String>,
}

/// Evaluate one control against the host.
async fn evaluate(check: &Check, target: CisTarget, host: &CisHost) -> ControlOutcome {
    if target == CisTarget::Kubernetes {
        return ControlOutcome {
            verdict: Verdict::Skip,
            reason: Some("no Kubernetes cluster in the estate; the kube-bench table is data only".to_owned()),
            audit_output: None,
        };
    }
    match check.kind.as_deref() {
        Some("manual") => {
            return ControlOutcome {
                verdict: Verdict::Manual,
                reason: Some("manual control; a person decides".to_owned()),
                audit_output: None,
            }
        }
        Some("skip") => {
            return ControlOutcome {
                verdict: Verdict::Skip,
                reason: Some("upstream marks this control skip".to_owned()),
                audit_output: None,
            }
        }
        _ => {}
    }
    let Some(audit) = check.audit.as_deref().filter(|a| !a.trim().is_empty()) else {
        return ControlOutcome {
            verdict: Verdict::Skip,
            reason: Some("no audit command".to_owned()),
            audit_output: None,
        };
    };
    let Some(tests) = &check.tests else {
        return ControlOutcome {
            verdict: Verdict::Skip,
            reason: Some("no tests to judge the audit output".to_owned()),
            audit_output: None,
        };
    };
    let stages = match screen_audit(&check.id, audit) {
        Ok(stages) => stages,
        Err(e) => {
            return ControlOutcome {
                verdict: Verdict::Skip,
                reason: Some(format!("refused before execution: {e}")),
                audit_output: None,
            }
        }
    };
    // A docker audit with no socket cannot be evaluated: skip, never pass.
    if stages
        .iter()
        .any(|s| s.first().map(String::as_str) == Some("docker"))
        && !host.docker_socket.exists()
    {
        return ControlOutcome {
            verdict: Verdict::Skip,
            reason: Some(format!(
                "docker socket {} is not present",
                host.docker_socket.display()
            )),
            audit_output: None,
        };
    }
    match run_pipeline(host, &stages).await {
        Err(reason) => ControlOutcome {
            verdict: Verdict::Skip,
            reason: Some(reason),
            audit_output: None,
        },
        Ok(out) => {
            let scored = check.scored.unwrap_or(true);
            let verdict = match tests_pass(tests, &out.stdout) {
                Ok(true) if scored => Verdict::Pass,
                Ok(true) => Verdict::Info,
                Ok(false) if scored => Verdict::Fail,
                Ok(false) => Verdict::Warn,
                Err(reason) => {
                    return ControlOutcome {
                        verdict: Verdict::Skip,
                        reason: Some(format!("cannot judge: {reason}")),
                        audit_output: Some(out.stdout),
                    }
                }
            };
            let reason = if matches!(verdict, Verdict::Pass | Verdict::Info) || out.code == Some(0) {
                None
            } else {
                Some(format!(
                    "audit exited {:?}{}",
                    out.code,
                    if out.stderr.trim().is_empty() {
                        String::new()
                    } else {
                        format!(": {}", out.stderr.trim())
                    }
                ))
            };
            ControlOutcome {
                verdict,
                reason,
                audit_output: Some(out.stdout),
            }
        }
    }
}

fn stable_evidence_id(key: &str) -> EvidenceId {
    let digest = Sha256::digest(key.as_bytes());
    let hex = hex::encode(digest);
    EvidenceId(format!("evi_{}", hex.chars().take(32).collect::<String>()))
}

fn content_digest(text: &str) -> Digest {
    Digest::sha256_hex(&hex::encode(Sha256::digest(text.as_bytes())))
}

fn control_evidence(
    subject: &EvaluationSubject,
    meta: &ControlsMeta,
    group: &Group,
    check: &Check,
    outcome: &ControlOutcome,
    now: DateTime<Utc>,
) -> Evidence {
    let verdict = outcome.verdict;
    let mut summary = format!("{}: {} - {}", check.id, verdict.tag(), check.text);
    if let Some(reason) = &outcome.reason {
        summary.push_str(&format!(" ({reason})"));
    }
    let mut labels = BTreeMap::new();
    labels.insert("controls_id".to_owned(), meta.id.clone());
    labels.insert("controls_version".to_owned(), meta.version.clone());
    labels.insert("group".to_owned(), group.id.clone());
    labels.insert("control".to_owned(), check.id.clone());
    labels.insert("scored".to_owned(), check.scored.unwrap_or(true).to_string());
    labels.insert("verdict".to_owned(), verdict.tag().to_owned());
    if let Some(severity) = &check.severity {
        labels.insert("severity".to_owned(), severity.clone());
    }
    if let Some(upstream) = &check.upstream {
        labels.insert(
            "upstream".to_owned(),
            format!("{}@{} {}", upstream.repo, upstream.commit, upstream.control),
        );
    }
    if matches!(verdict, Verdict::Skip | Verdict::Manual) {
        if let Some(reason) = &outcome.reason {
            labels.insert("skip_reason".to_owned(), reason.clone());
        }
    }
    let artifacts = outcome
        .audit_output
        .as_deref()
        .map(|output| {
            vec![ArtifactRef {
                kind: "audit-output".to_owned(),
                digest: content_digest(output),
                storage_uri: None,
                content_type: Some("text/plain".to_owned()),
            }]
        })
        .unwrap_or_default();
    let key = format!(
        "{}|{}|{}|{}",
        subject.digest().as_str(),
        check.id,
        outcome
            .audit_output
            .as_deref()
            .map(content_digest)
            .map(|d| d.as_str().to_owned())
            .unwrap_or_default(),
        verdict.tag()
    );
    Evidence {
        id: stable_evidence_id(&key),
        subject: subject.clone(),
        producer: ProducerIdentity {
            name: "caretaker-verification/cis".to_owned(),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            config_digest: None,
        },
        profile_id: ProfileId::new("cis-bench".to_owned()),
        kind: EvidenceKind::PolicyEvaluation,
        status: verdict.status(),
        conclusion: Some(verdict.conclusion()),
        started_at: now,
        completed_at: Some(now),
        artifacts,
        summary,
        details_url: None,
        attestation: None,
        labels,
    }
}

impl ControlsFile {
    /// Every control in table order, flattened out of its groups.
    #[must_use]
    pub fn checks(&self) -> Vec<&Check> {
        let mut out = Vec::new();
        for group in &self.groups {
            for check in &group.checks {
                out.push(check);
                out.extend(check.checks.iter());
            }
        }
        out
    }

    /// The control count, for a profile summary.
    #[must_use]
    pub fn control_count(&self) -> usize {
        self.checks().len()
    }
}

/// Execute a whole control table against a host. One `Evidence` row per control.
///
/// `now` is the timestamp every row carries; a caller that needs byte-identical evidence across
/// runs (the determinism test) passes the same value twice.
///
/// # Errors
/// A control's audit is not a read-only pipeline the runner accepts, or an extraction regex is
/// invalid. Nothing is executed in that case.
#[instrument(skip(subject, controls, host), fields(target = target.as_str(), controls = controls.control_count()))]
pub async fn run_controls(
    subject: &EvaluationSubject,
    controls: &ControlsFile,
    target: CisTarget,
    host: &CisHost,
    now: DateTime<Utc>,
) -> Result<Vec<Evidence>, CisError> {
    screen_controls(controls)?;
    preflight(controls, host)?;
    let mut rows = Vec::new();
    for group in &controls.groups {
        for check in &group.checks {
            let outcome = evaluate(check, target, host).await;
            rows.push(control_evidence(
                subject,
                &controls.controls,
                group,
                check,
                &outcome,
                now,
            ));
        }
    }
    Ok(rows)
}

/// Resolve every audit's path arguments against the host before anything runs, so a control that
/// would read `../secret` or a symlink out of the root is refused with its id instead of being
/// executed or silently skipped.
fn preflight(controls: &ControlsFile, host: &CisHost) -> Result<(), CisError> {
    for check in controls.checks() {
        let Some(audit) = check.audit.as_deref().filter(|a| !a.trim().is_empty()) else {
            continue;
        };
        let pipeline = screen_audit(&check.id, audit)?;
        for stage in &pipeline {
            let program = stage.first().map(String::as_str).unwrap_or_default();
            root_stage_args(&host.root, program, &stage[1..]).map_err(|reason| CisError::Refused {
                control: check.id.clone(),
                reason,
            })?;
        }
    }
    Ok(())
}

/// Fold per-control rows into the single row the [`Driver`] contract asks for.
fn fold_rows(subject: &EvaluationSubject, rows: &[Evidence], now: DateTime<Utc>) -> Evidence {
    let count = |status: EvidenceStatus| rows.iter().filter(|r| r.status == status).count();
    let passed = count(EvidenceStatus::Passed);
    let failed = count(EvidenceStatus::Failed);
    let skipped = count(EvidenceStatus::Skipped);
    let neutral = count(EvidenceStatus::Neutral);
    let status = if failed > 0 {
        EvidenceStatus::Failed
    } else if passed > 0 {
        EvidenceStatus::Passed
    } else {
        EvidenceStatus::Skipped
    };
    Evidence {
        id: stable_evidence_id(&format!("{}|cis-fold", subject.digest().as_str())),
        subject: subject.clone(),
        producer: ProducerIdentity {
            name: "caretaker-verification/cis".to_owned(),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            config_digest: None,
        },
        profile_id: ProfileId::new("cis-bench".to_owned()),
        kind: EvidenceKind::PolicyEvaluation,
        status,
        conclusion: Some(match status {
            EvidenceStatus::Passed => Conclusion::Success,
            EvidenceStatus::Failed => Conclusion::Failure,
            _ => Conclusion::Neutral,
        }),
        started_at: now,
        completed_at: Some(now),
        artifacts: Vec::new(),
        summary: format!(
            "cis-bench: {passed} pass, {failed} fail, {neutral} warn/info, {skipped} skipped of {} controls",
            rows.len()
        ),
        details_url: None,
        attestation: None,
        labels: BTreeMap::new(),
    }
}

/// The `CisBench` driver.
#[derive(Debug, Clone)]
pub struct CisBenchDriver {
    controls: Option<String>,
    target: CisTarget,
    inventory: Option<String>,
}

impl CisBenchDriver {
    #[must_use]
    pub fn new(controls: Option<String>, target: CisTarget, inventory: Option<String>) -> Self {
        Self {
            controls,
            target,
            inventory,
        }
    }
}

#[async_trait]
impl Driver for CisBenchDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::PolicyEvaluation
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let now = Utc::now();
        let rows = self.execute_all(subject, runner, workdir).await?;
        Ok(fold_rows(subject, &rows, now))
    }

    async fn execute_all(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Vec<Evidence>> {
        let controls = match &self.controls {
            Some(path) => {
                let path = Path::new(path);
                let path = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    workdir.join(path)
                };
                load_controls(&path)?
            }
            None => builtin_controls(self.target)?,
        };
        let host = match &self.inventory {
            Some(path) => {
                let path = Path::new(path);
                let path = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    workdir.join(path)
                };
                let text = std::fs::read_to_string(&path)?;
                let inventory: CisInventory = serde_norway::from_str(&text).map_err(|e| {
                    VerificationError::Cis(CisError::Parse {
                        reason: format!("{}: {e}", path.display()),
                    })
                })?;
                inventory.resolve(workdir)
            }
            None => CisHost::default(),
        };
        Ok(run_controls(subject, &controls, self.target, &host, Utc::now()).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_ops() {
        assert!(compare(CompareOp::Eq, "no", "no").unwrap());
        assert!(!compare(CompareOp::Eq, "no", "yes").unwrap());
        assert!(compare(CompareOp::Gt, "1", "2").unwrap());
        assert!(!compare(CompareOp::Gt, "2", "2").unwrap());
        assert!(compare(CompareOp::Gte, "2", "2").unwrap());
        assert!(compare(CompareOp::Lt, "5", "4").unwrap());
        assert!(compare(CompareOp::Lte, "4", "4").unwrap());
        assert!(compare(CompareOp::Has, "json-file", "json-file").unwrap());
        assert!(compare(CompareOp::Has, "no", "PermitRootLogin no").unwrap());
        assert!(!compare(CompareOp::Has, "no", "PermitRootLogin yes").unwrap());
        // 600 is more restrictive than the 644 ceiling; 666 is not.
        assert!(compare(CompareOp::Bitmask, "644", "600").unwrap());
        assert!(compare(CompareOp::Bitmask, "640", "640").unwrap());
        assert!(!compare(CompareOp::Bitmask, "640", "644").unwrap());
        assert!(!compare(CompareOp::Bitmask, "640", "666").unwrap());
        assert!(compare(CompareOp::Bitmask, "0", "0").unwrap());
    }

    #[test]
    fn split_pipeline_is_not_a_shell() {
        let stages = split_pipeline("cat /proc/modules | grep '^cramfs '").unwrap();
        assert_eq!(
            stages,
            vec![
                vec!["cat".to_owned(), "/proc/modules".to_owned()],
                vec!["grep".to_owned(), "^cramfs ".to_owned()],
            ]
        );
        for bad in [
            "cat /etc/shadow; rm -rf /",
            "cat /etc/shadow > /tmp/x",
            "cat $(echo /etc/shadow)",
            "cat /etc/shadow && rm /etc/shadow",
            "cat `id`",
        ] {
            assert!(split_pipeline(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn screening_refuses_writes_and_names_the_control() {
        for (audit, needle) in [
            ("rm -rf /", "rm"),
            ("sysctl -w kernel.kptr_restrict=0", "sysctl"),
            ("docker run --privileged alpine", "docker"),
            ("find / -delete", "find"),
            ("sort -o /tmp/x /etc/passwd", "sort"),
            ("/bin/cat /etc/shadow", "path"),
        ] {
            let err = screen_audit("1.2.3", audit).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("1.2.3"), "{msg} should name the control");
            assert!(msg.contains(needle), "{msg} should name {needle}");
        }
        assert!(screen_audit("1.2.4", "cat /etc/passwd | grep root").is_ok());
    }

    #[test]
    fn argument_shapes_are_allowlisted() {
        for audit in [
            "hostname pwned",
            "ss -K dst 1.2.3.4",
            "sysctl kernel.kptr_restrict=0",
            "sort --compress-program=/bin/sh",
            "sort -T relative",
            "docker inspect -H tcp://x web",
            "getent group /etc/passwd",
        ] {
            assert!(screen_audit("1.2.3", audit).is_err(), "{audit} should be refused");
        }
        for audit in [
            "cat /etc/passwd | grep root",
            "stat -c %a /etc/shadow",
            "getent group docker",
            "docker inspect --type container web",
            "docker info",
            "docker version",
        ] {
            assert!(screen_audit("1.2.4", audit).is_ok(), "{audit} should be allowed");
        }
    }

    fn scratch() -> tempfile::TempDir {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.caretaker/test-scratch");
        std::fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new()
            .prefix("cis-unit-")
            .tempdir_in(root)
            .unwrap()
    }

    #[test]
    fn path_rooting_refuses_escape() {
        let dir = scratch();
        let root = dir.path();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/shadow"), "x").unwrap();
        assert_eq!(
            rooted(root, "/etc/shadow").unwrap(),
            normalize(root).join("etc/shadow")
        );
        assert!(rooted(root, "/../../etc/shadow").is_err());
        assert!(rooted(root, "../secret").is_err());
    }

    #[test]
    fn a_symlink_out_of_the_root_is_refused() {
        let dir = scratch();
        let root = dir.path();
        let outside = scratch();
        std::fs::write(outside.path().join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
        for arg in ["link/secret", "/link/secret"] {
            let err = rooted(root, arg).unwrap_err();
            assert!(err.contains("outside the host root"), "{arg}: {err}");
        }
    }

    #[test]
    fn option_values_are_not_paths() {
        let dir = scratch();
        let root = dir.path();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/shadow"), "x").unwrap();
        let args = vec!["-c".to_owned(), "%a".to_owned(), "/etc/shadow".to_owned()];
        assert_eq!(
            root_stage_args(root, "stat", &args).unwrap(),
            vec![
                "-c".to_owned(),
                "%a".to_owned(),
                normalize(root).join("etc/shadow").to_string_lossy().into_owned()
            ]
        );
    }

    #[test]
    fn a_grep_pattern_that_looks_like_a_path_is_not_rooted() {
        let dir = scratch();
        let root = dir.path();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(root.join("proc/mounts"), "").unwrap();
        let args = vec!["/var/lib/docker".to_owned()];
        assert_eq!(root_stage_args(root, "grep", &args).unwrap(), args);
        // A file argument after the pattern is rooted.
        let args = vec!["/var/lib/docker".to_owned(), "/proc/mounts".to_owned()];
        assert_eq!(
            root_stage_args(root, "grep", &args).unwrap(),
            vec![
                "/var/lib/docker".to_owned(),
                normalize(root).join("proc/mounts").to_string_lossy().into_owned()
            ]
        );
    }

    #[test]
    fn extraction_by_path_and_flag() {
        let by_path = TestItem {
            path: Some(r"^(\d+)$".to_owned()),
            ..TestItem::default()
        };
        assert_eq!(observe(&by_path, "640\n").values, vec!["640".to_owned()]);
        let by_flag = TestItem {
            flag: Some("Live Restore Enabled".to_owned()),
            ..TestItem::default()
        };
        assert_eq!(
            observe(&by_flag, " Live Restore Enabled: true\n").values,
            vec!["true".to_owned()]
        );
        let bare = TestItem {
            flag: Some("debug".to_owned()),
            ..TestItem::default()
        };
        assert_eq!(observe(&bare, "--debug\n").values, vec!["true".to_owned()]);
    }

    #[test]
    fn missing_value_is_never_a_pass() {
        let item = TestItem {
            path: Some(r"^(\d+)$".to_owned()),
            compare: Some(Compare {
                op: CompareOp::Eq,
                value: "0".to_owned(),
            }),
            ..TestItem::default()
        };
        let tests = Tests {
            test_items: vec![item],
            bin_op: None,
        };
        assert!(!tests_pass(&tests, "").unwrap());
        assert!(tests_pass(&tests, "0\n").unwrap());
    }

    #[test]
    fn absence_item_passes_only_when_absent() {
        let item = TestItem {
            path: Some(r"^(\S+)".to_owned()),
            set: Some(false),
            ..TestItem::default()
        };
        let tests = Tests {
            test_items: vec![item],
            bin_op: None,
        };
        assert!(tests_pass(&tests, "").unwrap());
        assert!(!tests_pass(&tests, "cramfs\n").unwrap());
    }

    #[test]
    fn embedded_tables_parse_and_screen() {
        for target in [CisTarget::Linux, CisTarget::Docker, CisTarget::Kubernetes] {
            let controls = builtin_controls(target).unwrap();
            assert!(controls.control_count() > 0, "{target:?} has no controls");
            screen_controls(&controls).unwrap();
        }
    }

    #[test]
    fn every_embedded_control_names_its_upstream() {
        for target in [CisTarget::Linux, CisTarget::Docker, CisTarget::Kubernetes] {
            let controls = builtin_controls(target).unwrap();
            for check in controls.checks() {
                assert!(
                    check.upstream.is_some(),
                    "{} {} has no upstream attribution",
                    target.as_str(),
                    check.id
                );
            }
        }
    }
}
