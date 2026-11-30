//! Running a configured QA producer as a subprocess.
//!
//! This follows the CLI-allowlist pattern used by `webfold-ai/conduit`:
//!
//! * **No shell.** The executable is spawned directly with an argument
//!   vector; nothing is interpreted.
//! * **Operator allowlist.** A check names an [`ExecutableId`]; only the
//!   operator-configured [`ProducerAllowlist`] maps ids to absolute paths. A
//!   repository's own config can never introduce a path.
//! * **Argument-prefix allowlist.** The full argument vector must start with
//!   one of the operator's approved prefixes for that executable (for
//!   example `["visual", "run"]`). An empty prefix is rejected at load time.
//! * **Cleared environment.** Only a fixed minimal environment plus the
//!   variable *names* the operator allowed for that executable (and the check
//!   requested) are passed; values come from the caller-supplied map.
//! * **Timeout and size caps.** Wall-clock timeout (the child is killed),
//!   stdout/stderr capped (excess is discarded, not buffered), argument
//!   count/length capped.
//!
//! Limitation: on timeout only the direct child is killed. A producer that
//! forks long-lived grandchildren is not contained; run producers in a
//! sandbox (the worker's ephemeral worktree) if that matters.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tracing::instrument;

use super::ingest::MAX_REPORT_BYTES;

pub const MAX_ARGS: usize = 64;
pub const MAX_ARG_LEN: usize = 4096;
pub const DEFAULT_OUTPUT_CAP: usize = 1024 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);
pub const MAX_TIMEOUT: Duration = Duration::from_secs(3600);

/// The minimal environment every producer gets.
const BASE_PATH: &str = "/usr/bin:/bin";

#[derive(Debug, Error)]
pub enum ProducerError {
    #[error("invalid producer allowlist: {0}")]
    Allowlist(String),

    #[error("executable `{0}` is not in the operator allowlist")]
    NotAllowlisted(ExecutableId),

    #[error("arguments rejected: {0}")]
    Arguments(String),

    #[error("arguments {args:?} do not start with any approved prefix for `{id}`")]
    PrefixDenied { id: ExecutableId, args: Vec<String> },

    #[error("environment variable `{0}` is not permitted for this executable")]
    EnvDenied(String),

    #[error("working directory {0} does not exist or is not a directory")]
    BadWorkdir(PathBuf),

    #[error("could not start `{id}`: {source}")]
    Spawn {
        id: ExecutableId,
        #[source]
        source: std::io::Error,
    },

    #[error("producer `{id}` exceeded its {timeout:?} timeout and was killed")]
    TimedOut { id: ExecutableId, timeout: Duration },

    #[error("producer `{id}` exited with {code:?}, which is not an accepted exit code")]
    BadExit { id: ExecutableId, code: Option<i32> },

    #[error("report path `{0}` is not allowed: {1}")]
    ReportPath(String, &'static str),

    #[error("could not read report {path}: {source}")]
    ReadReport {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("report {path} is {size} bytes, over the {limit} byte limit")]
    ReportTooLarge { path: PathBuf, size: u64, limit: usize },

    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// A short id naming an allowlisted executable (`webfold-qa`, `sangsec-scan`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ExecutableId(String);

impl ExecutableId {
    pub fn parse(s: &str) -> Result<Self, ProducerError> {
        let ok = !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(ProducerError::Allowlist(format!("invalid executable id `{s}`")))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExecutableId {
    type Error = ProducerError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<ExecutableId> for String {
    fn from(value: ExecutableId) -> Self {
        value.0
    }
}

impl fmt::Display for ExecutableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One allowlisted executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableSpec {
    /// Absolute path of the binary.
    pub path: PathBuf,
    /// Approved argument prefixes. Every run's full argument vector must
    /// start with one of them. Must be non-empty and contain no empty prefix.
    pub arg_prefixes: Vec<Vec<String>>,
    /// Names of environment variables that may be passed through.
    #[serde(default)]
    pub env: Vec<String>,
    /// Upper bound for the per-check timeout (seconds). Default 3600.
    #[serde(default)]
    pub max_timeout_secs: Option<u64>,
}

/// The operator-controlled map of runnable producers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProducerAllowlist {
    entries: BTreeMap<ExecutableId, ExecutableSpec>,
}

impl ProducerAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse the operator JSON:
    /// `{"webfold-qa": {"path": "/usr/local/bin/webfold-qa", "arg_prefixes": [["visual","run"]], "env": ["CI"]}}`.
    #[instrument(skip(src), err)]
    pub fn from_json(src: &str) -> Result<Self, ProducerError> {
        let raw: BTreeMap<String, ExecutableSpec> =
            serde_json::from_str(src).map_err(|e| ProducerError::Allowlist(e.to_string()))?;
        let mut list = Self::new();
        for (id, spec) in raw {
            list.insert(ExecutableId::parse(&id)?, spec)?;
        }
        Ok(list)
    }

    #[instrument(skip(self, spec), err)]
    pub fn insert(&mut self, id: ExecutableId, spec: ExecutableSpec) -> Result<(), ProducerError> {
        if !spec.path.is_absolute() || spec.path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(ProducerError::Allowlist(format!(
                "`{id}`: path must be absolute and contain no `..`"
            )));
        }
        if spec.arg_prefixes.is_empty() || spec.arg_prefixes.iter().any(Vec::is_empty) {
            return Err(ProducerError::Allowlist(format!(
                "`{id}`: arg_prefixes must be non-empty and contain no empty prefix"
            )));
        }
        for name in &spec.env {
            if !valid_env_name(name) {
                return Err(ProducerError::Allowlist(format!(
                    "`{id}`: invalid env name `{name}`"
                )));
            }
        }
        self.entries.insert(id, spec);
        Ok(())
    }

    pub fn get(&self, id: &ExecutableId) -> Option<&ExecutableSpec> {
        self.entries.get(id)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

/// One producer invocation.
#[derive(Debug, Clone)]
pub struct ProducerRequest {
    pub executable: ExecutableId,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub timeout: Duration,
    /// Environment variable names requested for this run; each must be in
    /// the executable's allowlisted `env`.
    pub env: Vec<String>,
    pub stdout_cap: usize,
    pub stderr_cap: usize,
    /// Exit codes that mean "a report was produced" (`webfold-qa` exits 1
    /// when it found regressions). Default `[0, 1]`.
    pub ok_exit_codes: Vec<i32>,
}

impl ProducerRequest {
    pub fn new(executable: ExecutableId, args: Vec<String>, workdir: PathBuf) -> Self {
        Self {
            executable,
            args,
            workdir,
            timeout: DEFAULT_TIMEOUT,
            env: Vec::new(),
            stdout_cap: DEFAULT_OUTPUT_CAP,
            stderr_cap: DEFAULT_OUTPUT_CAP,
            ok_exit_codes: vec![0, 1],
        }
    }
}

/// What a finished producer left behind (bounded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducerOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub elapsed: Duration,
}

/// Validate a request against the allowlist without running anything.
#[instrument(skip(allowlist), fields(executable = %req.executable), err)]
pub fn authorize_request<'a>(
    allowlist: &'a ProducerAllowlist,
    req: &ProducerRequest,
) -> Result<&'a ExecutableSpec, ProducerError> {
    let spec = allowlist
        .get(&req.executable)
        .ok_or_else(|| ProducerError::NotAllowlisted(req.executable.clone()))?;
    if req.args.len() > MAX_ARGS {
        return Err(ProducerError::Arguments(format!(
            "more than {MAX_ARGS} arguments"
        )));
    }
    if req.args.iter().any(|a| a.len() > MAX_ARG_LEN || a.contains('\0')) {
        return Err(ProducerError::Arguments(format!(
            "an argument is longer than {MAX_ARG_LEN} bytes or contains NUL"
        )));
    }
    if !spec.arg_prefixes.iter().any(|p| req.args.starts_with(p)) {
        return Err(ProducerError::PrefixDenied {
            id: req.executable.clone(),
            args: req.args.clone(),
        });
    }
    for name in &req.env {
        if !spec.env.contains(name) {
            return Err(ProducerError::EnvDenied(name.clone()));
        }
    }
    if req.timeout.is_zero() {
        return Err(ProducerError::Arguments("timeout must be positive".to_owned()));
    }
    let max = spec
        .max_timeout_secs
        .map_or(MAX_TIMEOUT, Duration::from_secs)
        .min(MAX_TIMEOUT);
    if req.timeout > max {
        return Err(ProducerError::Arguments(format!(
            "timeout {:?} exceeds the allowed maximum {max:?}",
            req.timeout
        )));
    }
    if !req.workdir.is_dir() {
        return Err(ProducerError::BadWorkdir(req.workdir.clone()));
    }
    Ok(spec)
}

/// Read up to `cap` bytes; keep draining (discarding) so the child never
/// blocks on a full pipe. Returns the kept bytes and whether data was dropped.
async fn read_capped<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                if n <= room {
                    kept.extend_from_slice(&buf[..n]);
                } else {
                    kept.extend_from_slice(&buf[..room]);
                    truncated = true;
                }
            }
        }
    }
    (kept, truncated)
}

/// Run an allowlisted producer. `env_source` supplies the values for the
/// requested variable names (so the library never reads the process
/// environment itself).
#[instrument(skip(allowlist, env_source), fields(executable = %req.executable), err)]
pub async fn run_producer(
    allowlist: &ProducerAllowlist,
    req: &ProducerRequest,
    env_source: &BTreeMap<String, String>,
) -> Result<ProducerOutput, ProducerError> {
    let spec = authorize_request(allowlist, req)?;

    let mut cmd = Command::new(&spec.path);
    cmd.args(&req.args)
        .current_dir(&req.workdir)
        .env_clear()
        .env("PATH", BASE_PATH)
        .env("LANG", "C.UTF-8")
        .env("HOME", std::env::temp_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for name in &req.env {
        if let Some(value) = env_source.get(name) {
            cmd.env(name, value);
        }
    }

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|source| ProducerError::Spawn {
        id: req.executable.clone(),
        source,
    })?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let io = async {
        let out = async {
            match stdout {
                Some(s) => read_capped(s, req.stdout_cap).await,
                None => (Vec::new(), false),
            }
        };
        let err = async {
            match stderr {
                Some(s) => read_capped(s, req.stderr_cap).await,
                None => (Vec::new(), false),
            }
        };
        let (out, err, status) = tokio::join!(out, err, child.wait());
        (out, err, status)
    };

    match tokio::time::timeout(req.timeout, io).await {
        Err(_) => {
            // `start_kill` is best effort; `kill_on_drop` is the backstop.
            let _ = child.start_kill();
            let _ = child.wait().await;
            Err(ProducerError::TimedOut {
                id: req.executable.clone(),
                timeout: req.timeout,
            })
        }
        Ok(((stdout, stdout_truncated), (stderr, stderr_truncated), status)) => {
            let status = status?;
            let code = status.code();
            let output = ProducerOutput {
                exit_code: code.unwrap_or(-1),
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                stdout_truncated,
                stderr_truncated,
                elapsed: started.elapsed(),
            };
            match code {
                Some(c) if req.ok_exit_codes.contains(&c) => Ok(output),
                other => Err(ProducerError::BadExit {
                    id: req.executable.clone(),
                    code: other,
                }),
            }
        }
    }
}

/// Resolve `rel` inside `workdir`: relative, no `..`, and (after resolving
/// symlinks) still under `workdir`.
#[instrument(err)]
pub fn resolve_in_workdir(workdir: &Path, rel: &str) -> Result<PathBuf, ProducerError> {
    let deny = |why: &'static str| ProducerError::ReportPath(rel.to_owned(), why);
    if rel.is_empty() || rel.contains('\0') {
        return Err(deny("empty or contains NUL"));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(deny("must be relative to the working directory"));
    }
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(deny("must not contain `..`"));
    }
    let root = workdir
        .canonicalize()
        .map_err(|_| deny("working directory is unavailable"))?;
    let full = root.join(p);
    let real = full.canonicalize().map_err(|source| ProducerError::ReadReport {
        path: full.clone(),
        source,
    })?;
    if !real.starts_with(&root) {
        return Err(deny("resolves outside the working directory"));
    }
    Ok(real)
}

/// Read a report file (already resolved by [`resolve_in_workdir`]) with a
/// size cap. Returns the bytes.
#[instrument(err)]
pub fn read_report_file(path: &Path) -> Result<Vec<u8>, ProducerError> {
    let meta = std::fs::metadata(path).map_err(|source| ProducerError::ReadReport {
        path: path.to_owned(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ProducerError::ReportPath(
            path.display().to_string(),
            "not a regular file",
        ));
    }
    if meta.len() > MAX_REPORT_BYTES as u64 {
        return Err(ProducerError::ReportTooLarge {
            path: path.to_owned(),
            size: meta.len(),
            limit: MAX_REPORT_BYTES,
        });
    }
    std::fs::read(path).map_err(|source| ProducerError::ReadReport {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn allow(path: &Path, prefixes: Vec<Vec<&str>>, env: Vec<&str>) -> ProducerAllowlist {
        let mut list = ProducerAllowlist::new();
        list.insert(
            ExecutableId::parse("tool").unwrap(),
            ExecutableSpec {
                path: path.to_owned(),
                arg_prefixes: prefixes
                    .into_iter()
                    .map(|p| p.into_iter().map(str::to_owned).collect())
                    .collect(),
                env: env.into_iter().map(str::to_owned).collect(),
                max_timeout_secs: None,
            },
        )
        .unwrap();
        list
    }

    fn req(dir: &Path, args: &[&str]) -> ProducerRequest {
        ProducerRequest::new(
            ExecutableId::parse("tool").unwrap(),
            args.iter().map(|s| (*s).to_owned()).collect(),
            dir.to_owned(),
        )
    }

    /// A freshly written script can transiently fail with ETXTBSY if another
    /// test thread forked while the file was open for writing; retry briefly.
    async fn run(
        list: &ProducerAllowlist,
        r: &ProducerRequest,
        env: &BTreeMap<String, String>,
    ) -> Result<ProducerOutput, ProducerError> {
        let mut attempts = 0;
        loop {
            match run_producer(list, r, env).await {
                Err(ProducerError::Spawn { source, .. })
                    if source.raw_os_error() == Some(26) && attempts < 20 =>
                {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                other => return other,
            }
        }
    }

    #[tokio::test]
    async fn runs_an_allowlisted_producer_without_a_shell() {
        let dir = tempfile::tempdir().unwrap();
        // `$1;$2` would be interpreted by a shell invocation of a command string;
        // here it is one literal argument.
        let bin = script(
            dir.path(),
            "tool",
            "echo \"args=$# first=$1\"; echo err >&2; exit 1",
        );
        let list = allow(&bin, vec![vec!["visual", "run"]], vec![]);
        let out = run(
            &list,
            &req(dir.path(), &["visual", "run", "a; touch pwned"]),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, 1);
        assert!(out.stdout.contains("args=3 first=visual"));
        assert_eq!(out.stderr.trim(), "err");
        assert!(!dir.path().join("pwned").exists());
    }

    #[tokio::test]
    async fn rejects_unlisted_ids_and_unapproved_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let bin = script(dir.path(), "tool", "echo hi");
        let list = allow(&bin, vec![vec!["visual", "run"]], vec![]);

        let mut r = req(dir.path(), &["visual", "run"]);
        r.executable = ExecutableId::parse("other").unwrap();
        assert!(matches!(
            run(&list, &r, &BTreeMap::new()).await,
            Err(ProducerError::NotAllowlisted(_))
        ));

        for args in [&["visual"][..], &["visual", "update"], &["--help"], &[]] {
            let r = req(dir.path(), args);
            assert!(
                matches!(
                    run(&list, &r, &BTreeMap::new()).await,
                    Err(ProducerError::PrefixDenied { .. })
                ),
                "{args:?}"
            );
        }
    }

    #[tokio::test]
    async fn environment_is_cleared_except_named_allowed_vars() {
        let dir = tempfile::tempdir().unwrap();
        let bin = script(dir.path(), "tool", "env | sort");
        let list = allow(&bin, vec![vec!["go"]], vec!["CI", "TOKEN_NAME"]);
        let mut env = BTreeMap::new();
        env.insert("CI".to_owned(), "true".to_owned());
        env.insert("SECRET_TOKEN".to_owned(), "hunter2".to_owned());
        env.insert("TOKEN_NAME".to_owned(), "not-requested".to_owned());

        let mut r = req(dir.path(), &["go"]);
        r.env = vec!["CI".to_owned()];
        let out = run(&list, &r, &env).await.unwrap();
        assert!(out.stdout.contains("CI=true"));
        assert!(!out.stdout.contains("hunter2"));
        assert!(!out.stdout.contains("SECRET_TOKEN"));
        assert!(
            !out.stdout.contains("TOKEN_NAME"),
            "allowed but not requested must not leak"
        );
        assert!(out.stdout.contains("PATH=/usr/bin:/bin"));

        // Requesting a name the operator did not allow is refused outright.
        let mut r = req(dir.path(), &["go"]);
        r.env = vec!["SECRET_TOKEN".to_owned()];
        assert!(matches!(
            run(&list, &r, &env).await,
            Err(ProducerError::EnvDenied(_))
        ));
    }

    #[tokio::test]
    async fn timeout_kills_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let bin = script(dir.path(), "tool", "sleep 30");
        let list = allow(&bin, vec![vec!["go"]], vec![]);
        let mut r = req(dir.path(), &["go"]);
        r.timeout = Duration::from_millis(300);
        let started = Instant::now();
        let err = run(&list, &r, &BTreeMap::new()).await.unwrap_err();
        assert!(matches!(err, ProducerError::TimedOut { .. }));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn output_is_capped_and_the_child_still_finishes() {
        let dir = tempfile::tempdir().unwrap();
        // ~600 KiB of stdout, far more than the 1 KiB cap, must not deadlock.
        let bin = script(
            dir.path(),
            "tool",
            "i=0; while [ $i -lt 6000 ]; do echo 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789; i=$((i+1)); done",
        );
        let list = allow(&bin, vec![vec!["go"]], vec![]);
        let mut r = req(dir.path(), &["go"]);
        r.stdout_cap = 1024;
        let out = run(&list, &r, &BTreeMap::new()).await.unwrap();
        assert_eq!(out.stdout.len(), 1024);
        assert!(out.stdout_truncated);
        assert!(!out.stderr_truncated);
    }

    #[tokio::test]
    async fn unaccepted_exit_codes_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let bin = script(dir.path(), "tool", "exit 2");
        let list = allow(&bin, vec![vec!["go"]], vec![]);
        let err = run(&list, &req(dir.path(), &["go"]), &BTreeMap::new())
            .await
            .unwrap_err();
        assert!(matches!(err, ProducerError::BadExit { code: Some(2), .. }));
    }

    #[tokio::test]
    async fn runs_in_the_given_workdir() {
        let dir = tempfile::tempdir().unwrap();
        let bin = script(dir.path(), "tool", "pwd -P");
        let list = allow(&bin, vec![vec!["go"]], vec![]);
        let out = run(&list, &req(dir.path(), &["go"]), &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(
            out.stdout.trim(),
            dir.path().canonicalize().unwrap().to_str().unwrap()
        );
    }

    #[test]
    fn argument_limits() {
        let dir = tempfile::tempdir().unwrap();
        let list = allow(Path::new("/bin/true"), vec![vec!["go"]], vec![]);
        let mut args: Vec<&str> = vec!["go"];
        let many = vec!["x"; MAX_ARGS];
        args.extend(many);
        assert!(matches!(
            authorize_request(&list, &req(dir.path(), &args)),
            Err(ProducerError::Arguments(_))
        ));
        let long = "x".repeat(MAX_ARG_LEN + 1);
        assert!(matches!(
            authorize_request(&list, &req(dir.path(), &["go", &long])),
            Err(ProducerError::Arguments(_))
        ));
        assert!(matches!(
            authorize_request(&list, &req(dir.path(), &["go", "a\0b"])),
            Err(ProducerError::Arguments(_))
        ));
        let mut r = req(dir.path(), &["go"]);
        r.timeout = Duration::from_secs(7200);
        assert!(authorize_request(&list, &r).is_err());
        let mut r = req(&dir.path().join("missing"), &["go"]);
        r.timeout = Duration::from_secs(1);
        assert!(matches!(
            authorize_request(&list, &r),
            Err(ProducerError::BadWorkdir(_))
        ));
    }

    #[test]
    fn allowlist_json_validation() {
        let ok = r#"{"webfold-qa": {"path": "/usr/local/bin/webfold-qa", "arg_prefixes": [["visual","run"]], "env": ["CI"]}}"#;
        assert!(ProducerAllowlist::from_json(ok).is_ok());
        // Relative path, `..`, empty prefix set, empty prefix, bad env name, unknown key, bad id.
        for bad in [
            r#"{"t": {"path": "bin/tool", "arg_prefixes": [["a"]]}}"#,
            r#"{"t": {"path": "/usr/../bin/tool", "arg_prefixes": [["a"]]}}"#,
            r#"{"t": {"path": "/bin/tool", "arg_prefixes": []}}"#,
            r#"{"t": {"path": "/bin/tool", "arg_prefixes": [[]]}}"#,
            r#"{"t": {"path": "/bin/tool", "arg_prefixes": [["a"]], "env": ["lower"]}}"#,
            r#"{"t": {"path": "/bin/tool", "arg_prefixes": [["a"]], "shell": true}}"#,
            r#"{"bad id": {"path": "/bin/tool", "arg_prefixes": [["a"]]}}"#,
            r#"[]"#,
        ] {
            assert!(ProducerAllowlist::from_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn report_paths_are_confined_to_the_workdir() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("qa/output")).unwrap();
        std::fs::write(dir.path().join("qa/output/report.json"), b"{}").unwrap();
        std::fs::write(outside.path().join("secret.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.json"), dir.path().join("link.json")).unwrap();

        let ok = resolve_in_workdir(dir.path(), "qa/output/report.json").unwrap();
        assert_eq!(read_report_file(&ok).unwrap(), b"{}");
        for bad in ["../x.json", "/etc/passwd", "qa/../../x", "", "link.json"] {
            assert!(resolve_in_workdir(dir.path(), bad).is_err(), "{bad}");
        }
        assert!(resolve_in_workdir(dir.path(), "missing.json").is_err());
        // A directory is not a report.
        let d = resolve_in_workdir(dir.path(), "qa").unwrap();
        assert!(read_report_file(&d).is_err());
    }
}
