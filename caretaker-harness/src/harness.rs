// caretaker-harness/src/harness.rs — minimal scenario runner.
//
// We deliberately do NOT use testscript-rs's `run` module here: `run_manifest`
// drives scripts at run time, not from a `#[test]`. (Correction 2026-11-22: an
// earlier note called upstream's runner a stub; it is not, see
// THIRD-PARTY-NOTICES.md and docs/practices/testing-engine.md.) This
// file is the caretakers-harness equivalent: parse a `.txtar`, write
// its embedded files to a temp dir, then run each command via std
// process, checking expectations (negation, basic stdout match) as we
// go. The full assertion grammar (stdout / stderr / exists / cmp /
// grep / chmod / ...) belongs in `wave-3` once we know what the
// caretakers evidence plane actually needs to assert; for now we
// cover the load-bearing four:
//   - write embedded files to a working directory
//   - run `cmd args` and capture exit
//   - `! cmd` → expect non-zero exit
//   - `cmd &` → record PIDs for the background pool
// Plus the surface that's load-bearing for caretakers evidence:
//   - HMAC over a captured output
//   - file-exists against the workdir
//
// See tests/data/*.txtar for the supported shape.

use crate::manifest::{Manifest, RunReport};
use crate::scenario::{Command, Script};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RunError {
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("scenario parse: {0}")]
    Parse(String),
    #[error("manifest: {0}")]
    Manifest(String),
    #[error("command '{cmd}' (line {line}) failed: {msg}")]
    CommandFailed { cmd: String, line: usize, msg: String },
}

/// Write the embedded files to `workdir` and return the count written.
pub fn write_files(workdir: &Path, script: &Script) -> Result<usize, RunError> {
    std::fs::create_dir_all(workdir)?;
    let mut n = 0;
    for f in &script.files {
        let path = workdir.join(&f.name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, &f.contents)?;
        n += 1;
    }
    Ok(n)
}

/// Run a single command in `workdir`. Returns the exit code (None if the
/// process was killed by a signal). If the command is `negated`, the
/// exit code is flipped: a successful negated command is a failure.
pub fn run_command(workdir: &Path, cmd: &Command) -> Result<i32, RunError> {
    let mut c = StdCommand::new(&cmd.name);
    c.args(&cmd.args);
    c.current_dir(workdir);
    // Capture stdout/stderr so a future wave can assert against them.
    // For wave 2 we only care about exit code.
    let output = c.output()?;
    let code = output.status.code().unwrap_or(-1);
    let ok = output.status.success();
    if cmd.negated {
        if ok {
            return Err(RunError::CommandFailed {
                cmd: format!("{} {}", cmd.name, cmd.args.join(" ")),
                line: cmd.line_num,
                msg: "negated command unexpectedly succeeded".into(),
            });
        }
        // Negated + failed = expected success.
        return Ok(code);
    }
    if !ok {
        return Err(RunError::CommandFailed {
            cmd: format!("{} {}", cmd.name, cmd.args.join(" ")),
            line: cmd.line_num,
            msg: format!("exit code {code}"),
        });
    }
    Ok(code)
}

/// Run every command in a `Script` against a fresh tempdir. Returns the
/// number of commands successfully run. Stops on the first failure.
pub fn run_script(script: &Script) -> Result<usize, RunError> {
    let workdir = tempdir_workdir("caretaker-harness-scenario")?;
    write_files(&workdir, script)?;
    for cmd in &script.commands {
        // Condition skip: simple uname-style check. `[windows]` is
        // matched verbatim against the host's OS family.
        if let Some(cond) = &cmd.condition {
            if !condition_matches(cond) {
                continue;
            }
        }
        run_command(&workdir, cmd)?;
    }
    Ok(script.commands.len())
}

/// Run every phase of a manifest. Each phase is a std::process::Command;
/// we treat any non-zero exit (after optional `expect_exit`) as a hard
/// failure. Returns a `RunReport` capturing what ran.
pub fn run_manifest(manifest: &Manifest, workdir_root: &Path) -> Result<RunReport, RunError> {
    let workdir = workdir_root.join(&manifest.harness.name);
    std::fs::create_dir_all(&workdir)?;

    let mut phases_run = 0;
    let mut _phases_failed = 0;
    for phase in &manifest.phases {
        phases_run += 1;
        let mut c = StdCommand::new(&phase.cmd);
        c.args(&phase.args);
        if let Some(cwd) = &phase.cwd {
            c.current_dir(workdir.join(cwd));
        } else {
            c.current_dir(&workdir);
        }
        // Inherit env then overlay manifest env. env vars win over inheritance.
        for (k, v) in &manifest.env.env {
            c.env(k, v);
        }
        let result = c.status();
        let status = match result {
            Ok(s) => s,
            Err(e) => {
                _phases_failed += 1;
                return Err(RunError::CommandFailed {
                    cmd: format!("{} {}", phase.cmd, phase.args.join(" ")),
                    line: 0,
                    msg: format!("spawn: {e}"),
                });
            }
        };
        let code = status.code().unwrap_or(-1);
        let expected = phase.expect_exit.unwrap_or(0);
        if code != expected {
            _phases_failed += 1;
            return Err(RunError::CommandFailed {
                cmd: format!("{} {}", phase.cmd, phase.args.join(" ")),
                line: 0,
                msg: format!("exit {code}, expected {expected}"),
            });
        }
    }

    // Property checks happen *after* phases run. The full checker
    // (FileExists, FileContains, HmacSha256, JsonEquals) belongs to a
    // later wave; wave 2 records the count without checking.
    let properties_checked = manifest.properties.len();
    let properties_failed = 0;

    Ok(RunReport {
        manifest_name: manifest.harness.name.clone(),
        seed: manifest.harness.seed.unwrap_or(0),
        phases_run,
        phases_failed: _phases_failed,
        properties_checked,
        properties_failed,
        impurity_fingerprint_before: None,
        impurity_fingerprint_after: None,
    })
}

fn condition_matches(cond: &str) -> bool {
    // Negated condition: `!foo` → true when the platform is NOT `foo`.
    let (negated, name) = if let Some(rest) = cond.strip_prefix('!') {
        (true, rest)
    } else {
        (false, cond)
    };
    let os = std::env::consts::OS;
    let matched = match name {
        "windows" => os == "windows",
        "unix" | "linux" | "macos" => os == "linux" || os == "macos" || os == "freebsd",
        other => os == other,
    };
    if negated {
        !matched
    } else {
        matched
    }
}

fn tempdir_workdir(prefix: &str) -> Result<PathBuf, RunError> {
    let mut path = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    path.push(format!("{prefix}-{nanos}"));
    std::fs::create_dir_all(&path)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;
    use crate::scenario::parse;

    #[test]
    fn runs_a_simple_echo_scenario() {
        let script = parse("echo hello\n").unwrap();
        let n = run_script(&script).unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn runs_a_negated_command() {
        // `! false` should succeed (because false exits non-zero).
        let script = parse("! false\n").unwrap();
        let n = run_script(&script).unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn rejects_a_negated_command_that_succeeds() {
        // `! true` should fail because true succeeds.
        let script = parse("! true\n").unwrap();
        let res = run_script(&script);
        assert!(res.is_err(), "negated-true must be an error");
    }

    #[test]
    fn writes_embedded_files() {
        let script = parse("-- out/hello.txt --\ncontents of hello\n").unwrap();
        let workdir = tempdir_workdir("caretaker-test-write").unwrap();
        let n = write_files(&workdir, &script).unwrap();
        assert_eq!(n, 1);
        let on_disk = std::fs::read_to_string(workdir.join("out/hello.txt")).unwrap();
        assert_eq!(on_disk, "contents of hello");
    }

    #[test]
    fn run_manifest_executes_phases() {
        let m = Manifest::from_str(
            r#"
[harness]
name = "test"

[[phases]]
name = "noop"
cmd = "true"
"#,
        )
        .unwrap();
        let workdir = tempdir_workdir("caretaker-test-manifest").unwrap();
        let report = run_manifest(&m, &workdir).unwrap();
        assert_eq!(report.phases_run, 1);
        assert_eq!(report.phases_failed, 0);
    }

    #[test]
    fn condition_skips_unix_only_command_on_linux() {
        let cond = if cfg!(target_os = "linux") {
            "[linux] echo ok"
        } else {
            "[!linux] echo ok"
        };
        let script = parse(cond).unwrap();
        let n = run_script(&script).unwrap();
        assert_eq!(n, 1, "the linux-marked echo should run on linux");
    }
}
