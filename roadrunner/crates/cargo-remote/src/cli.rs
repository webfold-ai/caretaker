// SPDX-License-Identifier: MIT
// Copyright (c) 2018 Sebastian Geisler (upstream cargo-remote); rewritten for roadrunner, see UPSTREAM.md.

//! Arguments and the run. Derived from upstream `src/main.rs` (`Opts::Remote`, `RemoteOpts`):
//! the flag names that still mean something are kept (`-r/--remote`, `--manifest-path`,
//! `-b/--build-env`, `--no-copy-lock`); the ssh/rsync/rustup ones are refused with the reason,
//! never silently ignored.

use std::path::PathBuf;
use std::time::Duration;

use lease_client_iotadb::{read_key_file, IotadbConfig, IotadbLeaseClient};

use crate::config::{Config, Remote};
use crate::driver::{self, Budget, IotadbTransport};
use crate::machine::State;
use crate::source;

pub const USAGE: &str = "\
usage: cargo remote [OPTIONS] [--] <cargo command> [cargo args...]

Runs `cargo <command> <args>` on a roadrunner lore-runner at the commit checked out here.

  -r, --remote <NAME>       remote from .cargo-remote.yaml / ~/.config/cargo-remote/cargo-remote.yaml (default: first)
      --manifest-path <P>   Cargo.toml whose directory is the job's subdir (default: ./Cargo.toml)
  -b, --build-env <K=V ..>  environment for the job, space separated, repeatable (default none: env is part of the cache key)
      --executor <KIND>     override the remote's executor (microvm, oci, box-slot, ...)
      --image <NAME>        override the remote's image
      --timeout <SECS>      override the remote's timeout
      --commit <SHA>        build this commit; skips the clean-and-pushed checks
      --print-spec          print the JobSpec JSON and exit without submitting
      --no-copy-lock        accepted; nothing is copied back (the job builds a commit)

exit status: 0 job succeeded; the job's code (1..=255) when it failed; 2 usage, config or source refused;
3 transport error or an unverified result; 124 no result within the timeout.";

/// Parsed arguments.
#[derive(Debug, Default, PartialEq)]
pub struct Opts {
    pub remote: Option<String>,
    pub manifest_path: Option<PathBuf>,
    pub build_env: Vec<String>,
    pub executor: Option<String>,
    pub image: Option<String>,
    pub timeout: Option<u64>,
    pub commit: Option<String>,
    pub print_spec: bool,
    pub cargo: Vec<String>,
}

/// Bad arguments, config or source: exit 2.
#[derive(Debug, wirefold::Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Refused(String),
}

/// Upstream flags that have no meaning without ssh and rsync, and why.
const DROPPED: &[(&str, &str)] = &[
    (
        "-H",
        "an ssh host; the remote is a lore-runner queue in the config",
    ),
    (
        "--remote-host",
        "an ssh host; the remote is a lore-runner queue in the config",
    ),
    ("-p", "an ssh port; there is no ssh"),
    ("--remote-ssh-port", "an ssh port; there is no ssh"),
    ("-t", "a remote temp dir; the executor owns its work dir"),
    (
        "--remote-temp-dir",
        "a remote temp dir; the executor owns its work dir",
    ),
    (
        "-e",
        "a shell profile; the executor's image is the environment",
    ),
    (
        "--env",
        "a shell profile; the executor's image is the environment",
    ),
    ("-d", "rustup default; the toolchain is the image's"),
    (
        "--rustup-default",
        "rustup default; the toolchain is the image's",
    ),
    (
        "-h",
        "transfer hidden files; the job builds the commit, so every tracked file is there",
    ),
    (
        "--transfer-hidden",
        "transfer hidden files; the job builds the commit, so every tracked file is there",
    ),
    (
        "-c",
        "copy target/ back: not delivered (artifacts come back by digest, not by rsync)",
    ),
    (
        "--copy-back",
        "copy target/ back: not delivered (artifacts come back by digest, not by rsync)",
    ),
];

/// Parse `args` (without the program name). `cargo remote ...` passes `remote` first; it is skipped.
pub fn parse(args: &[String]) -> Result<Opts, CliError> {
    let mut o = Opts::default();
    let mut it = args.iter().peekable();
    if it.peek().map(|a| a.as_str()) == Some("remote") {
        it.next();
    }
    let need = |it: &mut std::iter::Peekable<std::slice::Iter<'_, String>>, flag: &str| {
        it.next()
            .cloned()
            .ok_or_else(|| CliError::Usage(format!("{flag} needs a value")))
    };
    while let Some(a) = it.next() {
        let a = a.as_str();
        if let Some((_, why)) = DROPPED
            .iter()
            .find(|(f, _)| *f == a || a.starts_with(&format!("{f}=")))
        {
            return Err(CliError::Usage(format!(
                "{a} is not supported in this fork: {why}"
            )));
        }
        match a {
            "--help" => return Err(CliError::Usage("help".into())),
            "-r" | "--remote" => o.remote = Some(need(&mut it, a)?),
            "--manifest-path" => o.manifest_path = Some(PathBuf::from(need(&mut it, a)?)),
            "-b" | "--build-env" => o
                .build_env
                .extend(need(&mut it, a)?.split_whitespace().map(str::to_owned)),
            "--executor" => o.executor = Some(need(&mut it, a)?),
            "--image" => o.image = Some(need(&mut it, a)?),
            "--timeout" => {
                let v = need(&mut it, a)?;
                o.timeout = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("--timeout {v}: not seconds")))?,
                );
            }
            "--commit" => o.commit = Some(need(&mut it, a)?),
            "--print-spec" => o.print_spec = true,
            "--no-copy-lock" => {}
            "--" => {
                o.cargo.extend(it.by_ref().cloned());
                break;
            }
            _ if a.starts_with('-') => return Err(CliError::Usage(format!("unknown option {a}"))),
            _ => {
                o.cargo.push(a.to_owned());
                o.cargo.extend(it.by_ref().cloned());
                break;
            }
        }
    }
    if o.cargo.is_empty() {
        return Err(CliError::Usage("no cargo command".into()));
    }
    // No default environment (upstream defaulted to RUST_BACKTRACE=1): the job env is part of
    // cargo-reapi's action key, so any default variable turns every warm-cache lookup into a miss
    // (measured on the build node 2026-12-12 03:11-03:12Z: env [] 51 hits / 0 misses, RUST_BACKTRACE=1 0 / 51).
    Ok(o)
}

/// Apply the flag overrides to the chosen remote (flags win, as upstream).
pub fn effective_remote(mut r: Remote, o: &Opts) -> Remote {
    if let Some(e) = &o.executor {
        r.executor.clone_from(e);
    }
    if let Some(i) = &o.image {
        r.image = Some(i.clone());
    }
    if let Some(t) = o.timeout {
        r.timeout_secs = t;
    }
    r
}

fn key_path(env: &str, cfg: Option<&String>) -> Option<String> {
    std::env::var(env)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| cfg.cloned())
}

/// Do the whole run; returns the exit status.
pub async fn run(o: Opts) -> Result<u8, CliError> {
    use wirefold::Validate;
    let manifest_dir = match &o.manifest_path {
        Some(p) => p
            .parent()
            .map(|d| {
                if d.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    d.to_path_buf()
                }
            })
            .unwrap_or_else(|| PathBuf::from(".")),
        None => PathBuf::from("."),
    };
    let src = source::discover(&manifest_dir, o.commit.as_deref())
        .map_err(|e| CliError::Refused(e.to_string()))?;
    let cfg = Config::load(&src.repo_root).map_err(|e| CliError::Refused(e.to_string()))?;
    let remote = cfg.pick(o.remote.as_deref()).ok_or_else(|| {
        CliError::Refused(match &o.remote {
            Some(n) => format!("no remote named {n:?} in {:?}", cfg.files),
            None => "no remote configured (.cargo-remote.yaml or ~/.config/cargo-remote/cargo-remote.yaml)".to_owned(),
        })
    })?;
    let remote = effective_remote(remote, &o);
    remote
        .validate()
        .map_err(|e| CliError::Refused(format!("remote {:?}: {e:?}", remote.name)))?;
    // executor-microvm refuses a source subdir (validate_spec); say so here instead of after a queue round trip.
    if remote.executor == "microvm" && !src.subdir.is_empty() {
        return Err(CliError::Refused(format!(
            "the microvm executor builds the repository root only; run from {} (or use --manifest-path {}/Cargo.toml), not from {:?}",
            src.repo_root.display(),
            src.repo_root.display(),
            src.subdir
        )));
    }
    let spec = crate::job_spec(&remote, &src, &o.cargo, &o.build_env);
    if o.print_spec {
        println!(
            "{}",
            serde_json::to_string_pretty(&spec).map_err(|e| CliError::Refused(e.to_string()))?
        );
        return Ok(0);
    }
    let key_file =
        key_path("LORE_SIGNING_KEY_FILE", remote.signing_key_file.as_ref()).ok_or_else(|| {
            CliError::Refused(
                "no signing key file: set signing_key_file or LORE_SIGNING_KEY_FILE".into(),
            )
        })?;
    let signing_key = read_key_file(&key_file)
        .map_err(CliError::Refused)?
        .into_bytes();
    let mut cfg = IotadbConfig::new(
        remote.iotadb_addr.clone(),
        remote.task_queue.clone(),
        signing_key,
    );
    if let Some(k) = key_path(
        lease_client_iotadb::ENV_KEY_FILE,
        remote.iotadb_key_file.as_ref(),
    ) {
        cfg = cfg.with_key(read_key_file(&k).map_err(CliError::Refused)?);
    }
    let interval = Duration::from_millis(remote.poll_interval_ms);
    let budget = Budget::from_timeout(
        Duration::from_secs(remote.timeout_secs) + Duration::from_secs(60),
        interval,
    );
    eprintln!(
        "cargo-remote: job {} -> {} queue {:?} executor {} image {} commit {} subdir {:?}",
        spec.job_id,
        remote.iotadb_addr,
        remote.task_queue,
        spec.executor,
        spec.image,
        src.commit,
        src.subdir
    );
    let out = driver::drive(&IotadbTransport(IotadbLeaseClient::new(cfg)), &spec, budget).await;
    if let Some(r) = &out.result {
        if let Some(tail) = r.output.as_ref().and_then(|o| o.stdout_tail.as_deref()) {
            println!("{tail}");
        }
        for a in r.output.iter().flat_map(|o| &o.artifacts) {
            eprintln!("cargo-remote: artifact {} {} {}", a.kind, a.digest, a.uri);
        }
    }
    let what = match out.state {
        State::Succeeded => "succeeded".to_owned(),
        State::JobFailed => format!("failed: {:?}", out.result.as_ref().map(|r| &r.outcome)),
        State::TimedOut => format!(
            "no result after {} polls (a timeout is a failure)",
            out.polls
        ),
        State::TransportError => "transport error or unverified result".to_owned(),
        s => format!("ended in {s:?}"),
    };
    eprintln!(
        "cargo-remote: job {} {what}; trace [{}]; exit {}",
        spec.job_id,
        compact_trace(&out.trace),
        out.exit
    );
    Ok(out.exit)
}

/// `[ValidateOk, SubmitOk, PollEmpty x51, PollSucceeded]`: repeated events run-length encoded.
#[must_use]
pub fn compact_trace(trace: &[crate::machine::Event]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < trace.len() {
        let n = trace[i..].iter().take_while(|e| **e == trace[i]).count();
        parts.push(if n > 1 {
            format!("{:?} x{n}", trace[i])
        } else {
            format!("{:?}", trace[i])
        });
        i += n;
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn cargo_subcommand_form() {
        let o = parse(&a(&[
            "remote",
            "-r",
            "build-node",
            "build",
            "--release",
            "-p",
            "x",
        ]))
        .unwrap();
        assert_eq!(o.remote.as_deref(), Some("build-node"));
        assert_eq!(o.cargo, a(&["build", "--release", "-p", "x"]));
        assert!(
            o.build_env.is_empty(),
            "no default env: it would change every cache key"
        );
    }

    #[test]
    fn double_dash_and_overrides() {
        let o = parse(&a(&[
            "--executor",
            "oci",
            "--timeout",
            "60",
            "-b",
            "A=1 B=2",
            "--",
            "test",
            "--",
            "--nocapture",
        ]))
        .unwrap();
        assert_eq!(o.executor.as_deref(), Some("oci"));
        assert_eq!(o.timeout, Some(60));
        assert_eq!(o.build_env, a(&["A=1", "B=2"]));
        assert_eq!(o.cargo, a(&["test", "--", "--nocapture"]));
    }

    #[test]
    fn trace_is_run_length_encoded() {
        use crate::machine::Event::*;
        let t = [
            ValidateOk,
            SubmitOk,
            PollEmpty,
            PollEmpty,
            PollEmpty,
            PollSucceeded,
        ];
        assert_eq!(
            compact_trace(&t),
            "ValidateOk, SubmitOk, PollEmpty x3, PollSucceeded"
        );
        assert_eq!(compact_trace(&[]), "");
    }

    #[test]
    fn ssh_flags_are_refused_with_a_reason() {
        for f in ["-H", "--remote-host", "-c", "--copy-back", "-d", "-t"] {
            let e = parse(&a(&[f, "x", "build"])).unwrap_err().to_string();
            assert!(e.contains("not supported"), "{f}: {e}");
        }
        assert!(parse(&a(&["remote"])).is_err());
    }
}
