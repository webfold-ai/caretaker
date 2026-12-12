// SPDX-License-Identifier: MIT
// Copyright (c) 2018 Sebastian Geisler (upstream cargo-remote); rewritten for roadrunner, see UPSTREAM.md.

//! Remotes, read through wirefold (`serde_bridge::from_surface(Surface::Yaml, ..)`) and checked with
//! `wirefold::Validate`. Derived from upstream `src/config.rs` (the `Remote` / `PartialRemote` /
//! `Config::get_remote` shape: a list under `remote`, chosen by name or first, flags win over the
//! file). The fields changed: an upstream remote was an ssh host, a port, a temp dir and a shell
//! profile; a remote here is a lore-runner queue.
//!
//! Files, first match wins for a name, project before user:
//! `<workspace root>/.cargo-remote.yaml`, then `$XDG_CONFIG_HOME/cargo-remote/cargo-remote.yaml`
//! (`~/.config/...` when `XDG_CONFIG_HOME` is unset). Upstream read TOML through the `config`
//! crate; wirefold has no TOML surface, so the files are YAML (the block subset wirefold parses).
//!
//! ```yaml
//! remote:
//!   - name: build-node
//!     iotadb_addr: 127.0.0.1:6390
//!     task_queue: tq
//!     executor: microvm
//!     image: vm-8g
//!     repo_url: https://forge.example/org/repo.git
//!     signing_key_file: $XDG_RUNTIME_DIR/lore/signing.key
//!     iotadb_key_file: $XDG_RUNTIME_DIR/lore/runner.key
//!     timeout_secs: 1800
//! ```

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use wirefold::codec::syntax::Surface;
use wirefold::{Validate, ValidationError, ValidationErrors};

/// One lore-runner queue to build on.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Remote {
    #[serde(default)]
    pub name: String,
    /// iotadb RESP address (`host:port`).
    #[serde(default = "default_addr")]
    pub iotadb_addr: String,
    #[serde(default = "default_queue")]
    pub task_queue: String,
    /// Executor kind the job asks for (`microvm`, `oci`, `box-slot`, ...).
    #[serde(default = "default_executor")]
    pub executor: String,
    pub image: Option<String>,
    /// `https://` URL the runner fetches the commit from (through caretaker on the build node).
    pub repo_url: Option<String>,
    /// HMAC key file for the signed spec and result. `LORE_SIGNING_KEY_FILE` wins when set.
    pub signing_key_file: Option<String>,
    /// iotadb access key file. `IOTADB_KEY_FILE` wins when set.
    pub iotadb_key_file: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_interval")]
    pub poll_interval_ms: u64,
    /// `KEY=VALUE` pairs put into the job's environment (upstream `--build-env`).
    #[serde(default)]
    pub env: Vec<String>,
}

fn default_addr() -> String {
    "127.0.0.1:6390".to_owned()
}
fn default_queue() -> String {
    "tq".to_owned()
}
fn default_executor() -> String {
    "microvm".to_owned()
}
const fn default_timeout() -> u64 {
    1800
}
const fn default_interval() -> u64 {
    1000
}

fn fail(errors: &mut ValidationErrors, field: &'static str, code: &'static str, msg: String) {
    errors.add(
        field,
        ValidationError::new(code).with_message(Cow::Owned(msg)),
    );
}

impl Validate for Remote {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();
        if self
            .iotadb_addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .is_none()
        {
            fail(
                &mut errors,
                "iotadb_addr",
                "addr",
                format!("not host:port: {:?}", self.iotadb_addr),
            );
        }
        if self.task_queue.trim().is_empty() {
            fail(&mut errors, "task_queue", "empty", "empty".into());
        }
        if self.executor.trim().is_empty() {
            fail(&mut errors, "executor", "empty", "empty".into());
        }
        if self.image.as_deref().is_none_or(|i| i.trim().is_empty()) {
            fail(
                &mut errors,
                "image",
                "required",
                "required (the executor's image or snapshot name)".into(),
            );
        }
        match self.repo_url.as_deref() {
            Some(u) if u.starts_with("https://") && !u.contains(char::is_whitespace) => {}
            other => fail(
                &mut errors,
                "repo_url",
                "https",
                format!("required, an https:// URL; got {other:?}"),
            ),
        }
        if self.timeout_secs == 0 {
            fail(
                &mut errors,
                "timeout_secs",
                "range",
                "must be at least 1".into(),
            );
        }
        if self.poll_interval_ms == 0 {
            fail(
                &mut errors,
                "poll_interval_ms",
                "range",
                "must be at least 1".into(),
            );
        }
        for kv in &self.env {
            if !kv
                .split_once('=')
                .is_some_and(|(k, _)| !k.is_empty() && !k.contains(char::is_whitespace))
            {
                fail(&mut errors, "env", "pair", format!("not KEY=VALUE: {kv:?}"));
            }
        }
        errors.into_result()
    }
}

#[derive(Debug, Default, Deserialize)]
struct File {
    #[serde(default)]
    remote: Vec<Remote>,
}

/// The remotes from every config file found, project first.
#[derive(Debug, Default)]
pub struct Config {
    pub remotes: Vec<Remote>,
    pub files: Vec<PathBuf>,
}

/// A config file that could not be read or parsed.
#[derive(Debug, wirefold::Error)]
pub enum ConfigError {
    #[error("{path}: {message}")]
    Read { path: String, message: String },
}

impl Config {
    /// Parse one YAML document.
    pub fn parse(text: &str) -> Result<Vec<Remote>, String> {
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        wirefold::serde_bridge::from_surface::<File>(Surface::Yaml, text)
            .map(|f| f.remote)
            .map_err(|e| e.to_string())
    }

    /// Read `<project_dir>/.cargo-remote.yaml` and the user file, in that order.
    pub fn load(project_dir: &Path) -> Result<Self, ConfigError> {
        let user = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|d| d.join("cargo-remote").join("cargo-remote.yaml"));
        let mut cfg = Config::default();
        for path in std::iter::once(project_dir.join(".cargo-remote.yaml")).chain(user) {
            if !path.is_file() {
                continue;
            }
            let text = std::fs::read_to_string(&path).map_err(|e| ConfigError::Read {
                path: path.display().to_string(),
                message: e.to_string(),
            })?;
            let remotes = Self::parse(&text).map_err(|message| ConfigError::Read {
                path: path.display().to_string(),
                message,
            })?;
            cfg.remotes.extend(remotes);
            cfg.files.push(path);
        }
        Ok(cfg)
    }

    /// The remote named `name`, or the first one (upstream `Config::get_remote`).
    #[must_use]
    pub fn pick(&self, name: Option<&str>) -> Option<Remote> {
        match name {
            Some(n) => self.remotes.iter().find(|r| r.name == n).cloned(),
            None => self.remotes.first().cloned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "remote:\n  - name: build-node\n    iotadb_addr: 127.0.0.1:6390\n    executor: microvm\n    image: vm-8g\n    repo_url: https://forge.example/o/r.git\n    timeout_secs: 900\n    env:\n      - RUST_BACKTRACE=1\n";

    #[test]
    fn parses_a_remote_and_fills_defaults() {
        let r = Config::parse(ONE).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, "build-node");
        assert_eq!(r[0].task_queue, "tq");
        assert_eq!(r[0].timeout_secs, 900);
        assert_eq!(r[0].env, vec!["RUST_BACKTRACE=1".to_owned()]);
        assert!(r[0].validate().is_ok());
    }

    #[test]
    fn validation_names_every_bad_field() {
        let mut r = Config::parse(ONE).unwrap().remove(0);
        r.repo_url = Some("ssh://x".into());
        r.iotadb_addr = "nohost".into();
        r.env = vec!["=x".into()];
        let msg = format!("{:?}", r.validate().unwrap_err());
        for f in ["repo_url", "iotadb_addr", "env"] {
            assert!(msg.contains(f), "{f} missing from {msg}");
        }
    }

    #[test]
    fn pick_by_name_or_first() {
        let cfg = Config {
            remotes: Config::parse(ONE).unwrap(),
            files: vec![],
        };
        assert_eq!(cfg.pick(None).unwrap().name, "build-node");
        assert!(cfg.pick(Some("other")).is_none());
    }
}
