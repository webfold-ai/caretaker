// caretaker-harness/src/manifest.rs — bombadil-style TOML manifest.
//
// Shape inspired by bombadil's declarative config patterns (phases a
// runner executes in order, properties asserted across phases, an
// impurity log toggle). NO code is lifted from bombadil itself —
// bombadil's published surface is a property-based UI fuzzer
// (lib/bombadil/{antithesis,driver,fuzzer,render,runner,specification,
//  tree}.rs), not a phase runner. Lifting its manifest format would
// require lifting its `Runner` types wholesale, which depend on
// `antithesis_sdk::assert` and the LTL evaluator; that's out of scope
// for what caretaker-harness needs.
//
// The TOML schema here is purpose-built for the caretaker / spbench /
// faultbox plane. See `tests/data/*.manifest.toml` for examples.

use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    #[serde(default)]
    pub harness: HarnessBlock,
    #[serde(default)]
    pub env: EnvBlock,
    #[serde(default)]
    pub phases: Vec<Phase>,
    #[serde(default)]
    pub properties: Vec<Property>,
    #[serde(default)]
    pub scenario_glob: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HarnessBlock {
    pub name: String,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub impurity_log: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct EnvBlock {
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MountSpec {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Phase {
    pub name: String,
    pub cmd: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub expect_exit: Option<i32>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct Property {
    pub name: String,
    pub check: PropertyCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind")]
pub enum PropertyCheck {
    /// A path must exist after the phases run.
    #[serde(rename = "file-exists")]
    FileExists { path: String },
    /// A grep-equivalent: every line of `pattern` must appear in `path`.
    /// proptest-style shrinker would split a multi-line pattern into
    /// individual lines; caretaker-harness ships the strict version first.
    #[serde(rename = "file-contains")]
    FileContains { path: String, pattern: String },
    /// An HMAC of `body` (UTF-8) with `secret` (hex) matches `expected`.
    #[serde(rename = "hmac-sha256")]
    HmacSha256 {
        body: String,
        secret_hex: String,
        expected_hex: String,
    },
    /// `value` parses as JSON equal to `path`'s content.
    #[serde(rename = "json-equals")]
    JsonEquals { value: String, path: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunReport {
    pub manifest_name: String,
    pub seed: u64,
    pub phases_run: usize,
    pub phases_failed: usize,
    pub properties_checked: usize,
    pub properties_failed: usize,
    pub impurity_fingerprint_before: Option<String>,
    pub impurity_fingerprint_after: Option<String>,
}

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("manifest I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("manifest parse: {0}")]
    Parse(#[from] toml::de::Error),
}

impl Manifest {
    pub fn from_path(path: &Path) -> Result<Self, ManifestError> {
        let text = std::fs::read_to_string(path)?;
        Self::from_str(&text)
    }

    // Allow `from_str` despite the clippy lint: the name is intentional (it's the
    // canonical name for TOML parsing, and a manual `FromStr` impl would be more
    // code than this 1-liner deserves).
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(text: &str) -> Result<Self, ManifestError> {
        Ok(toml::from_str(text)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
[harness]
name = "pr-triage-evidence"
seed = 42
impurity_log = true
timeout_secs = 60

[env]
env = { RUSTFLAGS = "--cfg loom", RUST_BACKTRACE = "1" }

[[phases]]
name = "build"
cmd = "cargo"
args = ["build", "-p", "caretakerd", "--release"]

[[phases]]
name = "spinup"
cmd = "caretakerd"
args = ["--port", "27554"]

[[properties]]
name = "events_jsonl_exists"
check = { kind = "file-exists", path = "/tmp/caretakerd/events.jsonl" }

[[properties]]
name = "hmac_verifies_for_first_event"
check = { kind = "hmac-sha256", body = "hello", secret_hex = "00", expected_hex = "00" }
"#;

    #[test]
    fn parses_full_manifest() {
        let m = Manifest::from_str(EXAMPLE).unwrap();
        assert_eq!(m.harness.name, "pr-triage-evidence");
        assert_eq!(m.harness.seed, Some(42));
        assert!(m.harness.impurity_log);
        assert_eq!(
            m.env.env.get("RUSTFLAGS").map(|s| s.as_str()),
            Some("--cfg loom")
        );
        assert_eq!(m.phases.len(), 2);
        assert_eq!(m.phases[0].name, "build");
        assert_eq!(m.phases[1].cmd, "caretakerd");
        assert_eq!(m.properties.len(), 2);
        match &m.properties[1].check {
            PropertyCheck::HmacSha256 {
                body,
                secret_hex,
                expected_hex,
            } => {
                assert_eq!(body, "hello");
                assert_eq!(secret_hex, "00");
                assert_eq!(expected_hex, "00");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn empty_manifest_is_valid() {
        let m = Manifest::from_str("").unwrap();
        assert_eq!(m.harness.name, "");
        assert_eq!(m.phases.len(), 0);
        assert_eq!(m.properties.len(), 0);
    }

    #[test]
    fn rejects_malformed_toml() {
        assert!(Manifest::from_str("[[not a manifest").is_err());
    }

    #[test]
    fn round_trip_through_toml() {
        let m = Manifest::from_str(EXAMPLE).unwrap();
        let s = toml::to_string(&m).unwrap();
        let m2 = Manifest::from_str(&s).unwrap();
        assert_eq!(m, m2);
    }
}
