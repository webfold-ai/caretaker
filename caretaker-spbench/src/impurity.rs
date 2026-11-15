// spbench/src/impurity.rs — fluke-style impurity log.
//
// Concept lifted from antithesishq/fluke (MIT). The lifted code itself
// is Nix-specific (it patches Nix to log impurities during a build), so
// we lift only the *idea*: a deterministic hash over the inputs that
// affect a run, persisted alongside the run, compared across runs to
// surface what changed between an old measurement and a new one.
//
// What fluke does:
//   1. Patch Nix to emit a structured impurity log (file reads, env
//      accesses, network calls, mtime reads).
//   2. Hash the log; treat the hash as a content-addressed cache key.
//   3. Compare hashes across evaluations to detect "did anything the
//      build depends on change".
//
// What spbench needs:
//   1. A list of inputs that affect a bench run (env vars, dep mtimes,
//      binary hash, kernel version, CPU frequency, file descriptors,
//      git HEAD).
//   2. A deterministic hash over those inputs.
//   3. A diff between two ImpurityFingerprints so a regression alert
//      can say "the only thing that changed between run N and run N+1
//      was /usr/lib/libcrypto.so.1.1 → .1.2" instead of "regression!".
//
// We deliberately do NOT cover the entire fluke surface (which is the
// size of Nix's evaluation graph); we cover the surface a single
// `spbench run` actually depends on. See THIRD-PARTY-NOTICES for the
// audit.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

/// A single impurity observation: a named input + its current value.
/// BTreeMap (not HashMap) so the JSON / term representation is
/// deterministic across runs.
pub type Impurities = BTreeMap<String, ImpurityValue>;

/// A typed impurity value. Flattens the runtime "stringly-typed" trap:
/// every kind of impurity has a distinct variant so the diff can say
/// what changed without string-matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum ImpurityValue {
    /// A file's mtime (nanoseconds since UNIX_EPOCH).
    FileMtime { path: String, mtime_ns: u64 },
    /// A file's content hash. SHA-256 hex.
    FileHash { path: String, sha256: String },
    /// An environment variable.
    EnvVar { name: String, value: Option<String> },
    /// A kernel / OS identifier (`uname -r`).
    Kernel { release: String },
    /// The CPU model + current frequency, if available.
    Cpu { model: String, freq_mhz: Option<u32> },
    /// The hash of the binary under test.
    BinaryHash { path: String, sha256: String },
    /// The git HEAD commit, if applicable.
    GitHead { commit: String },
}

/// The deterministic content hash of an impurity map. Same inputs =
/// same hash, byte for byte. Fluke does the same over its impurity log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpurityFingerprint {
    pub hex: String,
    pub inputs: Impurities,
}

impl ImpurityFingerprint {
    /// Compute the fingerprint over `inputs`. Stable ordering is
    /// guaranteed by `BTreeMap`.
    pub fn compute(inputs: Impurities) -> Self {
        let mut hasher = Sha256::new();
        // We hash a canonical JSON encoding (the serde representation of
        // Impurities, which is already BTreeMap-backed → sorted keys).
        let json = serde_json::to_vec(&inputs).unwrap_or_default();
        hasher.update(&json);
        let digest = hasher.finalize();
        Self {
            hex: hex_encode(&digest),
            inputs,
        }
    }

    /// Diff two fingerprints. Returns the set of inputs that changed.
    /// This is the report a regression alert shows alongside the
    /// measurement; fluke's same idea over its impurity log.
    pub fn diff(&self, other: &ImpurityFingerprint) -> ImpurityDiff {
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();

        for (k, v) in &other.inputs {
            match self.inputs.get(k) {
                None => added.push((k.clone(), v.clone())),
                Some(prev) if prev != v => changed.push((k.clone(), prev.clone(), v.clone())),
                _ => {}
            }
        }
        for (k, v) in &self.inputs {
            if !other.inputs.contains_key(k) {
                removed.push((k.clone(), v.clone()));
            }
        }

        ImpurityDiff {
            from: self.hex.clone(),
            to: other.hex.clone(),
            changed,
            added,
            removed,
        }
    }
}

/// The result of diffing two fingerprints. `changed` is the load-bearing
/// field for regression alerts — every entry is one input that flipped
/// between the two runs.
#[derive(Debug, Clone)]
pub struct ImpurityDiff {
    pub from: String,
    pub to: String,
    pub changed: Vec<(String, ImpurityValue, ImpurityValue)>,
    pub added: Vec<(String, ImpurityValue)>,
    pub removed: Vec<(String, ImpurityValue)>,
}

impl ImpurityDiff {
    /// True iff no inputs changed between the two fingerprints.
    pub fn is_empty(&self) -> bool {
        self.changed.is_empty() && self.added.is_empty() && self.removed.is_empty()
    }

    /// A one-line human-readable summary suitable for an alert body.
    pub fn summary(&self) -> String {
        if self.is_empty() {
            return format!("impurities identical ({})", &self.from[..12]);
        }
        let mut parts = Vec::new();
        for (k, _, _) in &self.changed {
            parts.push(format!("Δ{k}"));
        }
        for (k, _) in &self.added {
            parts.push(format!("+{k}"));
        }
        for (k, _) in &self.removed {
            parts.push(format!("-{k}"));
        }
        format!("{} → {} : {}", &self.from[..12], &self.to[..12], parts.join(", "))
    }
}

// ── Collectors ───────────────────────────────────────────────

/// Record an env var. `None` value means the var is unset.
pub fn env_var(name: &str) -> (String, ImpurityValue) {
    (
        format!("env:{name}"),
        ImpurityValue::EnvVar {
            name: name.to_string(),
            value: std::env::var(name).ok(),
        },
    )
}

/// Record a file's mtime. Missing files get a sentinel zero mtime so
/// they show up in the diff.
pub fn file_mtime(path: &Path) -> (String, ImpurityValue) {
    let path_str = path.display().to_string();
    let mtime_ns = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (
        format!("mtime:{path_str}"),
        ImpurityValue::FileMtime {
            path: path_str,
            mtime_ns,
        },
    )
}

/// Record a file's content hash. Hashes zero bytes for missing files.
pub fn file_hash(path: &Path) -> (String, ImpurityValue) {
    let path_str = path.display().to_string();
    let sha256 = match fs::read(path) {
        Ok(bytes) => {
            let mut h = Sha256::new();
            h.update(&bytes);
            hex_encode(&h.finalize())
        }
        Err(_) => "0".repeat(64),
    };
    (
        format!("hash:{path_str}"),
        ImpurityValue::FileHash {
            path: path_str,
            sha256,
        },
    )
}

/// Record the kernel release (`uname -r`). Falls back to the
/// `/proc/sys/kernel/osrelease` content if `uname` isn't on PATH.
pub fn kernel_release() -> (String, ImpurityValue) {
    let release = std::process::Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| {
            fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string())
        });
    ("kernel:release".to_string(), ImpurityValue::Kernel { release })
}

/// Record the binary's own content hash. Useful to detect when
/// `spbench` itself changed between two runs (and therefore the
/// measurement noise floor shifted).
pub fn binary_hash(path: &Path) -> (String, ImpurityValue) {
    file_hash(path)
}

// ── Helpers ──────────────────────────────────────────────────

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

// ── Tests ─────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_deterministic() {
        let mut a = BTreeMap::new();
        a.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("bar".to_string()),
            },
        );
        let mut b = BTreeMap::new();
        b.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("bar".to_string()),
            },
        );
        let fa = ImpurityFingerprint::compute(a);
        let fb = ImpurityFingerprint::compute(b);
        assert_eq!(fa.hex, fb.hex, "same inputs must produce same fingerprint");
    }

    #[test]
    fn fingerprint_changes_with_value() {
        let mut a = BTreeMap::new();
        a.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("bar".to_string()),
            },
        );
        let mut b = BTreeMap::new();
        b.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("baz".to_string()),
            },
        );
        let fa = ImpurityFingerprint::compute(a);
        let fb = ImpurityFingerprint::compute(b);
        assert_ne!(
            fa.hex, fb.hex,
            "different values must produce different fingerprints"
        );
        let d = fa.diff(&fb);
        assert_eq!(d.changed.len(), 1, "exactly one impurity changed: {d:?}");
        assert!(d.changed[0].0.contains("env:FOO"));
    }

    #[test]
    fn diff_detects_added_removed() {
        let mut a = BTreeMap::new();
        a.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("1".to_string()),
            },
        );
        let mut b = BTreeMap::new();
        b.insert(
            "env:BAR".to_string(),
            ImpurityValue::EnvVar {
                name: "BAR".to_string(),
                value: Some("2".to_string()),
            },
        );
        let fa = ImpurityFingerprint::compute(a);
        let fb = ImpurityFingerprint::compute(b);
        let d = fa.diff(&fb);
        assert!(d.added.iter().any(|(k, _)| k.contains("BAR")));
        assert!(d.removed.iter().any(|(k, _)| k.contains("FOO")));
        assert!(d.changed.is_empty());
    }

    #[test]
    fn env_var_collector_reads_current_env() {
        std::env::set_var("SPBENCH_IMPURITY_TEST", "hello");
        let (k, v) = env_var("SPBENCH_IMPURITY_TEST");
        assert_eq!(k, "env:SPBENCH_IMPURITY_TEST");
        match v {
            ImpurityValue::EnvVar { value, .. } => assert_eq!(value.as_deref(), Some("hello")),
            _ => panic!("wrong variant"),
        }
        std::env::remove_var("SPBENCH_IMPURITY_TEST");
    }

    #[test]
    fn missing_file_hash_is_zero_string() {
        let path = Path::new("/nonexistent/path/should/not/exist/anywhere");
        let (k, v) = file_hash(path);
        match v {
            ImpurityValue::FileHash { sha256, .. } => {
                assert_eq!(sha256, "0".repeat(64), "missing file → zero hash sentinel");
            }
            _ => panic!("wrong variant"),
        }
        assert!(k.starts_with("hash:"));
    }

    #[test]
    fn kernel_release_collector_returns_something() {
        let (k, v) = kernel_release();
        assert_eq!(k, "kernel:release");
        if let ImpurityValue::Kernel { release } = v {
            assert!(!release.is_empty(), "kernel release should not be empty");
        } else {
            panic!("wrong variant");
        }
    }

    #[test]
    fn diff_summary_handles_identical() {
        let mut a = BTreeMap::new();
        a.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("bar".to_string()),
            },
        );
        let fa = ImpurityFingerprint::compute(a.clone());
        let fb = ImpurityFingerprint::compute(a);
        let d = fa.diff(&fb);
        assert!(d.is_empty());
        assert!(d.summary().contains("identical"));
    }

    #[test]
    fn diff_summary_includes_changed_keys() {
        let mut a = BTreeMap::new();
        a.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("1".to_string()),
            },
        );
        a.insert(
            "env:BAR".to_string(),
            ImpurityValue::EnvVar {
                name: "BAR".to_string(),
                value: Some("2".to_string()),
            },
        );
        let mut b = BTreeMap::new();
        b.insert(
            "env:FOO".to_string(),
            ImpurityValue::EnvVar {
                name: "FOO".to_string(),
                value: Some("9".to_string()),
            },
        );
        // b does NOT have env:BAR → it shows up under 'removed'.
        let fa = ImpurityFingerprint::compute(a);
        let fb = ImpurityFingerprint::compute(b);
        let d = fa.diff(&fb);
        let s = d.summary();
        assert!(s.contains("Δenv:FOO"), "summary should mention changed key: {s}");
        assert!(s.contains("-env:BAR"), "summary should mention removed key: {s}");
    }
}
