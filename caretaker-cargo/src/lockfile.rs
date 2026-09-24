//! Cargo lockfile parsing.
//!
//! Phase 1: read + structural digests only. We do not edit lockfiles
//! directly — the worker runs `cargo update -p … --precise …` and reads
//! the resulting `Cargo.lock` back.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::version::SemVer;
use crate::{CargoError, CargoResult};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Lockfile {
    pub version: u32,
    pub packages: Vec<LockedPackage>,
    /// `metadata` keys — preserved verbatim on rewrite so the lockfile
    /// diff is minimal.
    pub metadata: BTreeMap<String, String>,
}

impl Lockfile {
    pub fn parse(text: &str) -> CargoResult<Self> {
        let raw: RawLockfile =
            toml::from_str(text).map_err(|e| CargoError::LockfileParse(e.message().to_owned()))?;
        let version = raw.version.unwrap_or(4);
        let packages = raw
            .package
            .unwrap_or_default()
            .into_iter()
            .map(LockedPackage::try_from_raw)
            .collect::<CargoResult<Vec<_>>>()?;
        Ok(Lockfile {
            version,
            packages,
            metadata: raw.metadata.unwrap_or_default(),
        })
    }

    pub fn find(&self, name: &str) -> Vec<&LockedPackage> {
        self.packages.iter().filter(|p| p.name == name).collect()
    }

    pub fn find_one(&self, name: &str) -> Option<&LockedPackage> {
        self.packages.iter().find(|p| p.name == name)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: SemVer,
    pub source: Option<String>,
    pub checksum: Option<String>,
    /// `dependencies` is the list of `(name, version)` pairs as recorded
    /// in the lockfile. We don't resolve paths back to crate names here;
    /// that's the planner's job via `cargo metadata`.
    pub dependencies: Vec<LockedDepEdge>,
    /// Optional `replace` indicator — preserved verbatim.
    pub replace: Option<String>,
}

impl LockedPackage {
    fn try_from_raw(r: RawLockedPackage) -> CargoResult<Self> {
        let version_str = r
            .version
            .ok_or_else(|| CargoError::LockfileParse(format!("{} has no version", r.name)))?;
        let version: SemVer = version_str
            .parse()
            .map_err(|_| CargoError::LockfileParse(format!("{} invalid version {version_str}", r.name)))?;
        Ok(LockedPackage {
            name: r.name,
            version,
            source: r.source,
            checksum: r.checksum,
            dependencies: r
                .dependencies
                .unwrap_or_default()
                .into_iter()
                .filter_map(|s| LockedDepEdge::parse(&s))
                .collect(),
            replace: r.replace,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockedDepEdge {
    pub name: String,
    pub version: Option<SemVer>,
}

impl LockedDepEdge {
    pub fn parse(raw: &str) -> Option<Self> {
        let (name, rest) = raw.split_once(' ')?;
        let version = rest.trim_start_matches('@').trim().parse().ok();
        Some(LockedDepEdge {
            name: name.to_owned(),
            version,
        })
    }
}

// ---- raw deserialization shapes (private) -------------------------------

#[derive(Debug, Deserialize)]
struct RawLockfile {
    version: Option<u32>,
    #[serde(default)]
    package: Option<Vec<RawLockedPackage>>,
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct RawLockedPackage {
    name: String,
    version: Option<String>,
    source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Option<Vec<String>>,
    replace: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LOCK: &str = r#"
version = 4

[[package]]
name = "serde"
version = "1.0.217"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "sha256:abc"

[[package]]
name = "telemetry-agent"
version = "0.4.2"
dependencies = ["serde 1.0.217"]
"#;

    #[test]
    fn parses_basic_lock() {
        let l = Lockfile::parse(SAMPLE_LOCK).unwrap();
        assert_eq!(l.version, 4);
        assert_eq!(l.packages.len(), 2);
        assert_eq!(l.find_one("serde").unwrap().version.to_string(), "1.0.217");
    }

    #[test]
    fn parses_dep_edge() {
        let edge = LockedDepEdge::parse("serde 1.0.217").unwrap();
        assert_eq!(edge.name, "serde");
        assert_eq!(edge.version.as_ref().unwrap().to_string(), "1.0.217");
    }

    #[test]
    fn finds_by_name() {
        let l = Lockfile::parse(SAMPLE_LOCK).unwrap();
        assert!(l.find_one("serde").is_some());
        assert!(l.find_one("nonexistent").is_none());
    }
}
