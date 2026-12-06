//! Semver primitives + bump-decision logic. The smallest semver (semver.org):
//! `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`. We only honour the first three
//! sections — `release-plz` does the same.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

/// A SemVer version triple. We don't track pre-release identifiers or
/// build metadata; caretakers' convention is `MAJOR.MINOR.PATCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    pub const ZERO: SemVer = SemVer {
        major: 0,
        minor: 0,
        patch: 0,
    };

    pub fn parse(s: &str) -> Result<Self, VersionError> {
        let s = s.trim().trim_start_matches('v');
        let mut parts = s.split('.');
        let major = parts
            .next()
            .ok_or(VersionError::Empty)?
            .parse::<u64>()
            .map_err(|e| VersionError::InvalidComponent {
                component: "major",
                error: e.to_string(),
            })?;
        let minor = parts
            .next()
            .ok_or(VersionError::MissingMinor)?
            .parse::<u64>()
            .map_err(|e| VersionError::InvalidComponent {
                component: "minor",
                error: e.to_string(),
            })?;
        let patch_str = parts.next().ok_or(VersionError::MissingPatch)?;
        // Allow "1.2.3-suffix" — keep the patch as the leading digits.
        let patch = patch_str
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .ok_or(VersionError::MissingPatch)?
            .parse::<u64>()
            .map_err(|e| VersionError::InvalidComponent {
                component: "patch",
                error: e.to_string(),
            })?;
        Ok(SemVer { major, minor, patch })
    }

    /// Returns `Some(bumped)` if a bump is needed, else `None`.
    pub fn bump(&self, kind: BumpKind) -> Self {
        let mut v = *self;
        match kind {
            BumpKind::None => {}
            BumpKind::Patch => v.patch += 1,
            BumpKind::Minor => {
                v.minor += 1;
                v.patch = 0;
            }
            BumpKind::Major => {
                v.major += 1;
                v.minor = 0;
                v.patch = 0;
            }
        }
        v
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
    }
}

/// Which semver position a bump touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BumpKind {
    None,
    Patch,
    Minor,
    Major,
}

impl BumpKind {
    /// Parse the spelling `--force` accepts: `none`, `patch`, `minor`, `major`.
    pub fn parse_forced(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "patch" => Some(Self::Patch),
            "minor" => Some(Self::Minor),
            "major" => Some(Self::Major),
            _ => None,
        }
    }

    /// Conservative max: when multiple commits conflict (e.g. one
    /// `feat` and one `BREAKING CHANGE`) the higher-impact bump
    /// wins. `release-plz` does the same; see their
    /// `ConventionalCommit::bump` aggregation.
    pub fn merge(self, other: BumpKind) -> BumpKind {
        use BumpKind::*;
        let rank = |k: BumpKind| match k {
            None => 0,
            Patch => 1,
            Minor => 2,
            Major => 3,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Errors raised by SemVer parsing.
#[derive(Debug, thiserror::Error)]
pub enum VersionError {
    #[error("version string is empty")]
    Empty,
    #[error("missing minor version")]
    MissingMinor,
    #[error("missing patch version")]
    MissingPatch,
    #[error("invalid {component} component: {error}")]
    InvalidComponent { component: &'static str, error: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display() {
        assert_eq!(SemVer::parse("1.2.3").unwrap().to_string(), "1.2.3");
        assert_eq!(SemVer::parse("0.1.0").unwrap().to_string(), "0.1.0");
        assert_eq!(SemVer::parse("v10.20.30").unwrap().to_string(), "10.20.30");
    }

    #[test]
    fn parse_drops_prerelease() {
        let v = SemVer::parse("1.2.3-rc.1").unwrap();
        assert_eq!(v.to_string(), "1.2.3");
    }

    #[test]
    fn bump_minor_resets_patch() {
        let v = SemVer::parse("1.2.3").unwrap();
        assert_eq!(v.bump(BumpKind::Minor).to_string(), "1.3.0");
    }

    #[test]
    fn bump_major_resets_minor_and_patch() {
        let v = SemVer::parse("1.2.3").unwrap();
        assert_eq!(v.bump(BumpKind::Major).to_string(), "2.0.0");
    }

    #[test]
    fn merge_prefers_higher_bump() {
        assert_eq!(BumpKind::Patch.merge(BumpKind::Major), BumpKind::Major);
        assert_eq!(BumpKind::Minor.merge(BumpKind::Patch), BumpKind::Minor);
        assert_eq!(BumpKind::None.merge(BumpKind::None), BumpKind::None);
    }
}
