//! A focused SemVer newtype tuned to Cargo's version requirements. The
//! parser handles caret/tilde/range/exact/wildcard spec strings from
//! `Cargo.toml`.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::CargoError;

/// SemVer with Cargo-specific awareness: major-only is bumped when
/// `>=1.0` is reached; `0.x.y` is treated as breaking on minor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub pre: Option<String>,
    pub build: Option<String>,
}

impl SemVer {
    pub fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
            pre: None,
            build: None,
        }
    }

    pub fn is_pre(&self) -> bool {
        self.pre.is_some()
    }

    /// Convenience: bump the patch field.
    pub fn bump_patch(&self) -> Self {
        Self::new(self.major, self.minor, self.patch + 1)
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(p) = &self.pre {
            write!(f, "-{p}")?;
        }
        if let Some(b) = &self.build {
            write!(f, "+{b}")?;
        }
        Ok(())
    }
}

impl FromStr for SemVer {
    type Err = CargoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (version, build) = match s.split_once('+') {
            Some((v, b)) => (v, Some(b.to_owned())),
            None => (s, None),
        };
        let (version, pre) = match version.split_once('-') {
            Some((v, p)) => (v, Some(p.to_owned())),
            None => (version, None),
        };
        let mut iter = version.split('.');
        let major = iter
            .next()
            .ok_or_else(|| CargoError::InvalidVersion {
                input: s.to_owned(),
                reason: "missing major".to_owned(),
            })?
            .parse::<u32>()
            .map_err(|e| CargoError::InvalidVersion {
                input: s.to_owned(),
                reason: format!("major: {e}"),
            })?;
        let minor = iter
            .next()
            .map(|s| s.parse::<u32>())
            .transpose()
            .map_err(|e| CargoError::InvalidVersion {
                input: s.to_owned(),
                reason: format!("minor: {e}"),
            })?
            .unwrap_or(0);
        let patch = iter
            .next()
            .map(|s| s.parse::<u32>())
            .transpose()
            .map_err(|e| CargoError::InvalidVersion {
                input: s.to_owned(),
                reason: format!("patch: {e}"),
            })?
            .unwrap_or(0);
        Ok(Self {
            major,
            minor,
            patch,
            pre,
            build,
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        // Pre-release versions are *lower* than the corresponding release.
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => cmp_pre(a, b),
            })
    }
}

/// SemVer 2.0 §11: compare dot-separated identifiers left to right; numeric ones numerically,
/// numeric below alphanumeric, and a shorter list below a longer one it prefixes. (`rc.9` < `rc.10`.)
fn cmp_pre(a: &str, b: &str) -> Ordering {
    let mut x = a.split('.');
    let mut y = b.split('.');
    loop {
        match (x.next(), y.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(p), Some(q)) => {
                fn num(s: &str) -> Option<&str> {
                    (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).then_some(s)
                }
                let ord = match (num(p), num(q)) {
                    // Compare by length then digits: exact for any size, no overflow.
                    (Some(m), Some(n)) => {
                        let (m, n) = (m.trim_start_matches('0'), n.trim_start_matches('0'));
                        m.len().cmp(&n.len()).then_with(|| m.cmp(n))
                    }
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => p.cmp(q),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl Serialize for SemVer {
    fn serialize<S: Serializer>(&self, ser: S) -> std::result::Result<S::Ok, S::Error> {
        ser.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for SemVer {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(de)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A version *requirement*, the string Cargo holds in `Cargo.toml` —
/// e.g. `"^1.0.3"`, `"~1.2"`, `"1.0.220"`, `">=1.0, <2"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRequirement {
    pub(crate) raw: String,
}

impl VersionRequirement {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// True if `v` satisfies this requirement. Phase-1 only handles the
    /// common caret/tilde/exact forms; complex `>= a, < b` ranges hit
    /// Cargo itself.
    pub fn matches(&self, v: &SemVer) -> bool {
        let s = self.raw.trim();
        if s.is_empty() {
            return false;
        }
        if let Some(rest) = s.strip_prefix('^') {
            let Ok(lower) = rest.trim().parse::<SemVer>() else {
                return false;
            };
            if lower.major == 0 {
                // 0.x.y: same minor.
                return v.major == lower.major && v.minor == lower.minor && v >= &lower;
            }
            return v.major == lower.major && v >= &lower;
        }
        if let Some(rest) = s.strip_prefix('~') {
            let Ok(lower) = rest.trim().parse::<SemVer>() else {
                return false;
            };
            return v.major == lower.major && v.minor == lower.minor && v.patch >= lower.patch;
        }
        if let Ok(exact) = s.parse::<SemVer>() {
            return &exact == v;
        }
        if let Some(rest) = s.strip_prefix(">=") {
            let Ok(lower) = rest.trim().parse::<SemVer>() else {
                return false;
            };
            return v >= &lower;
        }
        if let Some(rest) = s.strip_prefix("<=") {
            let Ok(upper) = rest.trim().parse::<SemVer>() else {
                return false;
            };
            return v <= &upper;
        }
        // For unknown forms, return false; the planner falls back to
        // `cargo update` to discover satisfiability.
        false
    }
}

impl fmt::Display for VersionRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for VersionRequirement {
    type Err = CargoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self {
            raw: s.trim().to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(major: u32, minor: u32, patch: u32) -> SemVer {
        SemVer::new(major, minor, patch)
    }

    #[test]
    fn prerelease_identifiers_order_per_semver_section_11() {
        let p = |s: &str| s.parse::<SemVer>().unwrap();
        // The ladder from the SemVer spec, lowest to highest.
        let ladder = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for w in ladder.windows(2) {
            assert!(p(w[0]) < p(w[1]), "{} < {}", w[0], w[1]);
        }
        assert!(p("1.0.0-rc.9") < p("1.0.0-rc.10"));
    }

    #[test]
    fn parses_simple_version() {
        let s: SemVer = "1.2.3".parse().unwrap();
        assert_eq!(s.major, 1);
        assert_eq!(s.minor, 2);
        assert_eq!(s.patch, 3);
    }

    #[test]
    fn parses_pre_release() {
        let s: SemVer = "1.2.3-rc.1".parse().unwrap();
        assert_eq!(s.pre.as_deref(), Some("rc.1"));
    }

    #[test]
    fn parses_with_build_metadata() {
        let s: SemVer = "1.2.3+meta.5".parse().unwrap();
        assert_eq!(s.build.as_deref(), Some("meta.5"));
    }

    #[test]
    fn ordering_ignores_build_metadata() {
        let a: SemVer = "1.2.3".parse().unwrap();
        let b: SemVer = "1.2.3+meta".parse().unwrap();
        assert_eq!(a.cmp(&b), Ordering::Equal);
    }

    #[test]
    fn pre_release_sorts_below_release() {
        let pre: SemVer = "1.2.3-rc.1".parse().unwrap();
        let rel: SemVer = "1.2.3".parse().unwrap();
        assert!(pre < rel);
    }

    #[test]
    fn caret_matches_same_major() {
        let req: VersionRequirement = "^1.0.3".parse().unwrap();
        assert!(req.matches(&v(1, 0, 3)));
        assert!(req.matches(&v(1, 4, 0)));
        assert!(!req.matches(&v(2, 0, 0)));
    }

    #[test]
    fn tilde_matches_same_minor() {
        let req: VersionRequirement = "~1.2".parse().unwrap();
        assert!(req.matches(&v(1, 2, 5)));
        assert!(!req.matches(&v(1, 3, 0)));
        assert!(!req.matches(&v(2, 0, 0)));
    }

    #[test]
    fn caret_zero_minor_matches_same_minor() {
        let req: VersionRequirement = "^0.2.3".parse().unwrap();
        assert!(req.matches(&v(0, 2, 5)));
        assert!(!req.matches(&v(0, 3, 0)));
        assert!(!req.matches(&v(1, 0, 0)));
    }
}
