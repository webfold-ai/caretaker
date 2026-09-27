//! Strongly-typed identifiers. The `String`s never cross API boundaries —
//! every type that needs an identifier holds one of these newtypes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::DomainError;

macro_rules! typed_id {
    ($name:ident, $prefix:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub String);

        impl $name {
            /// Generate a fresh identifier with the prefix `prefix_`.
            pub fn generate() -> Self {
                let ulid = ::ulid::Ulid::new();
                Self(format!("{}{ulid}", $prefix))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn prefix(&self) -> &'static str {
                $prefix
            }

            pub fn inner(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = DomainError;

            fn from_str(s: &str) -> ::core::result::Result<Self, Self::Err> {
                if s.starts_with($prefix) {
                    Ok(Self(s.to_owned()))
                } else {
                    Err(DomainError::InvalidId {
                        kind: stringify!($name),
                        value: s.to_owned(),
                    })
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, ser: S) -> ::core::result::Result<S::Ok, S::Error> {
                ser.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(de: D) -> ::core::result::Result<Self, D::Error> {
                let raw = String::deserialize(de)?;
                raw.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

typed_id!(ChangeId, "chg_");
typed_id!(PlanId, "plan_");
typed_id!(EventId, "evt_");
typed_id!(EvidenceId, "evi_");
typed_id!(ArtifactId, "art_");
typed_id!(TenantId, "tenant_");
typed_id!(RepositoryId, "repo_");
typed_id!(CampaignId, "camp_");
typed_id!(PatchId, "patch_");
typed_id!(ReviewRunId, "review_");
typed_id!(ReviewFindingId, "finding_");

impl RepositoryId {
    /// Derive a stable repository identity from a canonical provider key.
    /// Webhook events and reconciliation must resolve to the same id across
    /// process restarts; ULIDs remain appropriate for newly created domain
    /// aggregates, but not for a forge repository reference.
    pub fn from_stable_key(key: &str) -> Self {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(key.as_bytes());
        Self(format!("repo_{}", hex::encode(&digest[..16])))
    }
}

impl ChangeId {
    /// Derive a stable change identity from its tenant, repository, and
    /// provider-native change key.
    pub fn from_stable_key(key: &str) -> Self {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(key.as_bytes());
        Self(format!("chg_{}", hex::encode(&digest[..16])))
    }
}

// `ProfileId` is declared in `evaluation.rs` as a versioned profile
// reference. It carries a `new(impl Into<String>) -> Self` constructor
// that the macro above does not provide. Re-exports via `lib.rs`.

impl ChangeId {
    /// Lenient parse — accepts the strict form and any token that
    /// starts with `chg_` followed by alphanumeric characters. Used
    /// by the merge-stack trailer parser where forge-side bodies may
    /// quote the id with surrounding punctuation.
    pub fn from_str_loose(s: &str) -> Option<Self> {
        if let Ok(id) = s.parse::<ChangeId>() {
            return Some(id);
        }
        let prefix: String = s.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        if !prefix.starts_with("chg_") {
            return None;
        }
        // Re-join with the rest of the original line so ULID-shaped
        // suffixes like `01JCNQ9XTYQY3VR1R3M4TTAB5S` survive trimming.
        let combined = format!(
            "{prefix}{}",
            s[prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
        );
        ChangeId::from_str(&combined).ok()
    }
}

/// A 40-character hex SHA-1 (also a valid SHA-256 prefix-or-full). The
/// provider-native commit hash is *always* stored as `GitSha`, even when
/// the actual fixture knows it is a longer SHA-256 — the column type is
/// `VARCHAR(64)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GitSha(pub String);

impl GitSha {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn short(&self) -> &str {
        &self.0[..self.0.len().min(7)]
    }
}

impl fmt::Display for GitSha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for GitSha {
    type Err = crate::error::DomainError;

    fn from_str(s: &str) -> ::core::result::Result<Self, Self::Err> {
        let hex_len = s.len();
        if !(7..=64).contains(&hex_len) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            Err(crate::error::DomainError::InvalidSha(s.to_owned()))
        } else {
            Ok(Self(s.to_owned()))
        }
    }
}

/// A branch name relative to its repository's default branch. The forge
/// adapter is responsible for any provider-specific prefix (`refs/heads/`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BranchName(pub String);

impl BranchName {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BranchName {
    type Err = crate::error::DomainError;

    fn from_str(s: &str) -> ::core::result::Result<Self, Self::Err> {
        let forbidden = ["..", "~", "^", ":", "?", "*", "[", "\\"];
        if s.is_empty() || forbidden.iter().any(|tok| s.contains(tok)) || s.ends_with('/') {
            Err(crate::error::DomainError::InvalidBranch(s.to_owned()))
        } else {
            Ok(Self(s.to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_id_round_trip() {
        let id = ChangeId::generate();
        let s = id.to_string();
        let parsed: ChangeId = s.parse().unwrap();
        assert_eq!(id, parsed);
        assert!(s.starts_with("chg_"));
    }

    #[test]
    fn change_id_rejects_bad_prefix() {
        let err = "evt_01J\u{2026}".parse::<ChangeId>().unwrap_err();
        assert!(matches!(err, crate::error::DomainError::InvalidId { .. }));
    }

    #[test]
    fn git_sha_accepts_short_and_long() {
        assert!("4fe2b0c".parse::<GitSha>().is_ok());
        assert!("4fe2b0c3a1e8d92f0b6c7e5a3d1f0b2c4d6e8f0a1b3c5d7e9f1b3c5d7e9f1b3"
            .parse::<GitSha>()
            .is_ok());
    }

    #[test]
    fn git_sha_rejects_garbage() {
        assert!("not-hex".parse::<GitSha>().is_err());
        assert!("".parse::<GitSha>().is_err());
    }

    #[test]
    fn branch_name_rejects_forbidden_chars() {
        assert!("feat/serde-1.0.220".parse::<BranchName>().is_ok());
        assert!("feat~".parse::<BranchName>().is_err());
        assert!("".parse::<BranchName>().is_err());
        assert!("refs/heads/main..".parse::<BranchName>().is_err());
    }
}
