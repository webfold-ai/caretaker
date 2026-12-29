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

typed_id!(EventId, "evt_");
typed_id!(EvidenceId, "evi_");
typed_id!(ArtifactId, "art_");
typed_id!(CampaignId, "camp_");
typed_id!(PatchId, "patch_");
typed_id!(ReviewRunId, "review_");
typed_id!(ReviewFindingId, "finding_");
typed_id!(BaselineId, "bsl_");
typed_id!(SnapshotId, "snap_");
typed_id!(QaRunId, "qarun_");
typed_id!(QaFindingId, "qafind_");
typed_id!(PolicyReceiptId, "polrec_");

macro_rules! stable_key_id {
    ($name:ident, $prefix:literal) => {
        impl $name {
            /// Derive a stable identity from a canonical key so that a
            /// re-ingested report or a replayed write maps to the same row
            /// (idempotent persistence).
            pub fn from_stable_key(key: &str) -> Self {
                use sha2::Digest as _;
                let digest = sha2::Sha256::digest(key.as_bytes());
                Self(format!("{}{}", $prefix, hex::encode(&digest[..16])))
            }
        }
    };
}

stable_key_id!(BaselineId, "bsl_");
stable_key_id!(SnapshotId, "snap_");
stable_key_id!(QaRunId, "qarun_");
stable_key_id!(QaFindingId, "qafind_");

/// An authenticated **human** principal (an operator signed in through the
/// dashboard or `caretakerctl`). Service principals and agents are never
/// `HumanId`s: this type is what makes `baseline.accept` / `baseline.reject`
/// human-only at the type level (see `qa::BaselineRecord::decide`).
///
/// The wire form is `human_<handle>`; the handle is restricted to
/// `[A-Za-z0-9._@+-]` (1..=128 chars) so it is safe in logs, SQL parameters
/// and URLs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HumanId(String);

impl HumanId {
    const PREFIX: &'static str = "human_";

    /// Build from a bare handle (`alice@example.org`).
    pub fn new(handle: &str) -> Result<Self, DomainError> {
        Self::validate_handle(handle)?;
        Ok(Self(format!("{}{handle}", Self::PREFIX)))
    }

    fn validate_handle(handle: &str) -> Result<(), DomainError> {
        let ok = !handle.is_empty()
            && handle.len() <= 128
            && handle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | '-'));
        if ok {
            Ok(())
        } else {
            Err(DomainError::InvalidId {
                kind: "HumanId",
                value: handle.to_owned(),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn handle(&self) -> &str {
        &self.0[Self::PREFIX.len()..]
    }
}

impl fmt::Display for HumanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for HumanId {
    type Err = DomainError;

    fn from_str(s: &str) -> ::core::result::Result<Self, Self::Err> {
        match s.strip_prefix(Self::PREFIX) {
            Some(handle) => Self::new(handle),
            None => Err(DomainError::InvalidId {
                kind: "HumanId",
                value: s.to_owned(),
            }),
        }
    }
}

impl Serialize for HumanId {
    fn serialize<S: Serializer>(&self, ser: S) -> ::core::result::Result<S::Ok, S::Error> {
        ser.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HumanId {
    fn deserialize<D: Deserializer<'de>>(de: D) -> ::core::result::Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

pub use workfold::change::identifier::{BranchName, ChangeId, GitSha, PlanId, RepositoryId, TenantId};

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
    fn human_id_validates_handle() {
        let id = HumanId::new("alice@example.org").unwrap();
        assert_eq!(id.to_string(), "human_alice@example.org");
        assert_eq!(id.handle(), "alice@example.org");
        assert_eq!("human_bob".parse::<HumanId>().unwrap().handle(), "bob");
        assert!(HumanId::new("").is_err());
        assert!(HumanId::new("a b").is_err());
        assert!(HumanId::new("a'; DROP TABLE x;--").is_err());
        assert!("agent_bob".parse::<HumanId>().is_err());
        assert!(serde_json::from_str::<HumanId>("\"service://forge-status-writer\"").is_err());
    }

    #[test]
    fn stable_qa_ids_are_deterministic() {
        assert_eq!(BaselineId::from_stable_key("k"), BaselineId::from_stable_key("k"));
        assert_ne!(
            BaselineId::from_stable_key("k"),
            BaselineId::from_stable_key("k2")
        );
        assert!(QaRunId::from_stable_key("k").to_string().starts_with("qarun_"));
        assert!(SnapshotId::generate().to_string().starts_with("snap_"));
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
