//! Ownership assigned by the trusted submitter, separately from workload input.
//!
//! These are wire shapes, not authentication proofs. A queue producer must obtain its
//! scope from operator configuration or an authenticated control plane, never a job.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
#[error("submission {kind} must contain 1..=128 ASCII letters, digits, underscores or hyphens")]
pub struct InvalidSubmissionScope {
    kind: &'static str,
}

macro_rules! scope_id {
    ($name:ident, $kind:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidSubmissionScope;

            #[tracing::instrument(err, skip(value))]
            fn try_from(value: String) -> Result<Self, Self::Error> {
                if value.is_empty()
                    || value.len() > 128
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(InvalidSubmissionScope { kind: $kind });
                }
                Ok(Self(value))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

scope_id!(SubmissionTenant, "tenant");
scope_id!(SubmissionProject, "project");

/// Selected by a trusted producer; a selector is not permission to act for this scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionScope {
    pub tenant: SubmissionTenant,
    pub project: SubmissionProject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentRunId(pub Uuid);

/// A fresh run created for one submission, not a workload-selected existing run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunOwnership {
    pub scope: SubmissionScope,
    pub run_id: ExperimentRunId,
}

/// Flattening preserves the legacy job payload when no binding is present. Both
/// fields must be covered by the queue envelope signature before this is used.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubmittedJob<Job> {
    #[serde(flatten)]
    pub job: Job,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_binding: Option<RunOwnership>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_ids_reject_empty_oversized_or_path_shaped_values() {
        for bad in [
            "".to_owned(),
            "x".repeat(129),
            "a/b".to_owned(),
            "a:b".to_owned(),
            "a b".to_owned(),
        ] {
            assert!(SubmissionTenant::try_from(bad.clone()).is_err());
            assert!(SubmissionProject::try_from(bad.clone()).is_err());
            assert!(serde_json::from_value::<SubmissionTenant>(bad.into()).is_err());
        }
        assert!(SubmissionTenant::try_from("tenant_A-1".to_owned()).is_ok());
        assert!(SubmissionProject::try_from("project_1".to_owned()).is_ok());
    }
}
