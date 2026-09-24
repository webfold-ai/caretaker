//! `EvaluationSubject` — the unit of invalidation.
//!
//! A green check is valid only for the precise (head, base, policy,
//! profile, environment) tuple that produced it. Any mutation of any
//! field invalidates the prior result. See `docs/architecture.md`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::digest::Digest;
use crate::identifier::{GitSha, PatchId, RepositoryId};

/// A versioned profile id. Bundled with the daemon; `Cargo.lock` digests
/// pin it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ProfileId(pub String);

impl ProfileId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
}

/// The unit a verification profile ran against.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvaluationSubject {
    pub repository_id: RepositoryId,
    pub head_sha: GitSha,
    pub base_sha: GitSha,
    pub patch_id: PatchId,
    pub policy_digest: Digest,
    pub profile_digest: Digest,
    pub environment: Option<String>,
}

impl EvaluationSubject {
    pub fn digest(&self) -> Digest {
        // The subject digest is what the daemon stores in evidence rows;
        // it allows fast equality and act-as-key comparisons.
        let mut h = sha2::Sha256::new();
        h.update(self.repository_id.0.as_bytes());
        h.update(self.head_sha.0.as_bytes());
        h.update(self.base_sha.0.as_bytes());
        h.update(self.patch_id.0.as_bytes());
        h.update(self.policy_digest.as_str().as_bytes());
        h.update(self.profile_digest.as_str().as_bytes());
        h.update(self.environment.as_deref().unwrap_or("").as_bytes());
        let bytes = h.finalize();
        Digest::sha256_hex(&hex::encode(bytes))
    }
}

/// The outcome of an evaluation. Captures status, conclusion, and the
/// produced artifacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationOutcome {
    pub subject_digest: Digest,
    pub status: crate::evidence::EvidenceStatus,
    pub conclusion: Option<crate::evidence::Conclusion>,
    pub summary: String,
    pub produced_at: chrono::DateTime<chrono::Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_digest_is_deterministic() {
        let s = EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("4fe2b0c"),
            base_sha: GitSha::new("3c5e8ca"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("a"),
            profile_digest: Digest::sha256_hex("b"),
            environment: Some("runner-1".to_owned()),
        };
        let d1 = s.digest();
        let d2 = s.digest();
        assert_eq!(d1, d2);
    }

    #[test]
    fn subject_digest_changes_with_input() {
        let base = EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("4fe2b0c"),
            base_sha: GitSha::new("3c5e8ca"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("a"),
            profile_digest: Digest::sha256_hex("b"),
            environment: None,
        };
        let mut alt = base.clone();
        alt.head_sha = GitSha::new("8a91f0d");
        assert_ne!(base.digest(), alt.digest());
    }
}
