//! Evidence store. Phase 1: in-memory trait + JSON adapter for tests,
//! a per-evidence retention policy. Phase 2 wires object-storage
//! (S3-compatible) and a SQL-backed index.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use caretaker_domain::evidence::Evidence;
use caretaker_domain::identifier::EvidenceId;

#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("not found: {0}")]
    NotFound(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization: {0}")]
    Serde(String),
}

pub type EvidenceResult<T> = std::result::Result<T, EvidenceError>;

/// The contract every evidence store satisfies. Returns paginated rows
/// for dashboards / audits.
#[async_trait]
pub trait EvidenceStore: Send + Sync {
    async fn put(&self, evidence: &Evidence) -> EvidenceResult<()>;
    async fn get(&self, id: &EvidenceId) -> EvidenceResult<Option<Evidence>>;
    async fn list_for_subject(&self, subject_digest: &str, limit: u32) -> EvidenceResult<Vec<Evidence>>;
    async fn retain(&self, policy: RetentionPolicy) -> EvidenceResult<usize>;
}

/// The default in-memory store. Used by tests + single-node dev mode.
#[derive(Debug, Default)]
pub struct InMemoryEvidenceStore {
    inner: parking_lot::RwLock<BTreeMap<EvidenceId, Evidence>>,
}

impl InMemoryEvidenceStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl EvidenceStore for InMemoryEvidenceStore {
    async fn put(&self, evidence: &Evidence) -> EvidenceResult<()> {
        self.inner.write().insert(evidence.id.clone(), evidence.clone());
        Ok(())
    }

    async fn get(&self, id: &EvidenceId) -> EvidenceResult<Option<Evidence>> {
        Ok(self.inner.read().get(id).cloned())
    }

    async fn list_for_subject(&self, subject_digest: &str, limit: u32) -> EvidenceResult<Vec<Evidence>> {
        let g = self.inner.read();
        Ok(g.values()
            .filter(|e| {
                let s = e.subject.digest();
                s.to_string() == subject_digest
            })
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn retain(&self, policy: RetentionPolicy) -> EvidenceResult<usize> {
        let cutoff = Utc::now() - policy.max_age;
        let mut g = self.inner.write();
        let before = g.len();
        g.retain(|_, e| e.started_at >= cutoff);
        Ok(before - g.len())
    }
}

/// A retention policy. The daemon treats the binding `(tier, evidence_kind)`
/// as the key; the default policy holds evidence for one year across
/// the board. Phase 2 makes this configurable per tenant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub max_age: Duration,
    pub max_bytes_per_artifact: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_age: Duration::days(365),
            max_bytes_per_artifact: 32 * 1024 * 1024,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::{
        digest::Digest,
        evaluation::EvaluationSubject,
        identifier::{GitSha, PatchId, RepositoryId},
        ProfileId,
    };

    fn make_evidence(label: &str) -> Evidence {
        Evidence {
            id: EvidenceId::generate(),
            subject: EvaluationSubject {
                repository_id: RepositoryId::generate(),
                head_sha: GitSha::new("4fe2b0c"),
                base_sha: GitSha::new("3c5e8ca"),
                patch_id: PatchId::generate(),
                policy_digest: Digest::sha256_hex("policy"),
                profile_digest: Digest::sha256_hex("profile"),
                environment: None,
            },
            producer: caretaker_domain::evidence::ProducerIdentity {
                name: label.to_owned(),
                version: None,
                config_digest: None,
            },
            profile_id: ProfileId::new("rust-fast".to_owned()),
            kind: caretaker_domain::evidence::EvidenceKind::Build,
            status: caretaker_domain::evidence::EvidenceStatus::Passed,
            conclusion: Some(caretaker_domain::evidence::Conclusion::Success),
            started_at: Utc::now(),
            completed_at: Some(Utc::now()),
            artifacts: Vec::new(),
            summary: label.to_owned(),
            details_url: None,
            attestation: None,
            labels: Default::default(),
        }
    }

    #[tokio::test]
    async fn put_and_get_round_trip() {
        let store = InMemoryEvidenceStore::new();
        let e = make_evidence("test");
        let id = e.id.clone();
        store.put(&e).await.unwrap();
        let back = store.get(&id).await.unwrap().unwrap();
        assert_eq!(back.id, id);
    }

    #[tokio::test]
    async fn list_for_subject_filters() {
        let store = InMemoryEvidenceStore::new();
        let e = make_evidence("test");
        let subject_digest = e.subject.digest().to_string();
        store.put(&e).await.unwrap();
        let rows = store.list_for_subject(&subject_digest, 8).await.unwrap();
        assert_eq!(rows.len(), 1);
    }
}
