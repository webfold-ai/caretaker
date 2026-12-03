//! Task QA documents for the existing signed artifact path.

use std::num::NonZeroU64;

use caretaker_evidence::{verify::Verifier, EvidenceEvent, SignedEvidence, Signer};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;

use crate::{
    BranchName, Digest, DigestAlgorithm, GitSha, QaKind, QaRun, QaRunId, QaVerdict, RepositoryId,
    TenantId,
};

pub const TASK_QA_ARTIFACT_NAME: &str = "caretaker-task-qa-v1.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TaskQaReference(String);

impl TryFrom<String> for TaskQaReference {
    type Error = TaskQaError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty()
            || value.len() > 256
            || !value.bytes().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b':' | b'/' | b'@')
            })
        {
            return Err(TaskQaError::InvalidBinding);
        }
        Ok(Self(value))
    }
}

impl From<TaskQaReference> for String {
    fn from(value: TaskQaReference) -> Self {
        value.0
    }
}

impl TaskQaReference {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQaBinding {
    pub device_id: TaskQaReference,
    pub chat_id: TaskQaReference,
    pub checkout_id: TaskQaReference,
    pub tenant: TenantId,
    pub task_id: TaskQaReference,
    pub repository_id: RepositoryId,
    pub branch_ref: BranchName,
    pub head_sha: GitSha,
    pub enrollment_generation: NonZeroU64,
    /// Advances on any ref movement or checkout replacement, even on a return to an old SHA.
    pub checkout_generation: NonZeroU64,
}

impl TaskQaBinding {
    pub fn branch(&self) -> Option<BranchName> {
        let branch = self.branch_ref.as_str().strip_prefix("refs/heads/")?;
        if branch.bytes().any(|c| c.is_ascii_control() || c.is_ascii_whitespace()) {
            return None;
        }
        branch.parse().ok()
    }

    pub fn is_exact(&self) -> bool {
        let head = self.head_sha.as_str();
        self.branch().is_some()
            && matches!(head.len(), 40 | 64)
            && head.bytes().all(|c| c.is_ascii_hexdigit())
            && head.bytes().any(|c| c != b'0')
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQaPublisher {
    pub project_id: TaskQaReference,
    pub principal: TaskQaReference,
    pub signing_key_id: TaskQaReference,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQaPublication {
    pub schema: u32,
    pub binding: TaskQaBinding,
    /// Unique native QA execution issued by the host, separate from the content-derived run ID.
    pub qa_execution_id: TaskQaReference,
    pub publisher: TaskQaPublisher,
    pub run_id: QaRunId,
    pub check_kind: QaKind,
    pub executable: TaskQaReference,
    pub producer_version: String,
    pub report_digest: Digest,
    pub policy_digest: Digest,
    pub verdict: QaVerdict,
    pub checked_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl TaskQaPublication {
    #[tracing::instrument(skip_all, err)]
    pub fn artifact_bytes(&self) -> Result<Vec<u8>, TaskQaError> {
        Ok(serde_json::to_vec(self)?)
    }
}

/// Resolve from independent host authority on each read. Revocation and
/// supersession must survive restarts in that authority.
#[derive(Debug, Clone)]
pub struct CurrentTaskQaPublication {
    pub binding: TaskQaBinding,
    pub qa_execution_id: TaskQaReference,
    pub publisher: TaskQaPublisher,
    pub artifact_id: TaskQaReference,
    pub artifact_digest: Digest,
    pub check_kind: QaKind,
    pub executable: TaskQaReference,
    pub policy_digest: Digest,
    pub revoked: bool,
    pub checkout_clean: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Copy)]
pub struct TaskQaTrust<'a>(&'a Verifier);

impl std::fmt::Debug for TaskQaTrust<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskQaTrust").finish_non_exhaustive()
    }
}

impl<'a> TaskQaTrust<'a> {
    pub fn new(verifier: &'a Verifier) -> Self {
        Self(verifier)
    }

    pub fn permits(self, publisher: &TaskQaPublisher) -> bool {
        self.0.pubkeys.contains_key(publisher.signing_key_id.as_str())
    }
}

#[derive(Debug, Error)]
pub enum TaskQaError {
    #[error("task QA requires current enrolled authority")]
    MissingAuthority,
    #[error("task QA binding differs from the authorized enrollment or checkout")]
    InvalidBinding,
    #[error("task QA publication is expired, revoked or superseded")]
    NotCurrent,
    #[error("task QA publication has no trusted artifact signature")]
    Untrusted,
    #[error("task QA artifact has invalid report provenance or format")]
    InvalidArtifact,
    #[error("could not encode or decode the task QA artifact")]
    Encoding(#[from] serde_json::Error),
}

#[derive(Debug)]
pub struct VerifiedTaskQa(TaskQaPublication);

impl VerifiedTaskQa {
    pub fn publication(&self) -> &TaskQaPublication {
        &self.0
    }
}

fn is_sha256(digest: &Digest) -> bool {
    digest.algorithm() == Some(DigestAlgorithm::Sha256)
        && digest.hex().is_some_and(|hex| {
            hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit())
        })
}

/// Verify an actual artifact publication using the configured evidence trust
/// registry and current host pointer. Repeated verification is read-only.
#[tracing::instrument(skip_all, err)]
pub fn verify_current_task_qa(
    bytes: &[u8],
    signed: &SignedEvidence,
    current: Option<&CurrentTaskQaPublication>,
    trust: TaskQaTrust<'_>,
    now: DateTime<Utc>,
) -> Result<VerifiedTaskQa, TaskQaError> {
    let current = current.ok_or(TaskQaError::MissingAuthority)?;
    if current.revoked || current.expires_at <= now {
        return Err(TaskQaError::NotCurrent);
    }
    if !current.checkout_clean || !current.binding.is_exact() {
        return Err(TaskQaError::InvalidBinding);
    }
    let key_id = current.publisher.signing_key_id.as_str();
    let key = trust.0.pubkeys.get(key_id).ok_or(TaskQaError::Untrusted)?;
    let EvidenceEvent::ArtifactPublished(event) = &signed.event else {
        return Err(TaskQaError::Untrusted);
    };
    if signed.signing_key_id != key_id
        || event.author != current.publisher.principal.as_str()
        || event.project_id != current.publisher.project_id.as_str()
        || event.name != TASK_QA_ARTIFACT_NAME
    {
        return Err(TaskQaError::Untrusted);
    }
    Signer::verify(signed, &key.raw).map_err(|_| TaskQaError::Untrusted)?;
    if bytes.len() > 64 * 1024 {
        return Err(TaskQaError::InvalidArtifact);
    }
    let digest = hex::encode(sha2::Sha256::digest(bytes));
    if event.artifact_id != current.artifact_id.as_str()
        || event.sha256 != digest
        || event.bytes != bytes.len() as u64
        || current.artifact_digest != Digest::sha256_hex(&digest)
    {
        return Err(TaskQaError::NotCurrent);
    }
    let publication: TaskQaPublication = serde_json::from_slice(bytes)?;
    if publication.binding != current.binding || publication.publisher != current.publisher {
        return Err(TaskQaError::InvalidBinding);
    }
    if publication.qa_execution_id != current.qa_execution_id
        || publication.check_kind != current.check_kind
        || publication.executable != current.executable
        || publication.policy_digest != current.policy_digest
        || publication.expires_at != current.expires_at
        || publication.checked_at > event.ts
        || event.ts > now
    {
        return Err(TaskQaError::NotCurrent);
    }
    if publication.schema != 1
        || !is_sha256(&publication.report_digest)
        || !is_sha256(&publication.policy_digest)
        || publication.run_id != QaRun::stable_id(
            &publication.binding.repository_id,
            &publication.binding.head_sha,
            publication.check_kind,
            &publication.report_digest,
            &publication.policy_digest,
        )
    {
        return Err(TaskQaError::InvalidArtifact);
    }
    Ok(VerifiedTaskQa(publication))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_evidence::{verify::PublicKey, ArtifactPublishedEvent};

    fn id(value: &str) -> TaskQaReference {
        TaskQaReference::try_from(value.to_owned()).unwrap()
    }

    struct Fixture {
        current: CurrentTaskQaPublication,
        bytes: Vec<u8>,
        signed: SignedEvidence,
        trust: Verifier,
        now: DateTime<Utc>,
    }

    impl Fixture {
        fn new() -> Self {
            let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
            let expires_at = now + chrono::Duration::minutes(2);
            let signer = Signer::generate();
            let publisher = TaskQaPublisher {
                project_id: id("fixture-project"),
                principal: id("caretaker-fixture"),
                signing_key_id: id(signer.signing_key_id()),
            };
            let binding = TaskQaBinding {
                device_id: id("device"),
                chat_id: id("chat"),
                checkout_id: id("checkout"),
                tenant: "tenant_one".parse().unwrap(),
                task_id: id("task-one"),
                repository_id: "repo_one".parse().unwrap(),
                branch_ref: BranchName::new("refs/heads/topic"),
                head_sha: GitSha::new("a".repeat(40)),
                enrollment_generation: NonZeroU64::MIN,
                checkout_generation: NonZeroU64::MIN,
            };
            let report_digest = Digest::sha256_hex(&"b".repeat(64));
            let policy_digest = Digest::sha256_hex(&"c".repeat(64));
            let check_kind = QaKind::VisualRegression;
            let run_id = QaRun::stable_id(
                &binding.repository_id,
                &binding.head_sha,
                check_kind,
                &report_digest,
                &policy_digest,
            );
            let publication = TaskQaPublication {
                schema: 1,
                binding: binding.clone(),
                qa_execution_id: id("qa-execution-1"),
                publisher: publisher.clone(),
                run_id,
                check_kind,
                executable: id("fixture-qa"),
                producer_version: "1".to_owned(),
                report_digest,
                policy_digest: policy_digest.clone(),
                verdict: QaVerdict::Passed,
                checked_at: now,
                expires_at,
            };
            let bytes = publication.artifact_bytes().unwrap();
            let digest = hex::encode(sha2::Sha256::digest(&bytes));
            let signed = signer.sign(&EvidenceEvent::ArtifactPublished(ArtifactPublishedEvent {
                ts: now,
                artifact_id: digest.clone(),
                project_id: publisher.project_id.as_str().to_owned(),
                name: TASK_QA_ARTIFACT_NAME.to_owned(),
                tags: Vec::new(),
                sha256: digest.clone(),
                bytes: bytes.len() as u64,
                author: publisher.principal.as_str().to_owned(),
                session_id: None,
            }));
            let trust = Verifier::new(vec![PublicKey {
                key_id: signer.signing_key_id().to_owned(),
                raw: signer.public_key().clone(),
            }]);
            let current = CurrentTaskQaPublication {
                binding,
                qa_execution_id: publication.qa_execution_id,
                publisher,
                artifact_id: id(&digest),
                artifact_digest: Digest::sha256_hex(&digest),
                check_kind,
                executable: publication.executable,
                policy_digest,
                revoked: false,
                checkout_clean: true,
                expires_at,
            };
            Self { current, bytes, signed, trust, now }
        }

        fn verify(&self) -> Result<VerifiedTaskQa, TaskQaError> {
            verify_current_task_qa(
                &self.bytes, &self.signed, Some(&self.current), TaskQaTrust::new(&self.trust), self.now,
            )
        }
    }

    #[test]
    fn enrolled_current_run_verifies_read_only_on_replay() {
        let fixture = Fixture::new();
        for _ in 0..2 {
            let verified = fixture.verify().unwrap();
            assert_eq!(verified.publication().verdict, QaVerdict::Passed);
            assert_eq!(verified.publication().binding, fixture.current.binding);
        }
    }

    #[test]
    fn same_sha_does_not_transfer_to_other_bindings() {
        let mut fixture = Fixture::new();
        let original = fixture.current.binding.clone();
        let mut cases = vec![original.clone(); 8];
        cases[0].tenant = "tenant_two".parse().unwrap();
        cases[1].task_id = id("another-task");
        cases[2].repository_id = "repo_other".parse().unwrap();
        cases[3].branch_ref = BranchName::new("refs/heads/other");
        cases[4].head_sha = GitSha::new("d".repeat(40));
        cases[5].checkout_id = id("other-checkout");
        cases[6].enrollment_generation = NonZeroU64::new(2).unwrap();
        cases[7].checkout_generation = NonZeroU64::new(2).unwrap();
        for binding in cases {
            fixture.current.binding = binding;
            assert!(matches!(fixture.verify(), Err(TaskQaError::InvalidBinding)));
        }
        fixture.current.binding = original;
        fixture.current.checkout_clean = false;
        assert!(matches!(fixture.verify(), Err(TaskQaError::InvalidBinding)));
    }

    #[test]
    fn expired_revoked_and_superseded_evidence_refuses() {
        let mut fixture = Fixture::new();
        fixture.current.revoked = true;
        assert!(matches!(fixture.verify(), Err(TaskQaError::NotCurrent)));
        fixture.current.revoked = false;
        let time = fixture.now;
        fixture.now = fixture.current.expires_at;
        assert!(matches!(fixture.verify(), Err(TaskQaError::NotCurrent)));
        fixture.now = time;
        fixture.current.qa_execution_id = id("qa-execution-next");
        assert!(matches!(fixture.verify(), Err(TaskQaError::NotCurrent)));
    }

    #[test]
    fn missing_authority_and_untrusted_signatures_refuse() {
        let fixture = Fixture::new();
        let no_keys = Verifier::new(vec![]);
        let check = |current, signed, trust| {
            verify_current_task_qa(&fixture.bytes, signed, current, trust, fixture.now)
        };
        assert!(matches!(
            check(None, &fixture.signed, TaskQaTrust::new(&fixture.trust)),
            Err(TaskQaError::MissingAuthority)
        ));
        assert!(matches!(
            check(Some(&fixture.current), &fixture.signed, TaskQaTrust::new(&no_keys)),
            Err(TaskQaError::Untrusted)
        ));
        let mut impostor = Signer::generate().sign(&fixture.signed.event);
        impostor.signing_key_id.clone_from(&fixture.signed.signing_key_id);
        assert!(matches!(
            check(Some(&fixture.current), &impostor, TaskQaTrust::new(&fixture.trust)),
            Err(TaskQaError::Untrusted)
        ));
    }
}
