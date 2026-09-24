//! Append-only event log surface.
//!
//! Every state transition of a `Change` is recorded as a `LifecycleEvent`
//! with: aggregate id, sequence number, occurred/received timestamps,
//! actor, causation id, correlation id, source metadata, and a SHA-256
//! digest of the payload.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::digest::Digest;
use crate::identifier::{ChangeId, EventId, GitSha, PlanId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LifecycleEvent {
    ChangeDiscovered(ChangeDiscovered),
    ChangeOpened(ChangeOpened),
    HeadChanged(HeadChanged),
    BaseChanged(BaseChanged),
    ReviewSubmitted(ReviewSubmitted),
    CheckReported(CheckReported),
    EvaluationStarted(EvaluationStarted),
    EvaluationCompleted(EvaluationCompleted),
    PolicyEvaluated(PolicyEvaluated),
    ExceptionRequested(ExceptionRequested),
    ExceptionGranted(ExceptionGranted),
    ExceptionExpired(ExceptionExpired),
    QueueRequested(QueueRequested),
    QueueEntered(QueueEntered),
    MergeAuthorized(MergeAuthorized),
    MergeAttempted(MergeAttempted),
    MergeCompleted(MergeCompleted),
    MergeFailed(MergeFailed),
}

impl LifecycleEvent {
    pub fn aggregate_id(&self) -> ChangeId {
        match self {
            Self::ChangeDiscovered(e) => e.change_id.clone(),
            Self::ChangeOpened(e) => e.change_id.clone(),
            Self::HeadChanged(e) => e.change_id.clone(),
            Self::BaseChanged(e) => e.change_id.clone(),
            Self::ReviewSubmitted(e) => e.change_id.clone(),
            Self::CheckReported(e) => e.change_id.clone(),
            Self::EvaluationStarted(e) => e.change_id.clone(),
            Self::EvaluationCompleted(e) => e.change_id.clone(),
            Self::PolicyEvaluated(e) => e.change_id.clone(),
            Self::ExceptionRequested(e) => e.change_id.clone(),
            Self::ExceptionGranted(e) => e.change_id.clone(),
            Self::ExceptionExpired(e) => e.change_id.clone(),
            Self::QueueRequested(e) => e.change_id.clone(),
            Self::QueueEntered(e) => e.change_id.clone(),
            Self::MergeAuthorized(e) => e.change_id.clone(),
            Self::MergeAttempted(e) => e.change_id.clone(),
            Self::MergeCompleted(e) => e.change_id.clone(),
            Self::MergeFailed(e) => e.change_id.clone(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::ChangeDiscovered(_) => "change_discovered",
            Self::ChangeOpened(_) => "change_opened",
            Self::HeadChanged(_) => "head_changed",
            Self::BaseChanged(_) => "base_changed",
            Self::ReviewSubmitted(_) => "review_submitted",
            Self::CheckReported(_) => "check_reported",
            Self::EvaluationStarted(_) => "evaluation_started",
            Self::EvaluationCompleted(_) => "evaluation_completed",
            Self::PolicyEvaluated(_) => "policy_evaluated",
            Self::ExceptionRequested(_) => "exception_requested",
            Self::ExceptionGranted(_) => "exception_granted",
            Self::ExceptionExpired(_) => "exception_expired",
            Self::QueueRequested(_) => "queue_requested",
            Self::QueueEntered(_) => "queue_entered",
            Self::MergeAuthorized(_) => "merge_authorized",
            Self::MergeAttempted(_) => "merge_attempted",
            Self::MergeCompleted(_) => "merge_completed",
            Self::MergeFailed(_) => "merge_failed",
        }
    }
}

/// The metadata wrapper applied to every event before persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub event_id: EventId,
    pub aggregate_id: ChangeId,
    pub sequence: u64,
    pub occurred_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub actor: ActorRef,
    pub causation_id: Option<EventId>,
    pub correlation_id: Option<String>,
    pub source: ChangeSource,
    pub payload_digest: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActorRef(pub String);

impl ActorRef {
    pub fn service(name: &str) -> Self {
        Self(format!("service://{name}"))
    }

    pub fn human(handle: &str) -> Self {
        Self(format!("user://{handle}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeSource {
    pub kind: String,
    pub delivery_id: Option<String>,
    pub provider_event: Option<String>,
}

impl ChangeSource {
    pub fn provider(kind: &str, event: &str, delivery_id: Option<String>) -> Self {
        Self {
            kind: kind.to_owned(),
            delivery_id,
            provider_event: Some(event.to_owned()),
        }
    }

    pub fn reconciliation(name: &str) -> Self {
        Self {
            kind: format!("reconciliation:{name}"),
            delivery_id: None,
            provider_event: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeDiscovered {
    pub change_id: ChangeId,
    pub source_kind: String,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeOpened {
    pub change_id: ChangeId,
    pub head_sha: GitSha,
    pub base_sha: GitSha,
    pub plan_id: Option<PlanId>,
    pub policy_revision: Option<Digest>,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadChanged {
    pub change_id: ChangeId,
    pub previous_head: GitSha,
    pub new_head: GitSha,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseChanged {
    pub change_id: ChangeId,
    pub previous_base: GitSha,
    pub new_base: GitSha,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewSubmitted {
    pub change_id: ChangeId,
    pub reviewer: ActorRef,
    pub verdict: crate::review::ReviewVerdict,
    pub at_head_sha: GitSha,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReported {
    pub change_id: ChangeId,
    pub external_id: String,
    pub kind: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub details_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationStarted {
    pub change_id: ChangeId,
    pub profile_id: String,
    pub subject_digest: Digest,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationCompleted {
    pub change_id: ChangeId,
    pub profile_id: String,
    pub subject_digest: Digest,
    pub status: String,
    pub summary: String,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluated {
    pub change_id: ChangeId,
    pub policy_revision: Digest,
    pub decision: crate::policy::PolicyDecision,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionRequested {
    pub change_id: ChangeId,
    pub requested_by: ActorRef,
    pub reason: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionGranted {
    pub change_id: ChangeId,
    pub granted_by: ActorRef,
    pub reason: String,
    pub ticket: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionExpired {
    pub change_id: ChangeId,
    pub previously_granted_by: ActorRef,
    pub expired_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueRequested {
    pub change_id: ChangeId,
    pub requested_by: ActorRef,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueEntered {
    pub change_id: ChangeId,
    pub queue_name: String,
    pub position: u32,
    pub strategy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeAuthorized {
    pub change_id: ChangeId,
    pub authorized_by: ActorRef,
    pub expected_head_sha: GitSha,
    pub expected_base_sha: GitSha,
    pub candidate_sha: Option<GitSha>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeAttempted {
    pub change_id: ChangeId,
    pub attempted_by: ActorRef,
    pub method: crate::queue::MergeMethod,
    pub target_sha_at_attempt: GitSha,
    pub candidate_sha: GitSha,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeCompleted {
    pub change_id: ChangeId,
    pub resulting_sha: GitSha,
    pub method: crate::queue::MergeMethod,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeFailed {
    pub change_id: ChangeId,
    pub reason: String,
    pub transient: bool,
    pub failed_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_kind_name_is_stable() {
        let e = ChangeDiscovered {
            change_id: ChangeId::generate(),
            source_kind: "test".to_owned(),
            observed_at: Utc::now(),
        };
        let env = LifecycleEvent::ChangeDiscovered(e);
        assert_eq!(env.kind(), "change_discovered");
    }

    #[test]
    fn envelope_round_trip_json() {
        let env = EventEnvelope {
            event_id: EventId::generate(),
            aggregate_id: ChangeId::generate(),
            sequence: 7,
            occurred_at: Utc::now(),
            received_at: Utc::now(),
            actor: ActorRef::service("test"),
            causation_id: None,
            correlation_id: Some("run-1".to_owned()),
            source: ChangeSource::reconciliation("5min"),
            payload_digest: Digest::sha256_hex("deadbeef"),
        };
        let s = serde_json::to_string(&env).unwrap();
        let back: EventEnvelope = serde_json::from_str(&s).unwrap();
        assert_eq!(env, back);
    }
}
