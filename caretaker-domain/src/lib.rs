//! Canonical types for `caretaker`.
//!
//! Every other crate depends on this one. Nothing in this crate depends on a
//! network adapter or a SQL driver. The shape that lands in `Event` rows,
//! in the `migrations/` schema, and in the queue is declared here and only
//! here — the rest of the workspace references it.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]
#![warn(missing_debug_implementations)]

pub mod authorize;
pub mod change;
pub mod dependency;
pub mod digest;
pub mod error;
pub mod evaluation;
pub mod event;
pub mod evidence;
pub mod forge_kind;
pub mod gsoc;
pub mod harness_policy;
pub mod identifier;
pub mod lifecycle;
pub mod policy;
pub mod qa;
pub mod qa_api;
pub mod qa_store;
pub mod queue;
pub mod redact;
pub mod review;
pub mod run_submission;
pub mod stamp;

pub use change::{
    Change, ChangeKind, ChangeMetadata, ChangeOrigin, MergeState, NativeChangeRef, ProviderRef,
    RepositoryRef, SourceRevision, TargetRevision,
};
pub use dependency::{ChangeDependency, DependencyKind, RequiredDependencyState};
pub use digest::{Digest, DigestAlgorithm};
pub use error::DomainError;
pub use evaluation::{EvaluationOutcome, EvaluationSubject, ProfileId};
pub use event::{
    ActorRef, ChangeDiscovered, ChangeOpened, ChangeSource, CheckReported, EvaluationCompleted,
    EvaluationStarted, EventEnvelope, ExceptionExpired, ExceptionGranted, ExceptionRequested, HeadChanged,
    LifecycleEvent, MergeAttempted, MergeAuthorized, MergeCompleted, MergeFailed, PolicyEvaluated,
    QueueEntered, QueueRequested, ReviewSubmitted,
};
pub use evidence::{
    ArtifactRef, AttestationRef, Conclusion, Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity,
};
pub use forge_kind::ProviderKind;
pub use harness_policy::{
    HarnessPolicy, HarnessPolicyError, PolicyActor, PolicyReceipt, ReceiptOutcome, HARNESS_POLICY_PATH,
    HARNESS_POLICY_SCHEMA, HARNESS_POLICY_SCHEMA_VERSION,
};
pub use identifier::{
    BaselineId, BranchName, CampaignId, ChangeId, EventId, EvidenceId, GitSha, HumanId, PatchId, PlanId,
    PolicyReceiptId, QaFindingId, QaRunId, RepositoryId, ReviewFindingId, ReviewRunId, SnapshotId, TenantId,
};
pub use lifecycle::{EvaluationState, LifecycleState};
pub use policy::{Exception, ExceptionExpiry, PolicyDecision, PolicyState, PolicySummary};
pub use qa::{
    A11yConfidence, A11yFinding, A11yLevel, A11ySeverity, BaselineDecision, BaselineError, BaselineRecord,
    BaselineStatus, Blake3Hash, ChangedRegionSummary, DecisionActor, ImageSize, QaFileRef, QaKind,
    QaPublication, QaRun, QaRunReport, QaSchemaError, QaSummary, QaVerdict, QaVisualRecord, RegionBox,
    RuleId, SchemaVersion, SecurityFinding, SecuritySeverity, SuccessCriterion, Suppression, TargetKey,
    TargetName, ViewportSpec, VisualCheckResult, VisualStatus,
};
pub use qa_store::{CandidateWrite, QaRepoError, QaRepository};
pub use queue::{MergeMethod, QueueState};
pub use review::{
    ApprovalGrant, ApprovalKind, FindingDisposition, FindingOrigin, FindingSeverity,
    FormalVerificationReport, FormalVerificationStatus, ReviewFinding, ReviewPath, ReviewPathError,
    ReviewRun, ReviewRunState, ReviewState,
};
pub use stamp::{
    normalize_emoji, ReviewStamp, StampAction, StampActor, StampEmoji, StampError, StampSource,
    STAMP_EMOJI_NAMES,
};

/// Marker trait for types that survive `cargo fmt --check` and serialize to
/// both JSON and the SQLx row representation round-trip.
pub trait Canonical: serde::Serialize + serde::de::DeserializeOwned + Send + Sync + 'static {}

impl<T> Canonical for T where T: serde::Serialize + serde::de::DeserializeOwned + Send + Sync + 'static {}
