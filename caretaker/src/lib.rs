//! `caretaker` umbrella library. Re-exports every public surface so a
//! downstream binary can `use caretaker::*` and reach every crate.

#![forbid(unsafe_code)]

pub use caretaker_bump as bump;
pub use caretaker_cargo as cargo;
pub use caretaker_dashboard as dashboard;
pub use caretaker_datasource as datasource;
pub use caretaker_domain as domain;
pub use caretaker_evidence as evidence;
pub use caretaker_forge as forge;
pub use caretaker_forge_gitea as forge_gitea;
pub use caretaker_forge_github as forge_github;
pub use caretaker_forge_gitlab as forge_gitlab;
pub use caretaker_inventory as inventory;
pub use caretaker_merge as merge;
pub use caretaker_ossf as ossf;
pub use caretaker_planner as planner;
pub use caretaker_policy as policy;
pub use caretaker_review as review;
pub use caretaker_verification as verification;
pub use caretaker_worker as worker;

pub mod prelude {
    //! Common imports for a downstream binary or integration test.
    pub use crate::domain::{
        identifier::{BranchName, ChangeId, GitSha, PatchId, PlanId, RepositoryId, TenantId},
        Canonical, Change, ChangeKind, ChangeOrigin, EvaluationState, LifecycleState, MergeMethod,
        PolicyDecision, ProviderKind, QueueState, ReviewState,
    };
    pub use crate::forge::{
        ForgeAdapter, ForgeCapabilities, ForgeError, ForgeRegistry, ListingScope, NativeChangeSnapshot,
        NativeCommentRef, NativeRepositoryRef, NormalisedEvent, RebaseOutcome, VerifiedWebhook,
    };
    pub use crate::worker::{PatchOutcome, PatchRequest, Worker};
}
