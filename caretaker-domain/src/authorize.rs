//! `Authorizer` trait — the contract every merge-authority engine satisfies.
//!
//! This is the canonical surface that any Cedar / OPA / CUE / hand-rolled
//! engine plugs into. `caretaker-policy::CedarStubAuthorizer` is the
//! in-tree Phase-1 implementation; Phase 3 swaps in a compiled Cedar
//! engine without changing the call sites.
//!
//! Architecture rule (from `docs/security-policy.md`):
//!
//! > Do not give AI agents merge authority. Propose; human approves;
//! > daemon merges.
//!
//! The authorizer is the only place that decides "may `principal`
//! perform `action` on `resource`?". Any merge API call must be gated
//! by `authorizer.authorize(principal, action, resource).is_allowed()`.
//! Calling `forge.merge(...)` without the gate is a rank-0 floor
//! violation.

#![forbid(unsafe_code)]

use crate::digest::Digest;
use crate::identifier::{ChangeId, RepositoryId, TenantId};
use serde::{Deserialize, Serialize};

/// A service principal. These are the **only** identities the caretaker
/// daemon may act under; there is no omnipotent `caretaker-bot` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Principal {
    /// Writes forge status (PR comments, check runs, commit statuses).
    ForgeStatusWriter,
    /// Owns the merge queue — drives candidate build + merge API calls.
    MergeQueueController,
    /// Runs the policy evaluator against `Change` rows.
    PolicyEvaluator,
    /// Owns the urgent remediation flow (RUSTSEC-driven PRs).
    SecurityResponseController,
    /// Generates patch proposals via the agent subsystem. May propose
    /// but cannot merge.
    AgentProposer,
}

impl Principal {
    /// Human-readable identifier used in audit logs and dashboard.
    pub fn as_str(&self) -> &'static str {
        match self {
            Principal::ForgeStatusWriter => "forge-status-writer",
            Principal::MergeQueueController => "merge-queue-controller",
            Principal::PolicyEvaluator => "policy-evaluator",
            Principal::SecurityResponseController => "security-response-controller",
            Principal::AgentProposer => "agent-proposer",
        }
    }
}

/// The action being authorised. The set is closed; adding an action
/// means adding a stub in the implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Open or update a PR / MR.
    OpenOrUpdateChange,
    /// Publish a status check on a commit or PR.
    PublishStatus,
    /// Comment on a PR / MR.
    Comment,
    /// Approve a change for merge (read-only semantic check; the merge
    /// itself is a separate action).
    ApproveForMerge,
    /// Perform the actual merge API call. Most-restricted action.
    Merge,
    /// Run the merge-candidate builder (synthetic merge tree + tests).
    BuildCandidate,
    /// Rebase a change onto a new base SHA.
    Rebase,
    /// Re-open a closed change.
    Reopen,
    /// Propose that a visual baseline be accepted (`baseline.propose`).
    /// Any principal may propose; a proposal never changes a baseline's
    /// accepted state.
    #[serde(rename = "baseline.propose")]
    ProposeBaseline,
    /// Accept a visual baseline (`baseline.accept`). **Human-only**: no
    /// service principal or agent is ever allowed, see
    /// `caretaker-policy::baseline`.
    #[serde(rename = "baseline.accept")]
    AcceptBaseline,
    /// Reject a visual baseline (`baseline.reject`). **Human-only**.
    #[serde(rename = "baseline.reject")]
    RejectBaseline,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::OpenOrUpdateChange => "open-or-update-change",
            Action::PublishStatus => "publish-status",
            Action::Comment => "comment",
            Action::ApproveForMerge => "approve-for-merge",
            Action::Merge => "merge",
            Action::BuildCandidate => "build-candidate",
            Action::Rebase => "rebase",
            Action::Reopen => "reopen",
            Action::ProposeBaseline => "baseline.propose",
            Action::AcceptBaseline => "baseline.accept",
            Action::RejectBaseline => "baseline.reject",
        }
    }
}

/// Resource the action targets. Carries enough context to apply the
/// per-tenant / per-repo rule later without re-reading the change row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub change_id: ChangeId,
}

/// The decision returned by the authorizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    Allow,
    Deny,
}

/// Why a decision was made. The match must be `Decision::Allow` for the
/// action to proceed; `Decision::Deny` may be inspected by the caller
/// for telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub decision: Decision,
    pub reason: String,
}

impl Verdict {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Allow,
            reason: reason.into(),
        }
    }
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Deny,
            reason: reason.into(),
        }
    }
    pub fn is_allowed(&self) -> bool {
        matches!(self.decision, Decision::Allow)
    }
}

/// Authorizer error surface. Implementations may surface their own
/// internal errors; the trait returns `Result` so callers can decide
/// whether an internal error is `Deny` (deny-by-default) or a hard fail.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizeError {
    #[error("principal not registered: {0:?}")]
    UnknownPrincipal(Principal),

    #[error("authorizer internal: {0}")]
    Internal(String),
}

/// The authorizer contract. Implementations: `CedarStubAuthorizer`
/// (Phase 1, in `caretaker-policy`), compiled Cedar (Phase 3).
pub trait Authorizer: Send + Sync {
    /// Evaluate `(principal, action, resource)` against the active policy.
    fn authorize(
        &self,
        principal: Principal,
        action: Action,
        resource: &Resource,
    ) -> Result<Verdict, AuthorizeError>;

    /// The policy digest the authorizer is currently evaluating against.
    /// Every `authorize()` call records this; mismatches between the
    /// daemon's loaded digest and the authorizer's digest are a fail-fast
    /// signal that the policy was rotated under the daemon's feet.
    fn policy_digest(&self) -> Digest;
}

/// Convenience for callers: collapses `authorize(...).map(|v| v.is_allowed())`,
/// converts errors into `Deny` (deny-by-default), and emits an
/// `AuthorizerVerdict` event to the global evidence stream.
///
/// The verdict is emitted **after** the call so callers on the hot
/// path can treat this as fire-and-forget; the event sink is
/// non-blocking (see `caretaker_evidence`).
pub fn is_allowed<A: Authorizer + ?Sized>(
    authorizer: &A,
    principal: Principal,
    action: Action,
    resource: &Resource,
) -> bool {
    let result = authorizer.authorize(principal, action, resource);
    let verdict = result.as_ref();
    let allowed = verdict.map(|v| v.is_allowed()).unwrap_or(false);
    let reason = match verdict {
        Ok(v) => v.reason.clone(),
        Err(e) => format!("authorizer error (deny-by-default): {e}"),
    };
    let policy_digest = authorizer.policy_digest().to_string();
    let event = if allowed {
        caretaker_evidence::AuthorizerVerdictEvent::allow(
            principal.as_str(),
            action.as_str(),
            reason,
            policy_digest,
            std::any::type_name::<A>(),
            resource.tenant_id.to_string(),
            resource.repository_id.to_string(),
            resource.change_id.to_string(),
        )
    } else {
        caretaker_evidence::AuthorizerVerdictEvent::deny(
            principal.as_str(),
            action.as_str(),
            reason,
            policy_digest,
            std::any::type_name::<A>(),
            resource.tenant_id.to_string(),
            resource.repository_id.to_string(),
            resource.change_id.to_string(),
        )
    };
    caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::AuthorizerVerdict(event));
    allowed
}

/// Convenience for callers that need the verdict itself (with the
/// reason field), not just the bool. Emits the same `AuthorizerVerdict`
/// event as `is_allowed` so the audit trail is uniform.
pub fn evaluate<A: Authorizer + ?Sized>(
    authorizer: &A,
    principal: Principal,
    action: Action,
    resource: &Resource,
) -> Result<Verdict, AuthorizeError> {
    let result = authorizer.authorize(principal, action, resource);
    let verdict = result.as_ref();
    let reason = match verdict {
        Ok(v) => v.reason.clone(),
        Err(e) => format!("authorizer error (deny-by-default): {e}"),
    };
    let policy_digest = authorizer.policy_digest().to_string();
    let event = if let Ok(v) = verdict {
        if v.is_allowed() {
            caretaker_evidence::AuthorizerVerdictEvent::allow(
                principal.as_str(),
                action.as_str(),
                reason,
                policy_digest,
                std::any::type_name::<A>(),
                resource.tenant_id.to_string(),
                resource.repository_id.to_string(),
                resource.change_id.to_string(),
            )
        } else {
            caretaker_evidence::AuthorizerVerdictEvent::deny(
                principal.as_str(),
                action.as_str(),
                reason,
                policy_digest,
                std::any::type_name::<A>(),
                resource.tenant_id.to_string(),
                resource.repository_id.to_string(),
                resource.change_id.to_string(),
            )
        }
    } else {
        caretaker_evidence::AuthorizerVerdictEvent::deny(
            principal.as_str(),
            action.as_str(),
            reason,
            policy_digest,
            std::any::type_name::<A>(),
            resource.tenant_id.to_string(),
            resource.repository_id.to_string(),
            resource.change_id.to_string(),
        )
    };
    caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::AuthorizerVerdict(event));
    result
}

/// Sentinel authorizer that **denies everything**. Used in tests and as
/// the daemon's default before any policy bundle is loaded. The name
/// makes a typo in production wiring fail loud: `DenialAuthorizer`
/// is grep-able from the logs, not silently "permissive".
#[derive(Debug)]
pub struct DenyAllAuthorizer {
    digest: Digest,
}

impl DenyAllAuthorizer {
    pub fn new() -> Self {
        Self {
            digest: Digest::sha256_hex("deny-all-v1"),
        }
    }
}

impl Default for DenyAllAuthorizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Authorizer for DenyAllAuthorizer {
    fn authorize(
        &self,
        principal: Principal,
        action: Action,
        resource: &Resource,
    ) -> Result<Verdict, AuthorizeError> {
        let _ = (principal, action, resource);
        Ok(Verdict::deny(
            "no policy bundle loaded — deny-all is the only safe default",
        ))
    }

    fn policy_digest(&self) -> Digest {
        self.digest.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource() -> Resource {
        Resource {
            tenant_id: crate::identifier::TenantId::generate(),
            repository_id: crate::identifier::RepositoryId::generate(),
            change_id: crate::identifier::ChangeId::from_str_loose("chg_01TEST").unwrap(),
        }
    }

    #[test]
    fn deny_all_blocks_every_principal() {
        let auth = DenyAllAuthorizer::new();
        for principal in [
            Principal::ForgeStatusWriter,
            Principal::MergeQueueController,
            Principal::PolicyEvaluator,
            Principal::SecurityResponseController,
            Principal::AgentProposer,
        ] {
            assert!(
                !is_allowed(&auth, principal, Action::Merge, &resource()),
                "{principal:?} should be denied by DenyAllAuthorizer",
            );
        }
    }

    #[test]
    fn principal_as_str_is_stable() {
        // The string is part of the public audit surface; don't change it
        // without a migration plan.
        assert_eq!(Principal::MergeQueueController.as_str(), "merge-queue-controller");
        assert_eq!(Principal::AgentProposer.as_str(), "agent-proposer");
    }

    #[test]
    fn action_as_str_is_stable() {
        assert_eq!(Action::Merge.as_str(), "merge");
        assert_eq!(Action::BuildCandidate.as_str(), "build-candidate");
    }

    #[test]
    fn baseline_actions_have_stable_audit_names() {
        assert_eq!(Action::AcceptBaseline.as_str(), "baseline.accept");
        assert_eq!(Action::RejectBaseline.as_str(), "baseline.reject");
        assert_eq!(Action::ProposeBaseline.as_str(), "baseline.propose");
        let wire = serde_json::to_string(&Action::AcceptBaseline).unwrap();
        assert_eq!(wire, "\"baseline.accept\"");
        assert_eq!(
            serde_json::from_str::<Action>(&wire).unwrap(),
            Action::AcceptBaseline
        );
    }

    #[test]
    fn deny_all_blocks_baseline_acceptance_for_every_service_principal() {
        let auth = DenyAllAuthorizer::new();
        for principal in [
            Principal::ForgeStatusWriter,
            Principal::MergeQueueController,
            Principal::PolicyEvaluator,
            Principal::SecurityResponseController,
            Principal::AgentProposer,
        ] {
            for action in [Action::AcceptBaseline, Action::RejectBaseline] {
                assert!(!is_allowed(&auth, principal, action, &resource()));
            }
        }
    }

    #[test]
    fn verdict_is_allowed_is_consistent() {
        let allow = Verdict::allow("ok");
        let deny = Verdict::deny("no");
        assert!(allow.is_allowed());
        assert!(!deny.is_allowed());
    }
}
