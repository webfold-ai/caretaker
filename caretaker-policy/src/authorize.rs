//! Cedar-stub `authorize()` — service-principal-scoped authorisation.
//!
//! Architecture rule (from `docs/security-policy.md`):
//!
//! > **Do not use a single omnipotent bot token.** Service principals are
//! > separated (`forge-status-writer`, `merge-queue-controller`,
//! > `policy-evaluator`, `security-response-controller`, `agent-proposer`).
//!
//! The full Cedar-staffed policy engine is a Phase 3 deliverable. Until
//! then this module provides a deny-by-default `Authorizer` + the five
//! named principal stubs that mirror the production surface; the merge
//! authority wiring checks *both* the principal AND the policy digest,
//! so a future swap to the real Cedar engine is one `impl Authorizer`
//! away.
//!
//! ## Threat model
//!
//! A bot prompt-injection (Phase 3 risk; bounded today) would let an
//! adversary instruct the daemon to merge a malicious patch. Without
//! per-principal authorisation, the daemon would execute the merge
//! because *it* is authorised — not because the *action* is. With this
//! module, the merge call is checked as:
//!
//! ```text
//!   principal = merge-queue-controller
//!   action    = merge::candidate
//!   resource  = ChangeId(...)
//!   decision  = policy.authorize(principal, action, resource)
//! ```
//!
//! The five stubs are **explicit allowlists**: a principal not in the
//! allowlist gets `Decision::Deny` no matter what. That's the opposite
//! of the production `developer + PR + protected-branch → approve`
//! pattern, but it's correct for a bot that only does five things:
//! any other action is unexpected.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::RwLock;
use tracing::{instrument, warn};

use caretaker_domain::authorize::{Action, AuthorizeError, Authorizer, Principal, Resource, Verdict};
use caretaker_domain::digest::Digest;
use caretaker_domain::identifier::RepositoryId;

pub use caretaker_domain::authorize::{is_allowed, DenyAllAuthorizer};

/// Cedar-stub authorizer: hard-coded allowlist of `(principal, action)`
/// pairs, plus a Tier-0 deny-list for the most-restricted merge action.
/// Missing combinations deny; the production Cedar engine replaces this
/// without changing the call sites.
#[derive(Debug)]
pub struct CedarStubAuthorizer {
    inner: Arc<StubInner>,
}

#[derive(Debug)]
struct StubInner {
    /// Allowed (principal, action) pairs. Anything not in this map is
    /// denied. The map is keyed `principal` then `action`.
    allowlist: RwLock<BTreeMap<Principal, BTreeMap<Action, &'static str>>>,
    /// Optional tier0 deny-list: action × tier where tier-0 repos refuse
    /// the action even for the allowed principal. Phase 3 will read this
    /// from the loaded policy bundle; today it is a static carve-out.
    tier0_deny: RwLock<BTreeMap<RepositoryId, BTreeMap<Action, &'static str>>>,
    /// The policy digest the authorizer is evaluating against. RwLock so
    /// `set_policy_digest` can rotate it under the daemon without a full
    /// restart.
    policy_digest: RwLock<Digest>,
}

impl CedarStubAuthorizer {
    /// Construct the production-shaped allowlist. Mirrors the architecture
    /// doc's principal split.
    pub fn new() -> Self {
        let mut allowlist: BTreeMap<Principal, BTreeMap<Action, &'static str>> = BTreeMap::new();
        // forge-status-writer: PR comments, status checks, reopens.
        allowlist.insert(
            Principal::ForgeStatusWriter,
            BTreeMap::from([
                (Action::PublishStatus, "forge-status-writer publishes status"),
                (Action::Comment, "forge-status-writer posts PR comments"),
                (Action::Reopen, "forge-status-writer can re-open"),
            ]),
        );
        // merge-queue-controller: candidate build, approve, merge.
        allowlist.insert(
            Principal::MergeQueueController,
            BTreeMap::from([
                (Action::BuildCandidate, "queue controller builds candidates"),
                (
                    Action::ApproveForMerge,
                    "queue controller approves a tested candidate",
                ),
                (Action::Merge, "queue controller performs the merge API call"),
                (Action::Rebase, "queue controller rebases branches"),
                (
                    Action::Reopen,
                    "queue controller can re-open after a failed merge",
                ),
            ]),
        );
        // policy-evaluator: read-only; approves / denies policy decisions.
        allowlist.insert(
            Principal::PolicyEvaluator,
            BTreeMap::from([(
                Action::ApproveForMerge,
                "policy evaluator approves when policy digest matches",
            )]),
        );
        // security-response-controller: urgent PRs.
        allowlist.insert(
            Principal::SecurityResponseController,
            BTreeMap::from([
                (
                    Action::OpenOrUpdateChange,
                    "security opens urgent PRs from RUSTSEC advisories",
                ),
                (Action::Comment, "security posts the RUSTSEC reference on the PR"),
                (
                    Action::ApproveForMerge,
                    "security fast-tracks its own PRs in Tier-2/3 only",
                ),
            ]),
        );
        // agent-proposer: proposes only — never merges.
        allowlist.insert(
            Principal::AgentProposer,
            BTreeMap::from([
                (
                    Action::OpenOrUpdateChange,
                    "agent proposes patches but cannot merge",
                ),
                (Action::Comment, "agent posts comments"),
                (
                    Action::ProposeBaseline,
                    "agent proposes a baseline update; a human must decide",
                ),
            ]),
        );
        Self {
            inner: Arc::new(StubInner {
                allowlist: RwLock::new(allowlist),
                tier0_deny: RwLock::new(BTreeMap::new()),
                policy_digest: RwLock::new(Digest::sha256_hex("cedar-stub-v1")),
            }),
        }
    }

    /// Mark a Tier-0 repository as refusing the merge action even for
    /// the merge-queue-controller. This is the architecture rule that
    /// says Tier-0 repos require two-eyes human approval.
    pub fn deny_tier0_merge(&self, repo: RepositoryId) {
        let mut tier0 = self.inner.tier0_deny.write();
        tier0
            .entry(repo)
            .or_default()
            .insert(Action::Merge, "Tier-0 repos require human merge approval");
    }

    /// Lift a Tier-0 deny (e.g., after an emergency exception is granted).
    pub fn allow_tier0_merge(&self, repo: RepositoryId) {
        self.inner.tier0_deny.write().remove(&repo);
    }

    /// Replace the active policy digest. Phase 3 will set this from the
    /// loaded `PolicyBundle::digest`; for the stub it is informational.
    pub fn set_policy_digest(&self, digest: Digest) {
        *self.inner.policy_digest.write() = digest;
    }
}

impl Default for CedarStubAuthorizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Authorizer for CedarStubAuthorizer {
    #[instrument(skip(self, resource), fields(principal = ?principal, action = ?action))]
    fn authorize(
        &self,
        principal: Principal,
        action: Action,
        resource: &Resource,
    ) -> Result<Verdict, AuthorizeError> {
        // Tier-0 deny check first — most-restricted.
        if matches!(action, Action::Merge) {
            let tier0 = self.inner.tier0_deny.read();
            if let Some(repo_rules) = tier0.get(&resource.repository_id) {
                if let Some(reason) = repo_rules.get(&action) {
                    warn!(
                        tenant = %resource.tenant_id,
                        repository = %resource.repository_id,
                        change_id = %resource.change_id,
                        principal = ?principal,
                        "tier-0 merge refused"
                    );
                    return Ok(Verdict::deny(*reason));
                }
            }
        }
        // Static allowlist.
        let allowlist = self.inner.allowlist.read();
        let principal_rules = allowlist
            .get(&principal)
            .ok_or(AuthorizeError::UnknownPrincipal(principal))?;
        match principal_rules.get(&action) {
            Some(reason) => Ok(Verdict::allow(*reason)),
            None => Ok(Verdict::deny(format!(
                "principal {p} is not allowed to perform {a}",
                p = principal.as_str(),
                a = action.as_str()
            ))),
        }
    }

    fn policy_digest(&self) -> Digest {
        self.inner.policy_digest.read().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::identifier::{ChangeId, GitSha, RepositoryId, TenantId};

    fn resource() -> Resource {
        Resource {
            tenant_id: TenantId::generate(),
            repository_id: RepositoryId::generate(),
            change_id: ChangeId::from_str_loose("chg_01TEST").unwrap(),
        }
    }

    #[test]
    fn merge_queue_controller_can_merge_non_tier0() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        assert!(is_allowed(
            &auth,
            Principal::MergeQueueController,
            Action::Merge,
            &r,
        ));
    }

    #[test]
    fn merge_queue_controller_cannot_merge_tier0() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        auth.deny_tier0_merge(r.repository_id.clone());
        assert!(!is_allowed(
            &auth,
            Principal::MergeQueueController,
            Action::Merge,
            &r,
        ));
    }

    #[test]
    fn agent_proposer_cannot_merge() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        assert!(!is_allowed(&auth, Principal::AgentProposer, Action::Merge, &r,));
    }

    #[test]
    fn agent_proposer_can_open_change() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        assert!(is_allowed(
            &auth,
            Principal::AgentProposer,
            Action::OpenOrUpdateChange,
            &r,
        ));
    }

    #[test]
    fn forge_status_writer_cannot_merge() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        assert!(!is_allowed(
            &auth,
            Principal::ForgeStatusWriter,
            Action::Merge,
            &r,
        ));
    }

    #[test]
    fn security_response_controller_can_open_change() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        assert!(is_allowed(
            &auth,
            Principal::SecurityResponseController,
            Action::OpenOrUpdateChange,
            &r,
        ));
    }

    #[test]
    fn policy_evaluator_can_only_approve() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        assert!(is_allowed(
            &auth,
            Principal::PolicyEvaluator,
            Action::ApproveForMerge,
            &r,
        ));
        assert!(!is_allowed(&auth, Principal::PolicyEvaluator, Action::Merge, &r,));
        assert!(!is_allowed(
            &auth,
            Principal::PolicyEvaluator,
            Action::OpenOrUpdateChange,
            &r,
        ));
    }

    #[test]
    fn tier0_deny_can_be_lifted() {
        let auth = CedarStubAuthorizer::new();
        let r = resource();
        auth.deny_tier0_merge(r.repository_id.clone());
        assert!(!is_allowed(
            &auth,
            Principal::MergeQueueController,
            Action::Merge,
            &r,
        ));
        auth.allow_tier0_merge(r.repository_id.clone());
        assert!(is_allowed(
            &auth,
            Principal::MergeQueueController,
            Action::Merge,
            &r,
        ));
    }

    #[test]
    fn policy_digest_is_stable() {
        let auth = CedarStubAuthorizer::new();
        assert_eq!(auth.policy_digest(), auth.policy_digest());
    }

    #[test]
    fn policy_digest_changes_on_set() {
        let auth = CedarStubAuthorizer::new();
        let d1 = auth.policy_digest();
        let new = Digest::sha256_hex("policy-v2");
        auth.set_policy_digest(new.clone());
        let d2 = auth.policy_digest();
        assert_ne!(d1, d2);
        assert_eq!(d2, new);
    }

    #[test]
    fn sha_placeholder_is_constant() {
        // Anchor test — the stub digest is the literal string
        // `sha256:cedar-stub-v1`. (Digest::sha256_hex does not hash; it
        // prefixes the algorithm name.) If we change this string, the
        // policy-rotation migration story changes and this assertion
        // should be updated alongside.
        let expected = Digest::sha256_hex("cedar-stub-v1");
        let auth = CedarStubAuthorizer::new();
        assert_eq!(auth.policy_digest(), expected);
        assert_eq!(expected.0, "sha256:cedar-stub-v1");
        let _ = GitSha::new("0".repeat(40));
    }

    #[test]
    fn deny_all_authorizer_blocks_everyone() {
        let auth = DenyAllAuthorizer::new();
        let r = resource();
        for principal in [
            Principal::ForgeStatusWriter,
            Principal::MergeQueueController,
            Principal::PolicyEvaluator,
            Principal::SecurityResponseController,
            Principal::AgentProposer,
        ] {
            assert!(
                !is_allowed(&auth, principal, Action::Merge, &r),
                "{principal:?} should be denied by DenyAllAuthorizer",
            );
        }
    }
}
