//! Baseline workflow authorisation: `baseline.accept` and `baseline.reject`
//! are **human-only**.
//!
//! * [`BaselinePolicy`] evaluates the rule written in
//!   `policies/baseline.cedar`: authenticated humans may accept/reject;
//!   service principals (agents included) never may; only `agent-proposer`
//!   may propose.
//! * [`BaselineService`] is the only entry point the dashboard and
//!   `caretakerctl` use to change a baseline. It authorizes first (policy,
//!   then the optional [`BaselineGate`]), records an `AuthorizerVerdict`
//!   evidence event for the decision, and only then touches the store.
//! * [`BaselineGate`] is the hook where a governance gate such as TeloS is
//!   consulted. It is a trait; nothing here links `telos`.
//!
//! ## TeloS integration point
//!
//! `telos gate <tool> <payload>` evaluates a claim against its policy bundle,
//! emits an `AuthorizerVerdict` to the audit log, and only an `allow` verdict
//! lets the action proceed. An implementation of [`BaselineGate`] maps onto
//! it: tool `caretaker.baseline`, payload [`GateRequest::payload`], verdict
//! `allow` -> [`GateVerdict::Allow`], `deny` -> [`GateVerdict::Deny`], and any
//! failure to reach or run the gate -> [`GateVerdict::Unavailable`], which
//! **denies** (fail closed). The gate is additive: it can only make a
//! decision stricter, never permit what [`BaselinePolicy`] denies.
//! `caretakerd` already carries an optional `telos-policy` dependency behind
//! its `telos-review` feature; wiring a gate there is a daemon concern.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::json;
use thiserror::Error;
use tracing::instrument;

use caretaker_domain::authorize::{Action, Resource};
use caretaker_domain::authorize::{Principal, Verdict};
use caretaker_domain::{
    BaselineDecision, BaselineId, BaselineRecord, BranchName, ChangeId, DecisionActor, Digest, GitSha,
    HumanId, QaRepoError, QaRepository, TenantId,
};

/// The Cedar source of the rule, as shipped.
pub const BASELINE_CEDAR: &str = include_str!("../policies/baseline.cedar");

/// Native evaluator for `policies/baseline.cedar`.
#[derive(Debug, Clone)]
pub struct BaselinePolicy {
    digest: Digest,
}

impl Default for BaselinePolicy {
    fn default() -> Self {
        use sha2::Digest as _;
        Self {
            digest: Digest::sha256_hex(&hex::encode(sha2::Sha256::digest(BASELINE_CEDAR.as_bytes()))),
        }
    }
}

impl BaselinePolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// May `actor` perform `action`? Deny by default.
    pub fn evaluate(&self, actor: &DecisionActor, action: Action) -> Verdict {
        match (action, actor) {
            (Action::AcceptBaseline | Action::RejectBaseline, DecisionActor::Human(_)) => {
                Verdict::allow("an authenticated human may decide a baseline")
            }
            (Action::AcceptBaseline | Action::RejectBaseline, DecisionActor::Service(p)) => {
                Verdict::deny(format!(
                    "{} is a service principal: {} is human-only",
                    p.as_str(),
                    action.as_str()
                ))
            }
            (Action::ProposeBaseline, DecisionActor::Service(Principal::AgentProposer)) => {
                Verdict::allow("agent-proposer may propose; a human must still decide")
            }
            (Action::ProposeBaseline, _) => {
                Verdict::deny("only the agent-proposer service principal proposes baselines")
            }
            (other, _) => Verdict::deny(format!("{} is not a baseline action", other.as_str())),
        }
    }
}

/// What the optional governance gate sees.
#[derive(Debug, Clone)]
pub struct GateRequest<'a> {
    pub action: Action,
    pub actor: &'a DecisionActor,
    pub baseline: &'a BaselineRecord,
}

impl GateRequest<'_> {
    /// TeloS tool name for `telos gate <tool> <payload>`.
    pub const TOOL: &'static str = "caretaker.baseline";

    /// The JSON payload for `telos gate`. Identifiers and hashes only; no
    /// image bytes and no producer-controlled text.
    pub fn payload(&self) -> serde_json::Value {
        json!({
            "action": self.action.as_str(),
            "actor": self.actor.to_string(),
            "actor_kind": if self.actor.is_human() { "human" } else { "service" },
            "baseline_id": self.baseline.id.to_string(),
            "repository_id": self.baseline.repository_id.to_string(),
            "branch": self.baseline.branch.to_string(),
            "target": self.baseline.target.canonical(),
            "content_blake3": self.baseline.content.to_string(),
            "replaces_blake3": self.baseline.replaces.as_ref().map(ToString::to_string),
            "change_id": self.baseline.change_id.as_ref().map(ToString::to_string),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
    Allow,
    Deny(String),
    /// The gate could not be consulted. Treated as a denial.
    Unavailable(String),
}

/// Extra governance consulted after [`BaselinePolicy`] allows. See the module
/// docs for the TeloS mapping.
pub trait BaselineGate: Send + Sync {
    fn consult(&self, request: &GateRequest<'_>) -> GateVerdict;
}

#[derive(Debug, Error)]
pub enum BaselineServiceError {
    #[error("{action} denied for {actor}: {reason}")]
    Denied {
        actor: String,
        action: &'static str,
        reason: String,
    },

    #[error(transparent)]
    Store(#[from] QaRepoError),
}

/// Authorized access to baseline state changes.
#[derive(Clone)]
pub struct BaselineService {
    repo: QaRepository,
    policy: BaselinePolicy,
    gate: Option<Arc<dyn BaselineGate>>,
    tenant_id: TenantId,
}

impl std::fmt::Debug for BaselineService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaselineService")
            .field("gate", &self.gate.is_some())
            .finish_non_exhaustive()
    }
}

impl BaselineService {
    pub fn new(repo: QaRepository, tenant_id: TenantId) -> Self {
        Self {
            repo,
            policy: BaselinePolicy::new(),
            gate: None,
            tenant_id,
        }
    }

    /// Require an additional governance gate (for example TeloS).
    pub fn with_gate(mut self, gate: Arc<dyn BaselineGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    pub fn repository(&self) -> &QaRepository {
        &self.repo
    }

    fn authorize(
        &self,
        actor: &DecisionActor,
        action: Action,
        baseline: &BaselineRecord,
    ) -> Result<(), BaselineServiceError> {
        let mut verdict = self.policy.evaluate(actor, action);
        if verdict.is_allowed() {
            if let Some(gate) = &self.gate {
                let gv = gate.consult(&GateRequest {
                    action,
                    actor,
                    baseline,
                });
                match gv {
                    GateVerdict::Allow => {}
                    GateVerdict::Deny(why) => {
                        verdict = Verdict::deny(format!("governance gate denied: {why}"))
                    }
                    GateVerdict::Unavailable(why) => {
                        verdict = Verdict::deny(format!("governance gate unavailable (fail closed): {why}"));
                    }
                }
            }
        }
        let resource = Resource {
            tenant_id: self.tenant_id.clone(),
            repository_id: baseline.repository_id.clone(),
            change_id: baseline
                .change_id
                .clone()
                .unwrap_or_else(|| ChangeId::from_stable_key(&format!("baseline|{}", baseline.id))),
        };
        emit_verdict(actor, action, &verdict, &self.policy, &resource);
        if verdict.is_allowed() {
            Ok(())
        } else {
            Err(BaselineServiceError::Denied {
                actor: actor.to_string(),
                action: action.as_str(),
                reason: verdict.reason,
            })
        }
    }

    /// Accept or reject a baseline. The actor must be an authenticated
    /// human; anything else is denied before the store is touched.
    #[instrument(skip(self, actor), fields(actor = %actor, baseline = %id), err)]
    pub fn decide(
        &self,
        actor: &DecisionActor,
        id: &BaselineId,
        decision: BaselineDecision,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<BaselineRecord, BaselineServiceError> {
        let record = self
            .repo
            .get_baseline(id)?
            .ok_or_else(|| QaRepoError::BaselineNotFound(id.clone()))?;
        self.authorize(actor, decision.action(), &record)?;
        let human: HumanId = match actor {
            DecisionActor::Human(h) => h.clone(),
            // Unreachable: the policy denies every non-human above. Kept as a
            // second, independent line of defence.
            DecisionActor::Service(p) => {
                return Err(BaselineServiceError::Denied {
                    actor: actor.to_string(),
                    action: decision.action().as_str(),
                    reason: format!("{} is not human", p.as_str()),
                })
            }
        };
        Ok(self.repo.decide_baseline(id, decision, human, now, reason)?)
    }

    /// An agent proposes accepting a candidate. Recorded with the proposer;
    /// the baseline stays undecided.
    #[instrument(skip(self, actor), fields(actor = %actor, baseline = %id), err)]
    pub fn propose(
        &self,
        actor: &DecisionActor,
        id: &BaselineId,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<BaselineRecord, BaselineServiceError> {
        let record = self
            .repo
            .get_baseline(id)?
            .ok_or_else(|| QaRepoError::BaselineNotFound(id.clone()))?;
        self.authorize(actor, Action::ProposeBaseline, &record)?;
        let DecisionActor::Service(principal) = actor else {
            return Err(BaselineServiceError::Denied {
                actor: actor.to_string(),
                action: Action::ProposeBaseline.as_str(),
                reason: "only service principals propose".to_owned(),
            });
        };
        Ok(self.repo.propose_baseline(id, *principal, now, reason)?)
    }

    /// After a change merged: promote its human-accepted baselines to the
    /// default branch at `merge_sha`. This copies decisions that humans
    /// already made; it decides nothing.
    #[instrument(skip(self), err)]
    pub fn promote_on_merge(
        &self,
        change_id: &ChangeId,
        default_branch: &BranchName,
        merge_sha: &GitSha,
        now: DateTime<Utc>,
    ) -> Result<Vec<BaselineRecord>, BaselineServiceError> {
        Ok(self
            .repo
            .promote_accepted(change_id, default_branch, now, Some(merge_sha))?)
    }
}

fn emit_verdict(
    actor: &DecisionActor,
    action: Action,
    verdict: &Verdict,
    policy: &BaselinePolicy,
    resource: &Resource,
) {
    let args = (
        actor.to_string(),
        action.as_str(),
        verdict.reason.clone(),
        policy.digest().to_string(),
        "caretaker-policy::baseline",
        resource.tenant_id.to_string(),
        resource.repository_id.to_string(),
        resource.change_id.to_string(),
    );
    let event = if verdict.is_allowed() {
        caretaker_evidence::AuthorizerVerdictEvent::allow(
            args.0, args.1, args.2, args.3, args.4, args.5, args.6, args.7,
        )
    } else {
        caretaker_evidence::AuthorizerVerdictEvent::deny(
            args.0, args.1, args.2, args.3, args.4, args.5, args.6, args.7,
        )
    };
    caretaker_evidence::emit(&caretaker_evidence::EvidenceEvent::AuthorizerVerdict(event));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use caretaker_domain::authorize::Authorizer;
    use caretaker_domain::{
        BaselineStatus, Blake3Hash, RepositoryId, SnapshotId, TargetKey, TargetName, ViewportSpec,
    };
    use chrono::TimeZone;

    use crate::CedarStubAuthorizer;

    const ALL_SERVICE: [Principal; 5] = [
        Principal::ForgeStatusWriter,
        Principal::MergeQueueController,
        Principal::PolicyEvaluator,
        Principal::SecurityResponseController,
        Principal::AgentProposer,
    ];

    fn ts(h: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 9, h, 0, 0).unwrap()
    }

    fn human(n: &str) -> DecisionActor {
        DecisionActor::Human(HumanId::new(n).unwrap())
    }

    fn candidate() -> BaselineRecord {
        let repo = RepositoryId::from_stable_key("github/acme/web");
        let branch = BranchName::new("feat/x");
        let target = TargetKey {
            name: TargetName::parse("home").unwrap(),
            viewport: ViewportSpec {
                name: "d".into(),
                width: 1280,
                height: 720,
            },
            theme: "light".into(),
            locale: "en-US".into(),
        };
        let content = Blake3Hash::parse(&"b".repeat(64)).unwrap();
        BaselineRecord {
            id: BaselineRecord::stable_id(&repo, &branch, &target, &content),
            repository_id: repo,
            branch,
            target,
            content,
            width: 1280,
            height: 720,
            snapshot_id: SnapshotId::generate(),
            status: BaselineStatus::Pending,
            proposed_by: None,
            proposed_at: None,
            decided_by: None,
            decided_at: None,
            reason: None,
            replaces: None,
            source_run: None,
            change_id: Some(ChangeId::from_stable_key("c")),
            promoted_from: None,
            promoted_sha: None,
            created_at: ts(1),
        }
    }

    fn service() -> (BaselineService, BaselineRecord) {
        let repo = QaRepository::in_memory();
        let c = candidate();
        repo.record_candidates(std::slice::from_ref(&c)).unwrap();
        (BaselineService::new(repo, TenantId::generate()), c)
    }

    #[test]
    fn policy_matrix_humans_decide_services_never() {
        let p = BaselinePolicy::new();
        for action in [Action::AcceptBaseline, Action::RejectBaseline] {
            assert!(p.evaluate(&human("alice"), action).is_allowed());
            for svc in ALL_SERVICE {
                let v = p.evaluate(&DecisionActor::Service(svc), action);
                assert!(!v.is_allowed(), "{svc:?} must not {action:?}");
                assert!(v.reason.contains("human-only"));
            }
        }
        // Proposals: only agent-proposer.
        assert!(p
            .evaluate(
                &DecisionActor::Service(Principal::AgentProposer),
                Action::ProposeBaseline
            )
            .is_allowed());
        for svc in ALL_SERVICE.into_iter().filter(|p| *p != Principal::AgentProposer) {
            assert!(!p
                .evaluate(&DecisionActor::Service(svc), Action::ProposeBaseline)
                .is_allowed());
        }
        assert!(!p.evaluate(&human("alice"), Action::ProposeBaseline).is_allowed());
        // Unrelated actions are not baseline actions.
        assert!(!p.evaluate(&human("alice"), Action::Merge).is_allowed());
    }

    #[test]
    fn the_cedar_text_and_the_evaluator_agree() {
        // The shipped policy says what the evaluator does.
        assert!(BASELINE_CEDAR.contains("forbid ("));
        assert!(BASELINE_CEDAR.contains("principal is Caretaker::ServicePrincipal"));
        assert!(BASELINE_CEDAR.contains("Caretaker::Action::\"baseline.accept\""));
        assert!(BASELINE_CEDAR.contains("Caretaker::Action::\"baseline.reject\""));
        assert!(BASELINE_CEDAR.contains("permit (\n    principal is Caretaker::Human"));
        // Every `permit` for accept/reject is for humans only.
        let permits: Vec<&str> = BASELINE_CEDAR.split("permit (").skip(1).collect();
        for block in permits {
            let block = &block[..block.find(");").unwrap_or(block.len())];
            if block.contains("baseline.accept") || block.contains("baseline.reject") {
                assert!(block.contains("principal is Caretaker::Human"), "{block}");
            }
        }
        assert_eq!(BaselinePolicy::new().digest(), BaselinePolicy::new().digest());
    }

    #[test]
    fn the_service_principal_authorizer_denies_accept_and_reject_for_everyone() {
        let auth = CedarStubAuthorizer::new();
        let r = Resource {
            tenant_id: TenantId::generate(),
            repository_id: RepositoryId::generate(),
            change_id: ChangeId::generate(),
        };
        for svc in ALL_SERVICE {
            for action in [Action::AcceptBaseline, Action::RejectBaseline] {
                let v = auth.authorize(svc, action, &r).unwrap();
                assert!(!v.is_allowed(), "{svc:?} {action:?}");
            }
        }
        // Agents can propose through the same authorizer; nobody else needs to.
        assert!(auth
            .authorize(Principal::AgentProposer, Action::ProposeBaseline, &r)
            .unwrap()
            .is_allowed());
        assert!(!auth
            .authorize(Principal::MergeQueueController, Action::ProposeBaseline, &r)
            .unwrap()
            .is_allowed());
    }

    #[test]
    fn service_principals_cannot_decide_through_the_service() {
        let (svc, c) = service();
        for p in ALL_SERVICE {
            for decision in [BaselineDecision::Accept, BaselineDecision::Reject] {
                let err = svc
                    .decide(
                        &DecisionActor::Service(p),
                        &c.id,
                        decision,
                        Some("because"),
                        ts(2),
                    )
                    .unwrap_err();
                assert!(matches!(err, BaselineServiceError::Denied { .. }), "{p:?}");
            }
        }
        // Nothing changed.
        let b = svc.repository().get_baseline(&c.id).unwrap().unwrap();
        assert_eq!(b.status, BaselineStatus::Pending);
        assert!(b.decided_by.is_none());
    }

    #[test]
    fn a_human_accepts_after_an_agent_proposal() {
        let (svc, c) = service();
        let agent = DecisionActor::Service(Principal::AgentProposer);
        let proposed = svc.propose(&agent, &c.id, Some("looks intended"), ts(2)).unwrap();
        assert_eq!(proposed.status, BaselineStatus::Proposed);
        assert_eq!(proposed.proposed_by, Some(Principal::AgentProposer));
        // Other services and humans cannot use the proposal path.
        assert!(svc
            .propose(
                &DecisionActor::Service(Principal::PolicyEvaluator),
                &c.id,
                None,
                ts(2)
            )
            .is_err());
        assert!(svc.propose(&human("alice"), &c.id, None, ts(2)).is_err());

        let accepted = svc
            .decide(
                &human("alice"),
                &c.id,
                BaselineDecision::Accept,
                Some("intended"),
                ts(3),
            )
            .unwrap();
        assert_eq!(accepted.status, BaselineStatus::Accepted);
        assert_eq!(accepted.decided_by, Some(HumanId::new("alice").unwrap()));
        assert_eq!(accepted.proposed_by, Some(Principal::AgentProposer));
    }

    #[test]
    fn unknown_baselines_are_not_found_not_denied() {
        let (svc, _) = service();
        let id = BaselineId::from_stable_key("missing");
        assert!(matches!(
            svc.decide(&human("a"), &id, BaselineDecision::Accept, None, ts(1)),
            Err(BaselineServiceError::Store(QaRepoError::BaselineNotFound(_)))
        ));
    }

    struct Gate {
        verdict: GateVerdict,
        seen: Mutex<Vec<serde_json::Value>>,
    }

    impl BaselineGate for Gate {
        fn consult(&self, req: &GateRequest<'_>) -> GateVerdict {
            self.seen.lock().unwrap().push(req.payload());
            self.verdict.clone()
        }
    }

    #[test]
    fn the_governance_gate_can_only_make_decisions_stricter_and_fails_closed() {
        for (verdict, expect_ok) in [
            (GateVerdict::Allow, true),
            (GateVerdict::Deny("policy says no".into()), false),
            (GateVerdict::Unavailable("telos not reachable".into()), false),
        ] {
            let (svc, c) = service();
            let gate = Arc::new(Gate {
                verdict,
                seen: Mutex::new(vec![]),
            });
            let svc = svc.with_gate(gate.clone());
            let r = svc.decide(&human("alice"), &c.id, BaselineDecision::Accept, None, ts(2));
            assert_eq!(r.is_ok(), expect_ok);
            assert_eq!(gate.seen.lock().unwrap().len(), 1);
            let state = svc.repository().get_baseline(&c.id).unwrap().unwrap().status;
            assert_eq!(state == BaselineStatus::Accepted, expect_ok);
        }
    }

    #[test]
    fn the_gate_is_never_consulted_for_actions_the_policy_denies_and_cannot_widen_them() {
        let (svc, c) = service();
        let gate = Arc::new(Gate {
            verdict: GateVerdict::Allow,
            seen: Mutex::new(vec![]),
        });
        let svc = svc.with_gate(gate.clone());
        assert!(svc
            .decide(
                &DecisionActor::Service(Principal::AgentProposer),
                &c.id,
                BaselineDecision::Accept,
                None,
                ts(2)
            )
            .is_err());
        assert!(
            gate.seen.lock().unwrap().is_empty(),
            "denied by policy before the gate"
        );
    }

    #[test]
    fn gate_payload_is_ids_and_hashes_only() {
        let c = candidate();
        let actor = human("alice");
        let req = GateRequest {
            action: Action::AcceptBaseline,
            actor: &actor,
            baseline: &c,
        };
        let p = req.payload();
        assert_eq!(GateRequest::TOOL, "caretaker.baseline");
        assert_eq!(p["action"], "baseline.accept");
        assert_eq!(p["actor_kind"], "human");
        assert_eq!(p["content_blake3"], "b".repeat(64));
        assert!(p.get("image").is_none());
    }

    #[test]
    fn promotion_on_merge_copies_human_decisions_only() {
        let (svc, c) = service();
        let main = BranchName::new("main");
        let change = c.change_id.clone().unwrap();
        let sha = GitSha::new("aaa1111");
        assert!(svc
            .promote_on_merge(&change, &main, &sha, ts(5))
            .unwrap()
            .is_empty());
        svc.decide(&human("alice"), &c.id, BaselineDecision::Accept, None, ts(3))
            .unwrap();
        let promoted = svc.promote_on_merge(&change, &main, &sha, ts(5)).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].promoted_sha.as_ref(), Some(&sha));
        assert_eq!(promoted[0].decided_by, Some(HumanId::new("alice").unwrap()));
    }
}
