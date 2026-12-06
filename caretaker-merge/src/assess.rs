//! A side-effect-free answer to "what would the merge machinery say about this change?".
//!
//! [`CandidateEngine::authorise_merge`](crate::candidate::CandidateEngine::authorise_merge) both
//! decides and emits a `MergeAttemptEvent` to the evidence stream, so calling it to look is not
//! looking. This asks the same [`Authorizer`] the same questions (`BuildCandidate`,
//! `ApproveForMerge`, `Merge`), emits nothing, and reads the `Depends-On:` trailers of the change
//! body. It never merges, and nothing here can: the merge API call is not in this crate.

use serde::Serialize;
use tracing::instrument;

use caretaker_domain::{
    authorize::{Action, Authorizer, Principal, Resource},
    identifier::{ChangeId, RepositoryId, TenantId},
};

use crate::stack::extract_dependencies;
use crate::{MergeError, MergeResult};

/// The actions asked about, in the order a change meets them.
pub const ASSESSED_ACTIONS: [Action; 3] = [Action::BuildCandidate, Action::ApproveForMerge, Action::Merge];

pub struct AssessRequest<'a> {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub change_id: ChangeId,
    /// The PR/MR description, searched for `Depends-On:` trailers.
    pub body: &'a str,
    pub principal: Principal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionVerdict {
    pub action: &'static str,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MergeAssessment {
    pub change_id: ChangeId,
    pub repository_id: RepositoryId,
    pub principal: &'static str,
    /// Upstream changes this one declares it depends on. Whether they are merged is the forge's
    /// to say; it is not known here, so none of them is reported as satisfied.
    pub depends_on: Vec<ChangeId>,
    /// `Depends-On:` values that are not change ids.
    pub unparsed_dependencies: Vec<String>,
    pub verdicts: Vec<ActionVerdict>,
}

impl MergeAssessment {
    pub fn allowed(&self, action: Action) -> bool {
        self.verdicts
            .iter()
            .any(|v| v.action == action.as_str() && v.allowed)
    }
}

#[instrument(err, skip(authorizer, req), fields(change = %req.change_id, principal = req.principal.as_str()))]
pub fn assess_merge(authorizer: &dyn Authorizer, req: &AssessRequest<'_>) -> MergeResult<MergeAssessment> {
    let parsed = extract_dependencies(req.body);
    let resource = Resource {
        tenant_id: req.tenant_id.clone(),
        repository_id: req.repository_id.clone(),
        change_id: req.change_id.clone(),
    };
    let mut verdicts = Vec::with_capacity(ASSESSED_ACTIONS.len());
    for action in ASSESSED_ACTIONS {
        let v = authorizer
            .authorize(req.principal, action, &resource)
            .map_err(|e| MergeError::NotEligible(format!("authorizer failed on {}: {e}", action.as_str())))?;
        verdicts.push(ActionVerdict {
            action: action.as_str(),
            allowed: v.is_allowed(),
            reason: v.reason,
        });
    }
    Ok(MergeAssessment {
        change_id: req.change_id.clone(),
        repository_id: req.repository_id.clone(),
        principal: req.principal.as_str(),
        depends_on: parsed.depends_on,
        unparsed_dependencies: parsed.unknown,
        verdicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::authorize::DenyAllAuthorizer;
    use caretaker_policy::authorize::CedarStubAuthorizer;

    fn req(principal: Principal, body: &str) -> (TenantId, RepositoryId, ChangeId, Principal, String) {
        (
            TenantId::generate(),
            RepositoryId::generate(),
            ChangeId::generate(),
            principal,
            body.to_owned(),
        )
    }

    fn run(auth: &dyn Authorizer, principal: Principal, body: &str) -> MergeAssessment {
        let (tenant_id, repository_id, change_id, principal, body) = req(principal, body);
        assess_merge(
            auth,
            &AssessRequest {
                tenant_id,
                repository_id,
                change_id,
                body: &body,
                principal,
            },
        )
        .unwrap()
    }

    #[test]
    fn deny_all_denies_every_action() {
        let a = run(&DenyAllAuthorizer::new(), Principal::MergeQueueController, "");
        assert_eq!(a.verdicts.len(), 3);
        assert!(a.verdicts.iter().all(|v| !v.allowed), "{a:?}");
    }

    #[test]
    fn an_agent_proposer_is_never_allowed_to_merge() {
        let a = run(&CedarStubAuthorizer::new(), Principal::AgentProposer, "");
        assert!(!a.allowed(Action::Merge));
        assert!(!a.allowed(Action::ApproveForMerge));
    }

    #[test]
    fn dependencies_are_read_from_the_body_and_never_reported_as_satisfied() {
        let up = ChangeId::generate();
        let body = format!("fixes things\n\nDepends-On: {up}\nDepends-On: not-an-id\n");
        let a = run(
            &CedarStubAuthorizer::new(),
            Principal::MergeQueueController,
            &body,
        );
        assert_eq!(a.depends_on, vec![up]);
        assert_eq!(a.unparsed_dependencies, vec!["not-an-id".to_owned()]);
    }
}
