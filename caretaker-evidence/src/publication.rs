//! Caretaker publication profile v1. The issuer signs a typed commitment via RecordSigner.
//! Authority is a host-pinned projection of independently resolved DID Core and policy state.
//! Never obtain it from the proof, a worktree, or the agent proposing a change.
use crate::{key_id_for, EvidenceEvent, SignedEvidence, Signer};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Prepare,
    Publish,
    Release,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub aim: Option<AimBinding>,
    pub tenant: String,
    pub workspace: String,
    pub principal: String,
    pub binding_generation: u64,
    pub grant_ref: String,
    pub repository: String,
    pub work_order: String,
    pub policy_revision: String,
}

/// A commitment to the AIM identity already verified and linked by Nexus.
/// This is evidence supplied by a trusted adapter, never a bearer or a grant.
/// The adapter must check live membership and the resource ACL separately.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AimBinding {
    pub identity_digest: String,
    pub audience: String,
    pub identity_link: String,
    pub workspace_link: String,
    pub principal: String,
    pub workspace: String,
    pub delegated: bool,
    pub token_expiry: u64,
    pub runner_digest: Option<String>,
}

/// Nexus treats the three components as opaque bytes. Include the issuer's
/// upstream namespace even when a single upstream is configured.
pub fn aim_identity(issuer: &str, namespace: &str, subject: &str) -> Result<String, &'static str> {
    if [issuer, namespace, subject]
        .iter()
        .any(|v| v.is_empty() || v.len() > 1024 || v.chars().any(char::is_control))
    {
        return Err("invalid_aim_identity");
    }
    commitment(&("webfold:nexus:aim-identity:v1", issuer, namespace, subject))
}

/// Computed after the existing Kleis resolver and exact git:lease check.
/// An admission must independently bind this runner to the AIM identity.
pub fn runner_binding(principal: &str, lease: &str) -> Result<String, &'static str> {
    if !lease.strip_prefix("git:lease:").is_some_and(digest)
        || !["subject:", "key:"]
            .iter()
            .any(|p| principal.strip_prefix(*p).is_some_and(|id| !id.is_empty()))
    {
        return Err("invalid_runner");
    }
    commitment(&("webfold:caretaker:kleis-runner:v1", principal, lease))
}
fn commitment(value: &impl Serialize) -> Result<String, &'static str> {
    let bytes = serde_json::to_vec(value).map_err(|_| "encoding")?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}
impl AimBinding {
    pub fn check(&self, principal: &str, workspace: &str, until: u64) -> Result<(), &'static str> {
        if self.delegated
            || self.token_expiry < until
            || self.principal != principal
            || self.workspace != workspace
            || !digest(&self.identity_digest)
            || !identifier(&self.identity_link)
            || !identifier(&self.workspace_link)
            || self.audience.is_empty()
            || self.audience.len() > 1024
            || self.audience.chars().any(char::is_control)
            || self.runner_digest.as_deref().is_some_and(|s| !digest(s))
        {
            return Err("invalid_aim_binding");
        }
        Ok(())
    }
}

/// Trust comes from independent provisioning. Only the assertion relationship is accepted.
/// A DID authentication key alone cannot issue an approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub scope: Scope,
    pub issuer: String,
    pub controller: String,
    pub method: String,
    #[serde(rename = "assertionMethod")]
    pub assertion_method: Vec<String>,
    pub key_id: String,
    pub reviewers: Vec<String>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub revoked: bool,
}

/// Reconstruct from a fresh policy lookup, consumed Nexus challenge and trusted Telos log.
/// The actor and reviewer are immutable Nexus principal IDs in the same namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub action: Action,
    pub scope: Scope,
    pub issuer: String,
    pub method: String,
    pub subject: String,
    pub challenge: String,
    pub reviewer: String,
    pub receipt_hash: String,
    pub issued: u64,
    pub expires: u64,
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
        && s.bytes().any(|x| x != b'0')
}
fn identifier(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:/@".contains(&c))
}
impl Decision {
    /// Feed only the returned event to the existing Caretaker RecordSigner.
    /// Use a dedicated transit key and ACL for this purpose.
    pub fn event(&self, a: &Authority, now: u64) -> Result<EvidenceEvent, &'static str> {
        let s = &self.scope;
        if a.revoked
            || s != &a.scope
            || s.binding_generation == 0
            || ![
                &s.tenant,
                &s.workspace,
                &s.principal,
                &s.grant_ref,
                &s.repository,
                &s.work_order,
                &s.policy_revision,
                &self.reviewer,
            ]
            .into_iter()
            .all(|x| identifier(x))
        {
            return Err("invalid_scope");
        }
        if let Some(aim) = &s.aim {
            aim.check(&s.principal, &s.workspace, self.expires)?;
        }
        if self.issued < a.valid_from
            || self.issued > now
            || now >= self.expires
            || self.expires > a.valid_until
            || self.expires - self.issued > 120
        {
            return Err("invalid_lifetime");
        }
        if !self.issuer.strip_prefix("did:web:").is_some_and(identifier)
            || self.issuer != a.issuer
            || self.issuer != a.controller
            || self.method != a.method
            || !self
                .method
                .strip_prefix(&format!("{}#", self.issuer))
                .is_some_and(identifier)
            || !a.assertion_method.contains(&self.method)
        {
            return Err("invalid_assertion_method");
        }
        if !digest(&self.subject)
            || !digest(&self.challenge)
            || !self.receipt_hash.strip_prefix("0x").is_some_and(digest)
            || self.reviewer.eq_ignore_ascii_case(&s.principal)
            || !a.reviewers.contains(&self.reviewer)
        {
            return Err("invalid_review");
        }
        let bytes =
            serde_json::to_vec(&("webfold:caretaker:git-publication:v1", self)).map_err(|_| "encoding")?;
        Ok(EvidenceEvent::PublicationV1 {
            decision_blake3: blake3::hash(&bytes).to_hex().to_string(),
        })
    }

    pub fn verify(
        &self,
        a: &Authority,
        now: u64,
        key: &[u8],
        proof: &SignedEvidence,
    ) -> Result<(), &'static str> {
        let expected = self.event(a, now)?;
        if a.key_id != key_id_for(key) || a.key_id != proof.signing_key_id {
            return Err("untrusted_issuer_key");
        }
        Signer::verify(proof, key).map_err(|_| "bad_publication_signature")?;
        match (&expected, &proof.event) {
            (
                EvidenceEvent::PublicationV1 { decision_blake3: x },
                EvidenceEvent::PublicationV1 { decision_blake3: y },
            ) if x == y => Ok(()),
            _ => Err("wrong_publication"),
        }
    }
}
pub mod issuer;
