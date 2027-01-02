//! Join trusted service responses in the issuer process. Accept only controller
//! inputs over authenticated service channels. No worker-supplied JSON endpoint.
use super::{aim_identity, Action, Authority, Decision};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub tenant: String,
    pub workspace: String,
    pub principal: String,
    pub audience: String,
    pub repository: String,
    pub grant_ref: String,
    pub work_order: String,
    pub policy_revision: String,
    pub binding_generation: u64,
    pub subject: String,
    pub challenge: String,
    pub action: Action,
    pub expires: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redemption {
    pub job: Job,
    pub issuer: String,
    pub namespace: String,
    pub subject: String,
    pub identity_link: String,
    pub workspace_link: String,
    pub reviewer: String,
    pub issued: u64,
    pub token_expiry: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub reviewer: String,
    pub workspace: String,
    pub subject: String,
    pub challenge: String,
    pub receipt_hash: String,
}

/// Resolve the DID and the host policy independently. Revalidate the returned
/// decision against the current authority before and after external signing.
pub fn decision(
    authority: &Authority,
    nexus: Redemption,
    review: Review,
    now: u64,
) -> Result<Decision, &'static str> {
    let s = &authority.scope;
    let aim = s.aim.as_ref().ok_or("missing_aim")?;
    let job = nexus.job;
    if matches!(job.action, Action::Release)
        || aim.runner_digest.is_some()
        || aim.identity_digest != aim_identity(&nexus.issuer, &nexus.namespace, &nexus.subject)?
        || aim.identity_link != nexus.identity_link
        || aim.workspace_link != nexus.workspace_link
        || aim.audience != job.audience
        || aim.token_expiry != nexus.token_expiry
        || job.tenant != s.tenant
        || job.workspace != s.workspace
        || job.principal != s.principal
        || job.repository != s.repository
        || job.grant_ref != s.grant_ref
        || job.work_order != s.work_order
        || job.policy_revision != s.policy_revision
        || job.binding_generation != s.binding_generation
    {
        return Err("unbound_redemption");
    }
    if review.workspace != s.workspace
        || review.reviewer != nexus.reviewer
        || review.subject != job.subject
        || review.challenge != job.challenge
    {
        return Err("unbound_operator");
    }
    let d = Decision {
        action: job.action,
        scope: s.clone(),
        issuer: authority.issuer.clone(),
        method: authority.method.clone(),
        subject: job.subject,
        challenge: job.challenge,
        reviewer: nexus.reviewer,
        receipt_hash: review.receipt_hash,
        issued: nexus.issued,
        expires: job.expires,
    };
    d.event(authority, now)?;
    Ok(d)
}

/// Trusted controller boundary. Read a fresh policy and timestamp both
/// before and after signing. Never accept issuer keys from the worker.
pub fn attest(
    nexus: Redemption,
    review: Review,
    signer: &crate::Signer,
    mut resolve: impl FnMut() -> Result<(Authority, u64), &'static str>,
) -> Result<(Decision, crate::SignedEvidence), &'static str> {
    let (authority, now) = resolve()?;
    if authority.key_id != signer.signing_key_id() {
        return Err("untrusted_issuer_key");
    }
    let joined = decision(&authority, nexus, review, now)?;
    let proof = signer.sign(&joined.event(&authority, now)?);
    let (current, checked) = resolve()?;
    if checked < now {
        return Err("clock_regression");
    }
    joined.verify(&current, checked, &signer.public_key(), &proof)?;
    Ok((joined, proof))
}
