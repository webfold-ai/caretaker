//! Cross-repository contract test. No production identity, network or key material.
#[allow(dead_code)]
mod wire {
    include!(concat!(env!("NEXUS_ROOT"), "/src/identity/publication/wire.rs"));
}

use caretaker_evidence::{
    publication::{aim_identity, Action, AimBinding, Authority, Decision, Scope},
    Signer,
};
use telos_receipt::{ApprovalDecision, ApprovalReceipt, ApprovalSurface, ApproverKind, ApproverView};

#[test]
fn telos_review_is_bound_to_the_caretaker_decision() {
    let subject = "1".repeat(64);
    let challenge = "2".repeat(64);
    let input = ApprovalReceipt::new(
        format!("git-publication-v1-{subject}-{challenge}"),
        1,
        "caretaker.git-publication.v1",
        ApprovalDecision::AllowWithoutStandingWindow,
        ApproverView::new(ApproverKind::Human, ApprovalSurface::AnswerSource),
    )
    .sealed();
    let signer = Signer::generate().unwrap();
    let issuer = "did:web:example.invalid".to_owned();
    let method = format!("{issuer}#git");
    let scope = Scope {
        aim: Some(AimBinding {
            identity_digest: aim_identity(
                "https://aim.example.invalid",
                "webfold",
                "spiffe://example.invalid/agent/fixture",
            )
            .unwrap(),
            audience: "nexus".into(),
            identity_link: "linked".into(),
            workspace_link: "wlinked".into(),
            principal: "agent".into(),
            workspace: "workspace".into(),
            delegated: false,
            token_expiry: 130,
            runner_digest: None,
        }),
        tenant: "tenant".into(),
        workspace: "workspace".into(),
        principal: "agent".into(),
        binding_generation: 1,
        grant_ref: "grant".into(),
        repository: "example/project".into(),
        work_order: "work".into(),
        policy_revision: "v1".into(),
    };
    let authority = Authority {
        scope: scope.clone(),
        issuer: issuer.clone(),
        controller: issuer.clone(),
        method: method.clone(),
        assertion_method: vec![method.clone()],
        key_id: signer.signing_key_id().to_owned(),
        reviewers: vec!["human".into()],
        valid_from: 1,
        valid_until: 900,
        revoked: false,
    };
    let receipt_hash = input.publication_hash(&subject, &challenge).unwrap().to_owned();
    let mut d = Decision {
        action: Action::Publish,
        scope,
        issuer,
        method,
        subject,
        challenge,
        reviewer: "human".into(),
        receipt_hash,
        issued: 10,
        expires: 130,
    };
    use caretaker_evidence::publication::issuer::{decision, Redemption, Review};
    let redemption = wire::Redemption {
        job: wire::Job {
            tenant: "tenant".into(),
            workspace: "workspace".into(),
            principal: "agent".into(),
            audience: "nexus".into(),
            repository: "example/project".into(),
            grant_ref: "grant".into(),
            work_order: "work".into(),
            policy_revision: "v1".into(),
            binding_generation: 1,
            subject: d.subject.clone(),
            challenge: d.challenge.clone(),
            action: "publish".into(),
            expires: 130,
        },
        issuer: "https://aim.example.invalid".into(),
        namespace: "webfold".into(),
        subject: "spiffe://example.invalid/agent/fixture".into(),
        identity_link: "linked".into(),
        workspace_link: "wlinked".into(),
        reviewer: "human".into(),
        issued: 10,
        token_expiry: 130,
    };
    let operator = input
        .publication_review("human", "workspace", &d.subject, &d.challenge)
        .unwrap();
    let redeem = || serde_json::from_value::<Redemption>(serde_json::to_value(&redemption).unwrap()).unwrap();
    let review = || serde_json::from_value::<Review>(serde_json::to_value(&operator).unwrap()).unwrap();
    let joined = decision(&authority, redeem(), review(), 11).unwrap();
    assert_eq!(
        serde_json::to_value(&joined).unwrap(),
        serde_json::to_value(&d).unwrap()
    );
    let mut wrong = redeem();
    wrong.job.tenant = "other".into();
    assert!(decision(&authority, wrong, review(), 11).is_err());
    let mut wrong = review();
    wrong.reviewer = "other".into();
    assert!(decision(&authority, redeem(), wrong, 11).is_err());
    assert!(decision(&authority, redeem(), review(), 130).is_err());
    use caretaker_evidence::publication::issuer::attest;
    let (_, proof) = attest(redeem(), review(), &signer, || Ok((authority.clone(), 11))).unwrap();
    let mut reads = 0;
    assert!(attest(redeem(), review(), &signer, || {
        reads += 1;
        let mut current = authority.clone();
        current.revoked = reads == 2;
        Ok((current, 11))
    })
    .is_err());
    assert_eq!(reads, 2);
    assert!(attest(redeem(), review(), &Signer::generate().unwrap(), || Ok((
        authority.clone(),
        11
    )))
    .is_err());
    d.verify(&authority, 12, &signer.public_key(), &proof).unwrap();
    let mut other = d.clone();
    other.scope.aim.as_mut().unwrap().identity_digest = aim_identity(
        "https://aim.example.invalid",
        "other",
        "spiffe://example.invalid/agent/fixture",
    )
    .unwrap();
    assert!(other
        .verify(&authority, 12, &signer.public_key(), &proof)
        .is_err());
    let mut updated = authority.clone();
    updated.scope = other.scope.clone();
    assert!(other.verify(&updated, 12, &signer.public_key(), &proof).is_err());
    let changed = ApprovalReceipt { turn: 2, ..input }.sealed();
    d.receipt_hash = changed
        .publication_hash(&d.subject, &d.challenge)
        .unwrap()
        .to_owned();
    assert!(d.verify(&authority, 12, &signer.public_key(), &proof).is_err());
}

#[test]
fn an_aim_link_cannot_promote_a_delegated_or_expired_identity() {
    let mut aim = AimBinding {
        identity_digest: aim_identity("i", "n", "s").unwrap(),
        audience: "nexus".into(),
        identity_link: "identity".into(),
        workspace_link: "workspace".into(),
        principal: "actor".into(),
        workspace: "ws".into(),
        delegated: false,
        token_expiry: 120,
        runner_digest: None,
    };
    aim.check("actor", "ws", 120).unwrap();
    assert!(aim.check("other", "ws", 120).is_err());
    assert!(aim.check("actor", "other", 120).is_err());
    assert!(aim.check("actor", "ws", 121).is_err());
    aim.delegated = true;
    assert!(aim.check("actor", "ws", 120).is_err());
    assert_ne!(
        aim_identity("a", "bc", "d").unwrap(),
        aim_identity("ab", "c", "d").unwrap()
    );
}
