//! The signed policy record: how it is built, signed and digested.
//!
//! A record is an [`EvidenceEvent::PolicyApply`] signed by [`RecordSigner::sign`]: the same path every
//! other evidence line takes, the redaction seam included. The line written to the stream is
//! `serde_json::to_string(&SignedEvidence)`, byte for byte what `JsonlFileSink` writes, so
//! `caretakerctl evidence verify` reads a policy stream too. The record digest is SHA-256 of that line.

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::{artefact_digest, PolicyActor, ReviewBasis, ReviewProof};
use caretaker_evidence::{EvidenceEvent, PolicyApplyEvent, SignedEvidence};
use chrono::Utc;
use tracing::instrument;

use crate::signing::RecordSigner;
use crate::{store::StreamLine, EngineError};

/// The two digests a new record links to: the previous applied policy and the previous record line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChainHeads {
    pub last_applied_policy: Option<Digest>,
    pub last_record: Option<Digest>,
}

/// The policy payload of a signed record; `None` for a record of another kind.
pub fn payload(signed: &SignedEvidence) -> Option<&PolicyApplyEvent> {
    match &signed.event {
        EvidenceEvent::PolicyApply(p) => Some(p),
        _ => None,
    }
}

/// The heads of the chain a stream holds: its last applied policy digest and its last record line's digest.
pub fn chain_heads(lines: &[StreamLine]) -> ChainHeads {
    let mut heads = ChainHeads::default();
    for line in lines {
        if let Some(p) = line.signed.as_ref().and_then(payload) {
            if p.outcome == "applied" {
                if let Some(d) = well_formed_digest(&p.policy_digest) {
                    heads.last_applied_policy = Some(d);
                }
            }
        }
        heads.last_record = Some(line_digest(&line.raw));
    }
    heads
}

/// A `sha256:<64 hex>` string, or `None` for anything else (a malformed record links to nothing).
pub fn well_formed_digest(text: &str) -> Option<Digest> {
    let (algo, hex) = Digest::parse_prefix(text)?;
    (algo == caretaker_domain::digest::DigestAlgorithm::Sha256
        && hex.len() == 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    .then(|| Digest(text.to_owned()))
}

/// Everything a record says, before it is signed.
#[derive(Debug, Clone)]
pub struct RecordSpec<'a> {
    pub command: &'a str,
    pub outcome: &'a str,
    pub reason: &'a str,
    pub detail: &'a str,
    pub actor: &'a PolicyActor,
    pub repository: &'a str,
    /// The review proof the record rests on; `None` before any commit was looked at.
    pub proof: Option<&'a ReviewProof>,
    pub policy_path: &'a str,
    pub policy_digest: &'a Digest,
    pub diff_digest: Option<&'a Digest>,
    pub heads: &'a ChainHeads,
}

/// The five record fields a proof fills: the basis, the pull request number, its merge commit, the approving
/// login and the review id. A record without a basis carries `-` in each; the reviewed commit itself is the
/// `commit` field.
pub fn basis_fields(proof: Option<&ReviewProof>) -> [String; 5] {
    let dash = || "-".to_owned();
    let Some(p) = proof else {
        return [dash(), dash(), dash(), dash(), dash()];
    };
    let basis = match p.basis {
        ReviewBasis::PullRequestApproval => "pull-request-approval",
        ReviewBasis::None => "none",
        ReviewBasis::Unverifiable => "unverifiable",
    };
    match &p.pull_request {
        Some(pr) => [
            basis.to_owned(),
            pr.number.to_string(),
            pr.merge_commit.to_string(),
            pr.reviewer.clone(),
            pr.review_id.to_string(),
        ],
        None => [basis.to_owned(), dash(), dash(), dash(), dash()],
    }
}

/// Build the event. `ts` is now; every other field comes from the spec. Absent digests are `-`.
pub fn build_event(spec: &RecordSpec<'_>) -> EvidenceEvent {
    let [review_basis, pr_number, pr_merge_commit, pr_reviewer, pr_review_id] = basis_fields(spec.proof);
    let commit = spec
        .proof
        .and_then(|p| p.commit.as_ref())
        .map(ToString::to_string)
        .unwrap_or_else(|| "-".to_owned());
    EvidenceEvent::PolicyApply(PolicyApplyEvent {
        ts: Utc::now(),
        outcome: spec.outcome.to_owned(),
        reason: spec.reason.to_owned(),
        detail: spec.detail.to_owned(),
        command: spec.command.to_owned(),
        actor: spec.actor.to_string(),
        repository: spec.repository.to_owned(),
        commit,
        review_basis,
        pr_number,
        pr_merge_commit,
        pr_reviewer,
        pr_review_id,
        policy_path: spec.policy_path.to_owned(),
        policy_digest: spec.policy_digest.to_string(),
        diff_digest: spec
            .diff_digest
            .map(ToString::to_string)
            .unwrap_or_else(|| "-".to_owned()),
        previous_policy_digest: spec
            .heads
            .last_applied_policy
            .as_ref()
            .map(|d| d.to_string())
            .unwrap_or_else(|| "-".to_owned()),
        previous_record_digest: spec
            .heads
            .last_record
            .as_ref()
            .map(|d| d.to_string())
            .unwrap_or_else(|| "-".to_owned()),
    })
}

/// Sign through the evidence crate's signer (the redaction seam included) and render the stream line.
#[instrument(skip_all, fields(kind = event.kind_label()))]
pub fn sign_line(
    signer: &dyn RecordSigner,
    event: &EvidenceEvent,
) -> Result<(SignedEvidence, String), EngineError> {
    let signed = signer.sign(event)?;
    let line = serde_json::to_string(&signed)?;
    Ok((signed, line))
}

/// SHA-256 of a stream line's bytes, without its newline.
pub fn line_digest(line: &str) -> Digest {
    artefact_digest(line.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_evidence::Signer;

    fn signer() -> Signer {
        Signer::from_seed_hex(&format!("{}07", "11".repeat(31))).unwrap()
    }

    fn spec<'a>(heads: &'a ChainHeads, digest: &'a Digest, actor: &'a PolicyActor) -> RecordSpec<'a> {
        RecordSpec {
            command: "apply",
            outcome: "refused",
            reason: "unreviewed-change",
            detail: "a direct push names no pull request",
            actor,
            repository: "https://example.invalid/o/r.git",
            proof: None,
            policy_path: "policy/harness-policy.toml",
            policy_digest: digest,
            diff_digest: None,
            heads,
        }
    }

    #[test]
    fn a_record_links_to_the_heads_and_signs_through_the_evidence_path() {
        let digest = Digest::sha256_hex(&"ab".repeat(32));
        let prev_line = line_digest("{\"kind\":\"policy_apply\"}");
        let heads = ChainHeads {
            last_applied_policy: Some(Digest::sha256_hex(&"cd".repeat(32))),
            last_record: Some(prev_line.clone()),
        };
        let actor: PolicyActor = "service:policy-evaluator".parse().unwrap();
        let event = build_event(&spec(&heads, &digest, &actor));
        let EvidenceEvent::PolicyApply(p) = &event else {
            panic!("wrong kind")
        };
        assert_eq!(p.previous_policy_digest, format!("sha256:{}", "cd".repeat(32)));
        assert_eq!(p.previous_record_digest, prev_line.to_string());
        assert_eq!(p.diff_digest, "-");
        assert_eq!(p.actor, "service:policy-evaluator");

        let signer = signer();
        let (signed, line) = sign_line(&signer, &event).unwrap();
        assert!(line.ends_with('}') && !line.contains('\n'));
        assert_eq!(signed.signing_key_id, signer.signing_key_id());
        // The line is the same bytes JsonlFileSink writes: the existing verifier accepts it.
        let pk = caretaker_evidence::verify::PublicKey {
            key_id: signer.signing_key_id().to_owned(),
            raw: signer.public_key(),
        };
        let verifier = caretaker_evidence::verify::Verifier::new(vec![pk]);
        let report = verifier.verify_stream(std::io::Cursor::new(format!("{line}\n").as_bytes()));
        assert!(report.is_clean(), "{report}");
        assert_eq!(report.lines_verified, 1);
        assert_eq!(line_digest(&line), line_digest(&line));
        assert_ne!(line_digest(&line), line_digest(&format!("{line} ")));
    }

    #[test]
    fn genesis_links_are_dashes_and_malformed_digests_link_to_nothing() {
        let digest = Digest::sha256_hex(&"ab".repeat(32));
        let actor: PolicyActor = "service:policy-evaluator".parse().unwrap();
        let genesis = ChainHeads::default();
        let event = build_event(&spec(&genesis, &digest, &actor));
        let EvidenceEvent::PolicyApply(p) = event else {
            panic!("wrong kind")
        };
        assert_eq!(p.previous_policy_digest, "-");
        assert_eq!(p.previous_record_digest, "-");
        assert!(well_formed_digest("sha256:ab").is_none());
        assert!(well_formed_digest("sha512:ab").is_none());
        assert!(well_formed_digest("sha256:zz").is_none());
        assert!(well_formed_digest(&format!("sha256:{}", "ab".repeat(32))).is_some());

        // The heads come from the stream, applied records only for the policy link.
        let signer = signer();
        let mut lines = Vec::new();
        let genesis = ChainHeads::default();
        for outcome in ["signed", "applied"] {
            let mut s = spec(&genesis, &digest, &actor);
            s.outcome = outcome;
            let (_, line) = sign_line(&signer, &build_event(&s)).unwrap();
            lines.push(StreamLine {
                line_no: 1,
                raw: line,
                signed: None,
            });
        }
        let heads = chain_heads(&lines);
        assert!(
            heads.last_applied_policy.is_none(),
            "lines that do not parse carry no payload"
        );
        for l in &mut lines {
            l.signed = serde_json::from_str(&l.raw).ok();
        }
        let heads = chain_heads(&lines);
        assert_eq!(heads.last_applied_policy, Some(digest));
        assert_eq!(heads.last_record, Some(line_digest(&lines[1].raw)));
    }

    #[test]
    fn a_reviewed_proof_puts_its_basis_in_the_signed_record_and_nothing_else_does() {
        let digest = Digest::sha256_hex(&"ab".repeat(32));
        let actor: PolicyActor = "service:policy-evaluator".parse().unwrap();
        let mut proof = ReviewProof {
            commit: Some("01944d7c1d2e3f405162738495061728394a5b6c".parse().unwrap()),
            parents: 2,
            subject: "Merge pull request #122 from someone/change".to_owned(),
            basis: ReviewBasis::PullRequestApproval,
            detail: String::new(),
            pull_request: Some(caretaker_domain::harness_policy::PullRequestBasis {
                number: 122,
                merge_commit: "01944d7c1d2e3f405162738495061728394a5b6c".parse().unwrap(),
                author: "someone".to_owned(),
                head_blob: "f".repeat(40),
                reviewer: "reviewer-one".to_owned(),
                review_id: 11,
            }),
        };
        let genesis = ChainHeads::default();
        let mut first = spec(&genesis, &digest, &actor);
        first.proof = Some(&proof);
        let EvidenceEvent::PolicyApply(p) = build_event(&first) else {
            unreachable!()
        };
        assert_eq!(p.review_basis, "pull-request-approval");
        assert_eq!(
            (p.pr_number.as_str(), p.pr_merge_commit.as_str()),
            ("122", "01944d7c1d2e3f405162738495061728394a5b6c")
        );
        assert_eq!(
            (p.pr_reviewer.as_str(), p.pr_review_id.as_str()),
            ("reviewer-one", "11")
        );
        assert_eq!(p.commit, "01944d7c1d2e3f405162738495061728394a5b6c");

        // A refusal that could not ask the forge says so, and carries no basis it does not have.
        proof.basis = ReviewBasis::Unverifiable;
        proof.pull_request = None;
        let mut second = spec(&genesis, &digest, &actor);
        second.proof = Some(&proof);
        let EvidenceEvent::PolicyApply(p) = build_event(&second) else {
            unreachable!()
        };
        assert_eq!(
            (
                p.review_basis.as_str(),
                p.pr_number.as_str(),
                p.pr_reviewer.as_str()
            ),
            ("unverifiable", "-", "-")
        );
        assert_eq!(
            p.commit, "01944d7c1d2e3f405162738495061728394a5b6c",
            "the commit under review is still named"
        );
    }
}
