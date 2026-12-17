//! The change path itself: [`sign`], [`apply`], [`show`], [`load`].
//!
//! Both commands share a preamble: read the artefact, parse it strictly, run [`check::check`], take the
//! review proof, confirm the working file is the reviewed bytes. Each stage is a step on the receipt. A
//! refusal ends the command with a receipt whose outcome is `Refused`, a `refused` record signed into the
//! stream, and nothing installed. The order of the refusals is the order a person would ask the questions in:
//!
//! ```text
//! schema-invalid → check-failed → unreviewed-change → uncommitted-change
//! apply only: unsigned-record | unknown-signing-key | bad-signature → tampered-artefact
//! ```
//!
//! `apply` never trusts the artefact's bytes because they parse: it trusts the `signed` record whose digest
//! they carry, verified against the trusted keys, and it compares them byte for byte with the copy the
//! `sign` step kept. [`load`] is the read API T4 calls: no applied record for the digest, an unsigned or
//! untrusted record, a broken chain, a missing or altered copy, each a refusal that names the line, the key
//! or the byte.

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::{
    artefact_digest, HarnessPolicy, PolicyActor, PolicyReceipt, PolicyStep, ReceiptOutcome, ReviewProof,
    StepStatus,
};
use caretaker_domain::identifier::PolicyReceiptId;
use caretaker_evidence::{PolicyApplyEvent, SignedEvidence, Signer};
use chrono::Utc;
use serde::Serialize;
use tracing::instrument;

use crate::check;
use crate::record::{self, ChainHeads, RecordSpec};
use crate::store::{self, PolicyPaths, StreamLine};
use crate::verify::{self, ChainReport, RecordVerdict, Tamper};
use crate::{review, EngineError, TrustedKeys};

/// The outcome a `sign` writes; `apply` writes `applied`; both write `refused` for a refusal.
const SIGNED: &str = "signed";
const APPLIED: &str = "applied";
const REFUSED: &str = "refused";
const OK: &str = "ok";
const DASH: &str = "-";

/// What the preamble established: the artefact and its digest (the proof and the diff are on the receipt's
/// steps already).
struct Established {
    bytes: Vec<u8>,
    digest: Digest,
}

/// The receipt under construction: one step per stage, written when the command ends.
struct Path<'a> {
    paths: &'a PolicyPaths,
    actor: &'a PolicyActor,
    repository: &'a str,
    command: &'a str,
    receipt_id: PolicyReceiptId,
    steps: Vec<PolicyStep>,
    digest: Option<Digest>,
    diff_digest: Option<Digest>,
    review: Option<ReviewProof>,
}

impl<'a> Path<'a> {
    fn new(paths: &'a PolicyPaths, actor: &'a PolicyActor, repository: &'a str, command: &'a str) -> Self {
        Self {
            paths,
            actor,
            repository,
            command,
            receipt_id: PolicyReceiptId::generate(),
            steps: Vec::new(),
            digest: None,
            diff_digest: None,
            review: None,
        }
    }

    fn step(&mut self, stage: &str, status: StepStatus, digest: Option<Digest>, detail: impl Into<String>) {
        self.steps.push(PolicyStep {
            stage: stage.to_owned(),
            status,
            digest,
            detail: detail.into(),
        });
    }

    /// Sign the record for how the command ended, append it to the stream, and write the receipt.
    fn finish(
        &mut self,
        signer: &Signer,
        outcome: &str,
        reason: &str,
        detail: &str,
    ) -> Result<PolicyReceipt, EngineError> {
        let lines = store::read_stream(&self.paths.evidence_file())?;
        let heads: ChainHeads = record::chain_heads(&lines);
        let commit = self
            .review
            .as_ref()
            .and_then(|p| p.commit.as_ref())
            .map(ToString::to_string)
            .unwrap_or_else(|| DASH.to_owned());
        let event = record::build_event(&RecordSpec {
            command: self.command,
            outcome,
            reason,
            detail,
            actor: self.actor,
            repository: self.repository,
            commit: &commit,
            policy_path: &self.paths.policy_label(),
            policy_digest: &self.digest.clone().unwrap_or_else(|| artefact_digest(&[])),
            diff_digest: self.diff_digest.as_ref(),
            heads: &heads,
        });
        let (signed, line) = record::sign_line(signer, &event)?;
        store::append_line(&self.paths.evidence_file(), &line)?;
        let record_digest = record::line_digest(&line);
        self.step(
            "record",
            if reason == OK {
                StepStatus::Ok
            } else {
                StepStatus::Refused
            },
            Some(record_digest.clone()),
            format!("{outcome} {reason}: {detail}"),
        );
        let receipt = PolicyReceipt {
            schema_version: 1,
            receipt_id: self.receipt_id.clone(),
            outcome: receipt_outcome(outcome),
            reason: reason.to_owned(),
            command: self.command.to_owned(),
            repository: self.repository.to_owned(),
            policy_path: self.paths.policy_label(),
            policy_digest: self.digest.clone(),
            diff_digest: self.diff_digest.clone(),
            review: self.review.clone(),
            actor: self.actor.clone(),
            signing_key_id: Some(signed.signing_key_id.clone()),
            record: Some(line),
            record_digest: Some(record_digest),
            previous_policy_digest: heads.last_applied_policy,
            previous_record_digest: heads.last_record,
            recorded_at: Utc::now(),
            steps: std::mem::take(&mut self.steps),
        };
        store::write_receipt(self.paths, &receipt)?;
        Ok(receipt)
    }
}

fn receipt_outcome(outcome: &str) -> ReceiptOutcome {
    match outcome {
        SIGNED => ReceiptOutcome::Signed,
        APPLIED => ReceiptOutcome::Applied,
        _ => ReceiptOutcome::Refused,
    }
}

/// Read, parse, check and review. `Err` only when the path cannot run (no artefact, no git).
fn preamble(
    paths: &PolicyPaths,
    path: &mut Path<'_>,
    signer: &Signer,
) -> Result<Result<Established, PolicyReceipt>, EngineError> {
    let bytes = store::read_artefact(paths)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let digest = artefact_digest(&bytes);
    path.digest = Some(digest.clone());
    path.step(
        "read",
        StepStatus::Ok,
        Some(digest.clone()),
        format!("{} bytes", bytes.len()),
    );

    let doc = match HarnessPolicy::parse_strict(&text, &paths.policy_label()) {
        Ok(doc) => doc,
        Err(e) => {
            path.step("schema", StepStatus::Refused, None, e.to_string());
            return Ok(Err(path.finish(
                signer,
                REFUSED,
                "schema-invalid",
                &e.to_string(),
            )?));
        }
    };
    path.step(
        "schema",
        StepStatus::Ok,
        Some(digest.clone()),
        format!("schema_version {}", doc.schema_version),
    );

    let report = check::check(&text, &paths.policy_label());
    if !report.ok {
        let first = report
            .findings
            .first()
            .map(ToString::to_string)
            .unwrap_or_default();
        let detail = format!("{} check finding(s); first: {first}", report.findings.len());
        path.step("check", StepStatus::Refused, Some(digest.clone()), detail.clone());
        return Ok(Err(path.finish(signer, REFUSED, "check-failed", &detail)?));
    }
    path.step(
        "check",
        StepStatus::Ok,
        Some(digest.clone()),
        format!("{} checks ran", report.checks.len()),
    );

    let proof = review::review_proof(&paths.repo, &paths.policy_label())?;
    if !proof.reviewed() {
        let subject = if proof.subject.is_empty() {
            "no commit touches it".to_owned()
        } else {
            format!("`{}`", proof.subject)
        };
        let detail = format!(
            "a change with no pull request or merge request behind it: {subject} ({} parent(s))",
            proof.parents
        );
        path.review = Some(proof);
        path.step("review", StepStatus::Refused, None, detail.clone());
        return Ok(Err(path.finish(signer, REFUSED, "unreviewed-change", &detail)?));
    }
    path.review = Some(proof.clone());
    path.step(
        "review",
        StepStatus::Ok,
        proof
            .commit
            .as_ref()
            .map(|c| artefact_digest(c.as_str().as_bytes())),
        format!(
            "{:?}, commit {}",
            proof.basis,
            proof
                .commit
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| DASH.to_owned())
        ),
    );

    if !review::committed_bytes_match(&paths.repo, &proof, &paths.policy_label())? {
        let detail =
            "the working file is not the bytes the reviewed commit holds: an edit after the merge".to_owned();
        path.step("review", StepStatus::Refused, None, detail.clone());
        return Ok(Err(path.finish(
            signer,
            REFUSED,
            "uncommitted-change",
            &detail,
        )?));
    }
    let diff_digest = review::diff_digest(&paths.repo, &proof, &paths.policy_label())?;
    path.diff_digest = diff_digest.clone();
    path.step(
        "diff",
        StepStatus::Ok,
        diff_digest.clone(),
        "the reviewed change's diff",
    );
    Ok(Ok(Established { bytes, digest }))
}

/// `policy sign`: the reviewed artefact, signed into the evidence stream by a stable key. The signed bytes
/// are kept under `.caretaker/policy/signed/<digest>.toml`, which is what `apply` compares against.
#[instrument(err, skip_all, fields(repo = %paths.repo.display(), policy = %paths.policy_label()))]
pub fn sign(paths: &PolicyPaths, actor: &PolicyActor, signer: &Signer) -> Result<PolicyReceipt, EngineError> {
    let repository = review::origin(&paths.repo)?.unwrap_or_else(|| DASH.to_owned());
    let mut path = Path::new(paths, actor, &repository, "sign");
    let established = match preamble(paths, &mut path, signer)? {
        Ok(e) => e,
        Err(receipt) => return Ok(receipt),
    };
    store::write_copy(
        &paths.copy_file(&established.digest, &paths.signed_dir()),
        &established.bytes,
    )?;
    path.step(
        "sign",
        StepStatus::Ok,
        Some(established.digest.clone()),
        "the reviewed bytes, signed by a stable key",
    );
    path.finish(
        signer,
        SIGNED,
        OK,
        "the reviewed artefact is signed into the evidence stream",
    )
}

/// The last `signed` record for the artefact's path, with its line and its signed envelope.
fn last_signed<'a>(
    lines: &'a [StreamLine],
    policy_path: &str,
) -> Option<(&'a StreamLine, &'a SignedEvidence, &'a PolicyApplyEvent)> {
    lines.iter().rev().find_map(|l| {
        let signed = l.signed.as_ref()?;
        let p = record::payload(signed)?;
        (p.outcome == SIGNED && p.policy_path == policy_path).then_some((l, signed, p))
    })
}

/// `policy apply`: install a signed, reviewed artefact and record it. Refuses, and records the refusal, when
/// the change is unreviewed, when no signed record covers these bytes, when the record's key is not trusted,
/// or when the bytes are not the bytes that were signed.
#[instrument(err, skip_all, fields(repo = %paths.repo.display(), policy = %paths.policy_label()))]
pub fn apply(
    paths: &PolicyPaths,
    actor: &PolicyActor,
    signer: &Signer,
    trusted: &TrustedKeys,
) -> Result<PolicyReceipt, EngineError> {
    let repository = review::origin(&paths.repo)?.unwrap_or_else(|| DASH.to_owned());
    let mut path = Path::new(paths, actor, &repository, "apply");
    let established = match preamble(paths, &mut path, signer)? {
        Ok(e) => e,
        Err(receipt) => return Ok(receipt),
    };
    let label = paths.policy_label();
    let lines = store::read_stream(&paths.evidence_file())?;
    let Some((line, envelope, signed_record)) = last_signed(&lines, &label) else {
        let detail = format!(
            "the evidence stream holds no signed record for {label}; run `caretakerctl policy sign` first"
        );
        path.step("record", StepStatus::Refused, None, detail.clone());
        return path.finish(signer, REFUSED, "unsigned-record", &detail);
    };
    match verify::verify_record(envelope, trusted, line.line_no) {
        RecordVerdict::Verified { .. } => {}
        verdict => {
            let reason = match verdict {
                RecordVerdict::Unsigned { .. } => "unsigned-record",
                RecordVerdict::UnknownKey { .. } => "unknown-signing-key",
                RecordVerdict::BadSignature { .. } => "bad-signature",
                RecordVerdict::Verified { .. } => unreachable!("handled above"),
            };
            let detail = format!("line {}: {verdict}", line.line_no);
            path.step("record", StepStatus::Refused, None, detail.clone());
            return path.finish(signer, REFUSED, reason, &detail);
        }
    }
    path.step(
        "record",
        StepStatus::Ok,
        Some(record::line_digest(&line.raw)),
        format!(
            "line {}: the signed record for these bytes, {}",
            line.line_no, envelope.signing_key_id
        ),
    );

    let recorded_digest = record::well_formed_digest(&signed_record.policy_digest);
    if recorded_digest.as_ref() != Some(&established.digest) {
        let signed_copy = store::read_copy(&paths.copy_file(
            &recorded_digest.unwrap_or_else(|| artefact_digest(&[])),
            &paths.signed_dir(),
        ))?;
        let tamper = verify::tamper(signed_copy.as_deref().unwrap_or(&[]), &established.bytes, &label);
        let detail = tamper.map(|t| t.to_string()).unwrap_or_else(|| {
            format!(
                "tampered-artefact: {label} hashes to {} but the signed record is for {}",
                established.digest, signed_record.policy_digest
            )
        });
        path.step(
            "tamper",
            StepStatus::Refused,
            Some(established.digest.clone()),
            detail.clone(),
        );
        return path.finish(signer, REFUSED, "tampered-artefact", &detail);
    }
    path.step(
        "tamper",
        StepStatus::Ok,
        Some(established.digest.clone()),
        "the bytes are the signed bytes",
    );

    store::write_copy(
        &paths.copy_file(&established.digest, &paths.applied_dir()),
        &established.bytes,
    )?;
    path.step(
        "apply",
        StepStatus::Ok,
        Some(established.digest.clone()),
        paths
            .copy_file(&established.digest, &paths.applied_dir())
            .display()
            .to_string(),
    );
    path.finish(signer, APPLIED, OK, "the signed, reviewed artefact is applied")
}

/// What `policy show` prints: the receipt, the chain it sits in, and the verdict on its own record and copy.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShowReport {
    pub receipt: PolicyReceipt,
    pub chain: ChainReport,
    pub tamper: Option<Tamper>,
    pub defects: Vec<String>,
    pub ok: bool,
}

/// The receipt's own record and copy checked. A tampered copy is named by byte.
#[instrument(err, skip_all, fields(repo = %paths.repo.display(), receipt = %id))]
pub fn show(
    paths: &PolicyPaths,
    id: &PolicyReceiptId,
    trusted: &TrustedKeys,
) -> Result<ShowReport, EngineError> {
    let receipt = store::read_receipt(paths, id)?;
    let lines = store::read_stream(&paths.evidence_file())?;
    let chain = verify::verify_chain(&lines, trusted);
    let mut defects = chain.defects.clone();
    match (&receipt.record_digest, &receipt.record) {
        (Some(rd), Some(line)) => match (chain.link_for(rd), serde_json::from_str::<SignedEvidence>(line)) {
            (None, _) => defects.push(format!(
                "the receipt's record ({rd}) is not in the evidence stream"
            )),
            (_, Err(e)) => defects.push(format!("the receipt's record does not parse: {e}")),
            (Some(link), Ok(record)) => {
                let verdict = verify::verify_record(&record, trusted, link.line_no);
                if !matches!(verdict, RecordVerdict::Verified { .. }) {
                    defects.push(format!("the receipt's record does not verify: {verdict}"));
                }
            }
        },
        (None, None) => {
            defects.push("the receipt carries no record: it was written without a signing key".to_owned())
        }
        _ => defects.push("the receipt names a record it does not carry".to_owned()),
    }
    let tamper = copy_check(paths, &receipt, &mut defects)?;
    let ok = defects.is_empty();
    Ok(ShowReport {
        receipt,
        chain,
        tamper,
        defects,
        ok,
    })
}

/// The applied (or signed) copy of the receipt's artefact against its digest and the signed bytes.
fn copy_check(
    paths: &PolicyPaths,
    receipt: &PolicyReceipt,
    defects: &mut Vec<String>,
) -> Result<Option<Tamper>, EngineError> {
    let Some(digest) = &receipt.policy_digest else {
        return Ok(None);
    };
    let dir = match receipt.outcome {
        ReceiptOutcome::Applied => paths.applied_dir(),
        ReceiptOutcome::Signed => paths.signed_dir(),
        ReceiptOutcome::Refused => return Ok(None),
    };
    let copy = paths.copy_file(digest, &dir);
    let Some(bytes) = store::read_copy(&copy)? else {
        defects.push(format!("the copy {} is missing", copy.display()));
        return Ok(None);
    };
    let signed = store::read_copy(&paths.copy_file(digest, &paths.signed_dir()))?;
    let tamper = verify::copy_tamper(&copy, &bytes, digest, signed.as_deref())?;
    if let Some(t) = &tamper {
        defects.push(t.to_string());
    }
    Ok(tamper)
}

/// What `policy load --digest` returns: the parsed document, and the proof it is the applied one.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LoadedPolicy {
    /// The receipt of the apply, found through its record digest: `None` when the receipt file is gone
    /// (the stream and the copy are the proof; the receipt is the human-readable copy of it).
    pub receipt_id: Option<PolicyReceiptId>,
    pub policy_digest: Digest,
    pub record_digest: Digest,
    pub signed_by: String,
    pub applied_at: String,
    pub document: HarnessPolicy,
}

/// `policy load --digest <d>`: the read API. The document in force under digest `d`, or a [`EngineError::Refused`]
/// that names why nothing is in force: no applied record, an unsigned or untrusted record, a broken chain, a
/// missing copy, a copy that is not the signed bytes (the tamper is named by byte), bytes that no longer parse.
#[instrument(err, skip_all, fields(repo = %paths.repo.display(), %digest))]
pub fn load(
    paths: &PolicyPaths,
    digest: &Digest,
    trusted: &TrustedKeys,
) -> Result<LoadedPolicy, EngineError> {
    let refused = |reason: &str, detail: String| EngineError::Refused {
        reason: reason.to_owned(),
        detail,
    };
    let lines = store::read_stream(&paths.evidence_file())?;
    let chain = verify::verify_chain(&lines, trusted);
    if !chain.is_clean() {
        return Err(refused(
            "chain-broken",
            format!(
                "the evidence stream does not verify: {}",
                chain.defects.join("; ")
            ),
        ));
    }
    let link = chain
        .applied()
        .find(|l| l.policy_digest == digest.to_string())
        .ok_or_else(|| refused("not-applied", format!("no applied record for {digest}")))?;
    let line = lines
        .iter()
        .find(|l| Some(&record::line_digest(&l.raw)) == Some(&link.record_digest))
        .ok_or_else(|| {
            refused(
                "not-applied",
                format!("line {} of the applied record is gone", link.line_no),
            )
        })?;
    let signed = line.signed.as_ref().ok_or_else(|| {
        refused(
            "unsigned-record",
            format!("line {} is not a signed record", link.line_no),
        )
    })?;
    let key_id = match verify::verify_record(signed, trusted, link.line_no) {
        RecordVerdict::Verified { key_id } => key_id,
        RecordVerdict::Unsigned { .. } => {
            return Err(refused("unsigned-record", format!("line {0}", link.line_no)))
        }
        RecordVerdict::UnknownKey { key_id } => {
            return Err(refused(
                "unknown-signing-key",
                format!("line {}: {key_id}", link.line_no),
            ))
        }
        RecordVerdict::BadSignature { key_id } => {
            return Err(refused(
                "bad-signature",
                format!("line {}: {key_id}", link.line_no),
            ))
        }
    };
    let copy = paths.copy_file(digest, &paths.applied_dir());
    let bytes = store::read_copy(&copy)?
        .ok_or_else(|| refused("copy-missing", format!("{} is gone", copy.display())))?;
    let signed_copy = store::read_copy(&paths.copy_file(digest, &paths.signed_dir()))?;
    if let Some(t) = verify::copy_tamper(&copy, &bytes, digest, signed_copy.as_deref())? {
        return Err(refused("tampered-artefact", t.to_string()));
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let document = HarnessPolicy::parse_strict(&text, &paths.policy_label())
        .map_err(|e| refused("schema-invalid", e.to_string()))?;
    let receipt_id = store::receipts(paths)?
        .into_iter()
        .find(|r| r.record_digest.as_ref() == Some(&link.record_digest))
        .map(|r| r.receipt_id);
    Ok(LoadedPolicy {
        receipt_id,
        policy_digest: digest.clone(),
        record_digest: link.record_digest.clone(),
        signed_by: key_id,
        applied_at: link.ts.clone(),
        document,
    })
}

#[cfg(test)]
#[path = "../tests/common/fixture.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    use super::fixture::{Fixture, POLICY};
    use super::*;
    use caretaker_evidence::verify::PublicKey;

    fn reasons(fx: &Fixture) -> Vec<(String, String, String)> {
        store::read_stream(&fx.evidence_file())
            .unwrap()
            .iter()
            .map(|l| {
                let p = record::payload(l.signed.as_ref().unwrap()).unwrap();
                (p.outcome.clone(), p.reason.clone(), p.command.clone())
            })
            .collect()
    }

    fn last_is_refusal(fx: &Fixture, reason: &str, command: &str) {
        let lines = store::read_stream(&fx.evidence_file()).unwrap();
        let last = lines.last().expect("a record was written");
        let p = record::payload(last.signed.as_ref().unwrap()).unwrap();
        assert_eq!(
            (p.outcome.as_str(), p.reason.as_str(), p.command.as_str()),
            (REFUSED, reason, command),
            "{:?}",
            reasons(fx)
        );
        // The refusal is a signed record the trusted keys verify.
        assert!(matches!(
            verify::verify_record(last.signed.as_ref().unwrap(), &fx.trusted, last.line_no),
            RecordVerdict::Verified { .. }
        ));
    }

    #[test]
    fn an_unreviewed_direct_push_is_refused_at_sign_and_at_apply_and_the_refusal_is_recorded() {
        let mut fx = Fixture::new();
        fx.direct_push("feat(policy): edit by hand");
        let receipt = sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        assert!(receipt.refused());
        assert_eq!(receipt.reason, "unreviewed-change");
        assert_eq!(receipt.outcome, ReceiptOutcome::Refused);
        assert!(receipt
            .steps
            .iter()
            .any(|s| s.stage == "review" && s.status == StepStatus::Refused));
        last_is_refusal(&fx, "unreviewed-change", "sign");
        assert!(fx.signed_copies().is_empty());
        let receipt = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(receipt.reason, "unreviewed-change");
        last_is_refusal(&fx, "unreviewed-change", "apply");
        assert!(fx.applied_copies().is_empty());
        // A squash merge whose subject carries only an issue number is a direct push too.
        fx.direct_push("fix(policy): closes #9 by hand");
        assert_eq!(
            sign(&fx.paths, &fx.actor, &fx.signer).unwrap().reason,
            "unreviewed-change"
        );
        assert_eq!(reasons(&fx).len(), 3);
        assert!(load(&fx.paths, &artefact_digest(fx.artefact().as_bytes()), &fx.trusted).is_err());
    }

    #[test]
    fn an_unsigned_record_is_refused_at_apply() {
        let mut fx = Fixture::new();
        fx.pr_merge(1);
        // Nothing was signed.
        let receipt = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(receipt.reason, "unsigned-record");
        last_is_refusal(&fx, "unsigned-record", "apply");
        assert!(fx.applied_copies().is_empty());
        assert!(fx.signed_copies().is_empty());

        // Signed, then the signature is blanked out of the stream.
        assert_eq!(
            sign(&fx.paths, &fx.actor, &fx.signer).unwrap().outcome,
            ReceiptOutcome::Signed
        );
        let file = fx.evidence_file();
        let text = std::fs::read_to_string(&file).unwrap();
        let line = text
            .lines()
            .find(|l| l.contains("\"signed\""))
            .unwrap()
            .to_owned();
        let blanked = serde_json::from_str::<serde_json::Value>(&line)
            .map(|mut v| {
                v["signature"] = serde_json::Value::String(String::new());
                v
            })
            .map(|v| v.to_string())
            .unwrap();
        let edited: Vec<String> = text
            .lines()
            .map(|l| if *l == line { blanked.clone() } else { l.to_owned() })
            .collect();
        std::fs::write(&file, edited.join("\n") + "\n").unwrap();
        let receipt = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(receipt.reason, "unsigned-record");
        assert!(
            receipt.steps.iter().any(|s| s.detail.contains("UNSIGNED")),
            "{:?}",
            receipt.steps
        );
        assert!(fx.applied_copies().is_empty());
    }

    #[test]
    fn a_record_under_a_key_nobody_trusts_or_with_a_forged_signature_is_refused() {
        let mut fx = Fixture::new();
        fx.pr_merge(1);
        sign(&fx.paths, &fx.actor, &fx.other).unwrap();
        let receipt = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(receipt.reason, "unknown-signing-key");
        assert!(
            receipt.steps.iter().any(|s| s.detail.contains("UNKNOWN KEY")),
            "{:?}",
            receipt.steps
        );
        last_is_refusal(&fx, "unknown-signing-key", "apply");
        // Trusting that key instead makes it a foreign chain, and trusting both makes it apply.
        let trusting_other = TrustedKeys::new(vec![PublicKey {
            key_id: fx.other.signing_key_id().to_owned(),
            raw: *fx.other.public_key(),
        }]);
        // Under a verifier that knows only the other key the stream is broken at the refusal record.
        assert!(
            matches!(load(&fx.paths, &artefact_digest(fx.artefact().as_bytes()), &trusting_other), Err(EngineError::Refused { reason, .. }) if reason == "chain-broken")
        );
        let mut both = vec![PublicKey {
            key_id: fx.signer.signing_key_id().to_owned(),
            raw: *fx.signer.public_key(),
        }];
        both.push(PublicKey {
            key_id: fx.other.signing_key_id().to_owned(),
            raw: *fx.other.public_key(),
        });
        let both = TrustedKeys::new(both);
        assert_eq!(
            apply(&fx.paths, &fx.actor, &fx.signer, &both).unwrap().outcome,
            ReceiptOutcome::Applied
        );

        // A forged signature: the payload under one key id, the signature of another key.
        fx.pr_merge(2);
        sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        let file = fx.evidence_file();
        let text = std::fs::read_to_string(&file).unwrap();
        let last = text.lines().last().unwrap().to_owned();
        let mut v: serde_json::Value = serde_json::from_str(&last).unwrap();
        let forged: SignedEvidence = serde_json::from_str(&last).unwrap();
        v["signature"] = serde_json::Value::String(fx.other.sign(&forged.event).signature);
        let edited = format!(
            "{}\n{}\n",
            text.trim_end_matches('\n'),
            v.to_string().replace('\n', " ")
        );
        std::fs::write(&file, edited).unwrap();
        let receipt = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(receipt.reason, "bad-signature");
        assert!(
            fx.applied_copies().len() == 1,
            "only the first policy was applied"
        );
    }

    #[test]
    fn a_tampered_artefact_is_named_by_byte_at_apply_and_at_read_back() {
        let mut fx = Fixture::new();
        fx.pr_merge(1);
        let signed = sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        assert_eq!(signed.outcome, ReceiptOutcome::Signed);
        // The artefact changes after signing, through a reviewed change: the sign step's record is stale.
        fx.pr_merge(2);
        let receipt = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(receipt.reason, "tampered-artefact");
        let step = receipt.steps.iter().find(|s| s.stage == "tamper").unwrap();
        assert!(
            step.detail.contains("tampered-artefact") && step.detail.contains("first difference at byte"),
            "{}",
            step.detail
        );
        assert!(fx.applied_copies().is_empty());
        last_is_refusal(&fx, "tampered-artefact", "apply");
        assert!(
            matches!(load(&fx.paths, &artefact_digest(fx.artefact().as_bytes()), &fx.trusted), Err(EngineError::Refused { reason, .. }) if reason == "not-applied")
        );

        // Signed again and applied; then the applied copy is altered by one byte.
        sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        let applied = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(applied.outcome, ReceiptOutcome::Applied);
        let digest = applied.policy_digest.clone().unwrap();
        let copy = fx.paths.copy_file(&digest, &fx.paths.applied_dir());
        let bytes = std::fs::read(&copy).unwrap();
        let at = bytes.iter().position(|b| *b == b'1').unwrap();
        let mut altered = bytes.clone();
        altered[at] = b'7';
        std::fs::write(&copy, &altered).unwrap();
        let report = show(&fx.paths, &applied.receipt_id, &fx.trusted).unwrap();
        assert!(!report.ok);
        let t = report.tamper.as_ref().expect("the tamper is named");
        assert_eq!((t.offset, t.expected, t.actual), (at, Some(b'1'), Some(b'7')));
        assert!(
            report
                .defects
                .iter()
                .any(|d| d.starts_with("tampered-artefact") && d.contains(&format!("at byte {at}"))),
            "{:?}",
            report.defects
        );
        assert!(
            matches!(load(&fx.paths, &digest, &fx.trusted), Err(EngineError::Refused { reason, detail }) if reason == "tampered-artefact" && detail.contains(&format!("byte {at}")))
        );
        // The signed copy is intact: putting the bytes back makes it load again.
        std::fs::write(&copy, &bytes).unwrap();
        assert!(load(&fx.paths, &digest, &fx.trusted).is_ok());
        // Removing the copy is a refusal too, named.
        std::fs::remove_file(&copy).unwrap();
        assert!(
            matches!(load(&fx.paths, &digest, &fx.trusted), Err(EngineError::Refused { reason, .. }) if reason == "copy-missing")
        );
        assert!(show(&fx.paths, &applied.receipt_id, &fx.trusted)
            .unwrap()
            .defects
            .iter()
            .any(|d| d.contains("is missing")));
    }

    #[test]
    fn an_uncommitted_edit_after_the_merge_is_refused_and_a_broken_document_too() {
        let mut fx = Fixture::new();
        fx.pr_merge(1);
        fx.write_artefact(&fx.changed(5));
        let receipt = sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        assert_eq!(receipt.reason, "uncommitted-change");
        last_is_refusal(&fx, "uncommitted-change", "sign");
        // A document that does not parse is refused before any review is looked at.
        fx.git(&["checkout", "-q", "--", POLICY]);
        fx.direct_push("feat(policy): a squash merge (#3)");
        let broken = fx
            .changed(6)
            .replacen("schema_version = 1", "schema_version = 1\nsurprise = true", 1);
        fx.write_artefact(&broken);
        fx.git(&["commit", "-q", "-am", "feat(policy): a squash merge (#3)"]);
        let receipt = sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        assert_eq!(receipt.reason, "schema-invalid");
        assert!(receipt
            .steps
            .iter()
            .any(|s| s.stage == "schema" && s.status == StepStatus::Refused));
        // Valid TOML, a failing check: a segment on the forbidden VLAN, merged by squash.
        let bad_check = fx.changed(7).replacen("vlan = 362", "vlan = 58", 1);
        fx.write_artefact(&bad_check);
        fx.git(&["commit", "-q", "-am", "feat(policy): a squash merge (#4)"]);
        let receipt = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(receipt.reason, "check-failed");
        assert!(
            receipt.steps.iter().any(|s| s.detail.contains("vlan-conflict")),
            "{:?}",
            receipt.steps
        );
    }

    #[test]
    fn the_round_trip_records_a_step_per_stage_and_the_chain_verifies() {
        let mut fx = Fixture::new();
        fx.pr_merge(1);
        let report = check::check(&fx.artefact(), POLICY);
        assert!(report.ok, "{:?}", report.findings);
        let signed = sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        assert_eq!(signed.outcome, ReceiptOutcome::Signed);
        assert_eq!(
            signed.steps.iter().map(|s| s.stage.as_str()).collect::<Vec<_>>(),
            ["read", "schema", "check", "review", "diff", "sign", "record"]
        );
        assert_eq!(fx.signed_copies().len(), 1);
        let applied = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        assert_eq!(applied.outcome, ReceiptOutcome::Applied);
        assert_eq!(
            applied.steps.iter().map(|s| s.stage.as_str()).collect::<Vec<_>>(),
            ["read", "schema", "check", "review", "diff", "record", "tamper", "apply", "record"]
        );
        assert!(
            applied.steps.iter().all(|s| s.status == StepStatus::Ok),
            "{:?}",
            applied.steps
        );
        let digest = applied.policy_digest.clone().unwrap();
        assert_eq!(
            fx.applied_copies(),
            vec![format!("{}.toml", digest.hex().unwrap())]
        );
        let shown = show(&fx.paths, &applied.receipt_id, &fx.trusted).unwrap();
        assert!(shown.ok, "{:?}", shown.defects);
        assert_eq!(shown.chain.links.len(), 2);
        assert_eq!(shown.chain.links[0].outcome, "signed");
        assert_eq!(
            shown.chain.links[1].previous_record_digest,
            shown.chain.links[0].record_digest.to_string()
        );
        assert_eq!(shown.chain.links[1].previous_policy_digest, "-");
        let loaded = load(&fx.paths, &digest, &fx.trusted).unwrap();
        assert_eq!(loaded.policy_digest, digest);
        assert_eq!(loaded.receipt_id, Some(applied.receipt_id.clone()));
        assert_eq!(
            loaded.document,
            HarnessPolicy::parse_strict(&fx.artefact(), POLICY).unwrap()
        );
        assert_eq!(loaded.signed_by, fx.signer.signing_key_id());

        // A second reviewed change chains onto the first.
        fx.pr_merge(2);
        sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        let second = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        let d2 = second.policy_digest.clone().unwrap();
        assert_ne!(d2, digest);
        let shown = show(&fx.paths, &second.receipt_id, &fx.trusted).unwrap();
        assert!(shown.ok, "{:?}", shown.defects);
        assert_eq!(shown.chain.links.len(), 4);
        let last = shown.chain.links.last().unwrap();
        assert_eq!(last.previous_policy_digest, digest.to_string());
        assert!(last.link_ok);
        assert_eq!(
            load(&fx.paths, &d2, &fx.trusted).unwrap().receipt_id,
            Some(second.receipt_id.clone())
        );
        // The first policy is still loadable by its own digest.
        assert_eq!(
            load(&fx.paths, &digest, &fx.trusted).unwrap().receipt_id,
            Some(applied.receipt_id.clone())
        );
        // A digest nothing was applied under is refused by name.
        assert!(
            matches!(load(&fx.paths, &Digest::sha256_hex(&"00".repeat(32)), &fx.trusted), Err(EngineError::Refused { reason, .. }) if reason == "not-applied")
        );
    }

    #[test]
    fn an_edited_stream_line_breaks_the_chain_and_load_fails_closed() {
        let mut fx = Fixture::new();
        fx.pr_merge(1);
        sign(&fx.paths, &fx.actor, &fx.signer).unwrap();
        let applied = apply(&fx.paths, &fx.actor, &fx.signer, &fx.trusted).unwrap();
        let digest = applied.policy_digest.clone().unwrap();
        let file = fx.evidence_file();
        let text = std::fs::read_to_string(&file).unwrap();
        // Remove the sign record: the applied record now names a predecessor that is gone.
        let without_first: Vec<&str> = text.lines().skip(1).collect();
        std::fs::write(&file, without_first.join("\n") + "\n").unwrap();
        assert!(
            matches!(load(&fx.paths, &digest, &fx.trusted), Err(EngineError::Refused { reason, detail }) if reason == "chain-broken" && detail.contains("previous_record_digest"))
        );
        let report = show(&fx.paths, &applied.receipt_id, &fx.trusted).unwrap();
        assert!(
            !report.ok
                && report
                    .defects
                    .iter()
                    .any(|d| d.contains("previous_record_digest")),
            "{:?}",
            report.defects
        );
    }

    #[test]
    fn a_missing_artefact_is_an_error_and_not_a_receipt() {
        let fx = Fixture::new();
        std::fs::remove_file(fx.paths.policy_file()).unwrap();
        assert!(matches!(
            sign(&fx.paths, &fx.actor, &fx.signer),
            Err(EngineError::Io { .. })
        ));
        assert!(fx.receipts().is_empty());
        assert!(matches!(
            show(&fx.paths, &PolicyReceiptId::generate(), &fx.trusted),
            Err(EngineError::ReceiptNotFound { .. })
        ));
    }
}
