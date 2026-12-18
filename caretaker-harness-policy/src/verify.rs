//! Reading back with proof: a record's signature, a copy's bytes against its digest, a stream's chain.
//!
//! Three questions, three functions. [`verify_record`]: was this line signed by a key we trust?
//! [`tamper`]: do these bytes differ from the signed bytes, and where is the first difference? [`verify_chain`]:
//! does every record link to its predecessor, and does every applied record name the policy applied before it?

use std::fmt;

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::artefact_digest;
use caretaker_evidence::verify::VerifyError;
use caretaker_evidence::SignedEvidence;
use serde::Serialize;
use tracing::instrument;

use crate::{record, store::StreamLine, EngineError, TrustedKeys};

/// What the trusted keys say about one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordVerdict {
    Verified { key_id: String },
    Unsigned { key_id: String },
    UnknownKey { key_id: String },
    BadSignature { key_id: String },
    // The record names an algorithm this verifier does not accept (no downgrade).
    AlgorithmNotAllowed { algorithm: String },
    // The record's key id is not the id of the key that would verify it.
    KeyIdMismatch { claimed: String, actual: String },
}

impl fmt::Display for RecordVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordVerdict::Verified { key_id } => write!(f, "verified (key {key_id})"),
            RecordVerdict::Unsigned { key_id } => write!(f, "UNSIGNED (key id {key_id:?}, no signature)"),
            RecordVerdict::UnknownKey { key_id } => write!(f, "UNKNOWN KEY {key_id}"),
            RecordVerdict::BadSignature { key_id } => write!(f, "BAD SIGNATURE under key {key_id}"),
            RecordVerdict::AlgorithmNotAllowed { algorithm } => write!(
                f,
                "ALGORITHM NOT ALLOWED: {algorithm} (only ml-dsa-87 records verify)"
            ),
            RecordVerdict::KeyIdMismatch { claimed, actual } => write!(
                f,
                "KEY ID MISMATCH: the record says {claimed}, the key is {actual}"
            ),
        }
    }
}

/// Verify one signed record against the trusted keys.
#[instrument(skip_all, fields(line_no))]
pub fn verify_record(signed: &SignedEvidence, trusted: &TrustedKeys, line_no: u64) -> RecordVerdict {
    let key_id = signed.signing_key_id.clone();
    match trusted.verify_one(line_no, signed) {
        Ok(()) => RecordVerdict::Verified { key_id },
        Err(VerifyError::Unsigned { .. }) => RecordVerdict::Unsigned { key_id },
        Err(VerifyError::UnknownSigningKey { .. }) => RecordVerdict::UnknownKey { key_id },
        Err(VerifyError::AlgorithmNotAllowed { algorithm, .. }) => {
            RecordVerdict::AlgorithmNotAllowed { algorithm }
        }
        Err(VerifyError::KeyIdMismatch { claimed, actual, .. }) => {
            RecordVerdict::KeyIdMismatch { claimed, actual }
        }
        Err(VerifyError::BadSignature { .. }) | Err(VerifyError::Parse { .. }) => {
            RecordVerdict::BadSignature { key_id }
        }
    }
}

/// A copy that is not the bytes that were signed: where the first difference is, and both digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tamper {
    pub path: String,
    /// The 0-based offset of the first differing byte.
    pub offset: usize,
    /// The signed byte at that offset; `None` when the copy is longer than the signed bytes there.
    pub expected: Option<u8>,
    /// The copy's byte at that offset; `None` when the copy ends there.
    pub actual: Option<u8>,
    pub expected_digest: Digest,
    pub actual_digest: Digest,
}

impl fmt::Display for Tamper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |b: Option<u8>| {
            b.map(|v| format!("0x{v:02x}"))
                .unwrap_or_else(|| "end of file".to_owned())
        };
        write!(
            f,
            "tampered-artefact: {} is not the signed bytes ({}): first difference at byte {} (signed {}, found {}); it now hashes to {}",
            self.path,
            self.expected_digest,
            self.offset,
            show(self.expected),
            show(self.actual),
            self.actual_digest
        )
    }
}

/// Compare a copy with the signed bytes. `None` when they are the same bytes (the digests agree).
#[instrument(skip_all, fields(path))]
pub fn tamper(expected: &[u8], actual: &[u8], path: &str) -> Option<Tamper> {
    let expected_digest = artefact_digest(expected);
    let actual_digest = artefact_digest(actual);
    if expected_digest == actual_digest {
        return None;
    }
    let offset = expected
        .iter()
        .zip(actual)
        .position(|(a, b)| a != b)
        .unwrap_or(expected.len().min(actual.len()));
    Some(Tamper {
        path: path.to_owned(),
        offset,
        expected: expected.get(offset).copied(),
        actual: actual.get(offset).copied(),
        expected_digest,
        actual_digest,
    })
}

/// One record of the stream as the chain sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainLink {
    pub line_no: u64,
    pub ts: String,
    pub outcome: String,
    pub reason: String,
    pub policy_digest: String,
    pub record_digest: Digest,
    pub previous_record_digest: String,
    /// The policy applied before this one (`-` at genesis); `-` on a record that is not `applied`.
    pub previous_policy_digest: String,
    /// The link to the previous record line is intact.
    pub link_ok: bool,
    pub signature: String,
}

/// The chain over a stream: every record in order, and every defect.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ChainReport {
    pub links: Vec<ChainLink>,
    pub defects: Vec<String>,
}

impl ChainReport {
    pub fn is_clean(&self) -> bool {
        self.defects.is_empty()
    }

    /// The record whose line has this digest.
    pub fn link_for(&self, record_digest: &Digest) -> Option<&ChainLink> {
        self.links.iter().find(|l| l.record_digest == *record_digest)
    }

    /// The applied records, in order.
    pub fn applied(&self) -> impl Iterator<Item = &ChainLink> {
        self.links.iter().filter(|l| l.outcome == "applied")
    }
}

/// Verify the stream as a chain. Every line must be a policy record signed by a trusted key; every record's
/// `previous_record_digest` must be the previous line's digest (`-` for the first); every applied record's
/// `previous_policy_digest` must be the previous applied record's policy digest (`-` for the first).
#[instrument(skip_all, fields(lines = lines.len()))]
pub fn verify_chain(lines: &[StreamLine], trusted: &TrustedKeys) -> ChainReport {
    let mut report = ChainReport::default();
    let mut previous_record: Option<String> = None;
    let mut previous_applied: Option<String> = None;
    for line in lines {
        let Some(signed) = &line.signed else {
            report
                .defects
                .push(format!("line {}: not a signed evidence record", line.line_no));
            previous_record = Some(record::line_digest(&line.raw).to_string());
            continue;
        };
        let verdict = verify_record(signed, trusted, line.line_no);
        if !matches!(verdict, RecordVerdict::Verified { .. }) {
            report.defects.push(format!("line {}: {verdict}", line.line_no));
        }
        let Some(p) = record::payload(signed) else {
            report.defects.push(format!(
                "line {}: kind `{}` is not a policy record",
                line.line_no,
                signed.event.kind_label()
            ));
            previous_record = Some(record::line_digest(&line.raw).to_string());
            continue;
        };
        let record_digest = record::line_digest(&line.raw);
        let want_prev = previous_record.clone().unwrap_or_else(|| "-".to_owned());
        let link_ok = p.previous_record_digest == want_prev;
        if !link_ok {
            report.defects.push(format!(
                "line {}: previous_record_digest is {}, not the previous line's {}",
                line.line_no, p.previous_record_digest, want_prev
            ));
        }
        if p.outcome == "applied" {
            let want_policy = previous_applied.clone().unwrap_or_else(|| "-".to_owned());
            if p.previous_policy_digest != want_policy {
                report.defects.push(format!(
                    "line {}: previous_policy_digest is {}, not the previously applied {}",
                    line.line_no, p.previous_policy_digest, want_policy
                ));
            }
            previous_applied = Some(p.policy_digest.clone());
        }
        report.links.push(ChainLink {
            line_no: line.line_no,
            ts: p.ts.to_rfc3339(),
            outcome: p.outcome.clone(),
            reason: p.reason.clone(),
            policy_digest: p.policy_digest.clone(),
            record_digest: record_digest.clone(),
            previous_record_digest: p.previous_record_digest.clone(),
            previous_policy_digest: if p.outcome == "applied" {
                p.previous_policy_digest.clone()
            } else {
                "-".to_owned()
            },
            link_ok,
            signature: verdict.to_string(),
        });
        previous_record = Some(record_digest.to_string());
    }
    report
}

/// A copy that should be the bytes a record signed, checked against the digest the record names: the
/// sentence saying it is not, when it is not.
#[instrument(skip_all, fields(path = %path.display(), %digest))]
pub fn altered_copy(path: &std::path::Path, bytes: &[u8], digest: &Digest) -> Option<String> {
    (artefact_digest(bytes) != *digest).then(|| {
        format!(
            "the copy {} is not the bytes the record signed ({}): it now hashes to {}",
            path.display(),
            digest,
            artefact_digest(bytes)
        )
    })
}

/// Read a copy and compare it with its digest: `Ok(None)` when the bytes are the signed bytes, `Ok(Some)`
/// naming the tamper when they are not. Without a signed copy to compare against, the "signed byte" is the
/// byte at the same offset of nothing: the offset is 0 and the expected byte is absent.
#[instrument(skip_all, fields(path = %path.display(), %expected_digest))]
pub fn copy_tamper(
    path: &std::path::Path,
    bytes: &[u8],
    expected_digest: &Digest,
    signed: Option<&[u8]>,
) -> Result<Option<Tamper>, EngineError> {
    let label = path.display().to_string();
    if artefact_digest(bytes) == *expected_digest {
        return Ok(None);
    }
    Ok(Some(
        match signed {
            Some(signed) => tamper(signed, bytes, &label),
            None => tamper(&[], bytes, &label),
        }
        .unwrap_or_else(|| Tamper {
            path: label,
            offset: 0,
            expected: None,
            actual: bytes.first().copied(),
            expected_digest: expected_digest.clone(),
            actual_digest: artefact_digest(bytes),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_evidence::verify::{PublicKey, Verifier};
    use caretaker_evidence::Signer;

    fn trusted(signer: &Signer) -> Verifier {
        Verifier::new(vec![PublicKey {
            key_id: signer.signing_key_id().to_owned(),
            raw: signer.public_key(),
        }])
    }

    fn line(l: &str) -> StreamLine {
        StreamLine {
            line_no: 1,
            raw: l.to_owned(),
            signed: serde_json::from_str(l).ok(),
        }
    }

    #[test]
    fn a_tamper_is_named_by_offset_and_bytes() {
        let signed = b"max_rounds = 1\nschema = \"caretaker/harness-policy\"\n";
        let mut copy = signed.to_vec();
        assert!(tamper(signed, &copy, "p").is_none());
        copy[13] = b'2';
        let t = tamper(signed, &copy, "p").unwrap();
        assert_eq!(t.offset, 13);
        assert_eq!((t.expected, t.actual), (Some(b'1'), Some(b'2')));
        assert!(
            t.to_string().contains("byte 13 (signed 0x31, found 0x32)"),
            "{}",
            t
        );
        assert!(t.to_string().contains("tampered-artefact: p"));
        // An appended byte and a truncated byte are named at the end.
        let mut longer = signed.to_vec();
        longer.push(b'x');
        let t = tamper(signed, &longer, "p").unwrap();
        assert_eq!((t.offset, t.expected, t.actual), (signed.len(), None, Some(b'x')));
        let t = tamper(signed, &signed[..signed.len() - 1], "p").unwrap();
        assert_eq!(
            (t.offset, t.expected, t.actual),
            (signed.len() - 1, Some(b'\n'), None)
        );
    }

    #[test]
    fn a_record_verdict_names_the_key() {
        let a = Signer::generate().unwrap();
        let b = Signer::generate().unwrap();
        let event = caretaker_evidence::EvidenceEvent::ReconcileTick(
            caretaker_evidence::ReconcileTickResult::new(0, 0, 0),
        );
        let signed = a.sign(&event);
        assert_eq!(
            verify_record(&signed, &trusted(&a), 1),
            RecordVerdict::Verified {
                key_id: a.signing_key_id().to_owned()
            }
        );
        assert_eq!(
            verify_record(&signed, &trusted(&b), 1),
            RecordVerdict::UnknownKey {
                key_id: a.signing_key_id().to_owned()
            }
        );
        let mut unsigned = signed.clone();
        unsigned.signature = String::new();
        assert!(matches!(
            verify_record(&unsigned, &trusted(&a), 1),
            RecordVerdict::Unsigned { .. }
        ));
        let mut forged = signed.clone();
        forged.signature = b.sign(&event).signature;
        assert!(matches!(
            verify_record(&forged, &trusted(&a), 1),
            RecordVerdict::BadSignature { .. }
        ));

        // An Ed25519 record is refused by name even when the old key is trusted under that id.
        let mut legacy = signed.clone();
        legacy.signing_key_id = "ed25519:1f0ead09".to_owned();
        let legacy_trusted = Verifier::new(vec![PublicKey {
            key_id: legacy.signing_key_id.clone(),
            raw: a.public_key(),
        }]);
        assert!(matches!(
            verify_record(&legacy, &legacy_trusted, 1),
            RecordVerdict::AlgorithmNotAllowed { algorithm } if algorithm == "ed25519"
        ));

        // A record renamed to another key's id under an anchor labelled with that id but holding
        // the original key is a key-id mismatch, named.
        let mut swapped = signed.clone();
        swapped.signing_key_id = b.signing_key_id().to_owned();
        let wrong_anchor = Verifier::new(vec![PublicKey {
            key_id: b.signing_key_id().to_owned(),
            raw: a.public_key(),
        }]);
        assert!(matches!(
            verify_record(&swapped, &wrong_anchor, 1),
            RecordVerdict::KeyIdMismatch { .. }
        ));
    }

    #[test]
    fn a_chain_verifies_its_links_and_names_a_broken_one() {
        let signer = Signer::from_seed_hex(&format!("{}03", "22".repeat(31))).unwrap();
        let d1 = Digest::sha256_hex(&"aa".repeat(32));
        let d2 = Digest::sha256_hex(&"bb".repeat(32));
        fn push(
            lines: &mut Vec<StreamLine>,
            signer: &Signer,
            command: &str,
            outcome: &str,
            digest: &Digest,
            heads: &record::ChainHeads,
        ) {
            let spec = record::RecordSpec {
                command,
                outcome,
                reason: "ok",
                detail: "-",
                actor: &"service:policy-evaluator".parse().unwrap(),
                repository: "-",
                proof: None,
                policy_path: "policy/harness-policy.toml",
                policy_digest: digest,
                diff_digest: None,
                heads,
            };
            let (_, l) = record::sign_line(signer, &record::build_event(&spec)).unwrap();
            lines.push(line(&l));
        }
        let mut lines: Vec<StreamLine> = Vec::new();
        push(
            &mut lines,
            &signer,
            "sign",
            "signed",
            &d1,
            &record::ChainHeads::default(),
        );
        let heads = record::chain_heads(&lines);
        push(&mut lines, &signer, "apply", "applied", &d1, &heads);
        let heads = record::chain_heads(&lines);
        push(&mut lines, &signer, "sign", "signed", &d2, &heads);
        let heads = record::chain_heads(&lines);
        push(&mut lines, &signer, "apply", "applied", &d2, &heads);
        for (i, l) in lines.iter_mut().enumerate() {
            l.line_no = u64::try_from(i + 1).unwrap();
        }
        let report = verify_chain(&lines, &trusted(&signer));
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.links.len(), 4);
        assert_eq!(report.applied().count(), 2);
        assert_eq!(report.links[0].previous_record_digest, "-");
        assert_eq!(report.links[1].previous_policy_digest, "-");
        assert_eq!(report.links[3].previous_policy_digest, d1.to_string());
        assert!(report.link_for(&record::line_digest(&lines[2].raw)).is_some());

        // Remove the first line: every later link names a predecessor that is no longer there.
        let broken: Vec<StreamLine> = lines[1..].to_vec();
        let report = verify_chain(&broken, &trusted(&signer));
        assert!(!report.is_clean());
        assert!(
            report
                .defects
                .iter()
                .any(|d| d.starts_with("line 2: previous_record_digest")),
            "{report:?}"
        );

        // Edit one byte of a line after signing: the signature breaks, and so does the next link.
        let mut edited = lines.clone();
        edited[1].raw = edited[1].raw.replace("\"ok\"", "\"nok\"");
        edited[1].signed = serde_json::from_str(&edited[1].raw).ok();
        let report = verify_chain(&edited, &trusted(&signer));
        assert!(
            report.defects.iter().any(|d| d.contains("BAD SIGNATURE")),
            "{report:?}"
        );
        assert!(
            report
                .defects
                .iter()
                .any(|d| d.starts_with("line 3: previous_record_digest")),
            "{report:?}"
        );

        // A stream the trusted keys do not know is not a chain.
        let report = verify_chain(&lines, &Verifier::new(Vec::new()));
        assert_eq!(report.defects.len(), 4);
    }

    #[test]
    fn a_copy_is_compared_with_its_digest_and_the_signed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("applied.toml");
        let signed = b"abc\n";
        let digest = artefact_digest(signed);
        assert!(copy_tamper(&path, signed, &digest, Some(signed))
            .unwrap()
            .is_none());
        let t = copy_tamper(&path, b"ab c\n", &digest, Some(signed))
            .unwrap()
            .unwrap();
        assert_eq!(t.offset, 2);
        let t = copy_tamper(&path, b"ab c\n", &digest, None).unwrap().unwrap();
        assert_eq!(
            (t.offset, t.actual),
            (0, Some(b'a')),
            "without the signed bytes the offset cannot be known"
        );
        assert!(t.to_string().contains(path.to_str().unwrap()));
    }
}
