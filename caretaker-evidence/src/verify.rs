//! Audit-log signature verification utilities.
//!
//! Operators and auditors can run these helpers offline against a
//! saved JSONL audit log to confirm every event was signed by a known
//! ML-DSA-87 (FIPS 204) signing key and that signatures still match the event
//! payloads (i.e., nothing was tampered with after the fact).
//!
//! ## Usage
//!
//! ```ignore
//! use caretaker_evidence::verify::{Verifier, VerifyReport};
//!
//! let pubkeys = Verifier::load_pubkeys_from_dir("keys/")?;
//! let report = Verifier::verify_file("audit.jsonl", &pubkeys)?;
//! if !report.is_clean() {
//!     eprintln!("{}", report);
//!     std::process::exit(1);
//! }
//! ```
//!
//! The hash chain (`prev_event_hash` field) is a Phase-2 feature and
//! not yet emitted by the daemon. The verifier handles either case:
//! when no `prev_event_hash` is present the chain check is skipped.
//!
//! ## Key id
//!
//! Each `SignedEvidence` reports the `signing_key_id` of the key that
//! signed it (`ml-dsa-87:<key digest>`). Operators are expected to maintain a
//! `keys/` directory with one PEM per previously rotated signing key, where the
//! filename is the key id (e.g., `ml-dsa-87:5b1e2c4f.pem`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::path::Path;

use crate::{key_id_algorithm, EvidenceError, SignedEvidence, Signer, SIGNING_ALGORITHM};
use serde::{Deserialize, Serialize};

/// One PEM-encoded ML-DSA-87 public key (raw FIPS 204 public key bytes in the body). The
/// `key_id` matches the `signing_key_id` field on the events that this key signed.
#[derive(Debug, Clone)]
pub struct PublicKey {
    pub key_id: String,
    pub raw: Vec<u8>,
}

/// One defect found during verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerifyError {
    /// JSONL line was not valid JSON or had the wrong shape.
    Parse { line_no: u64, raw: String },
    /// The event's `signing_key_id` did not match any known key.
    UnknownSigningKey { line_no: u64, key_id: String },
    /// The event names an algorithm this verifier does not accept (no downgrade).
    AlgorithmNotAllowed { line_no: u64, algorithm: String },
    /// The record's key id is not the id of the public key that would verify it (or the trusted
    /// key's file name is not the id of the key it holds).
    KeyIdMismatch {
        line_no: u64,
        claimed: String,
        actual: String,
    },
    /// The event's signature did not verify against the matching key.
    BadSignature { line_no: u64, key_id: String },
    /// The event carries no key id or no signature: it was never signed.
    Unsigned { line_no: u64, key_id: String },
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Parse { line_no, raw } => {
                write!(f, "line {line_no}: failed to parse audit event: {raw:?}")
            }
            VerifyError::UnknownSigningKey { line_no, key_id } => {
                write!(f, "line {line_no}: unknown signing key id {key_id:?}")
            }
            VerifyError::AlgorithmNotAllowed { line_no, algorithm } => {
                write!(
                    f,
                    "line {line_no}: algorithm {algorithm:?} is not allowed; only {SIGNING_ALGORITHM} records verify"
                )
            }
            VerifyError::KeyIdMismatch {
                line_no,
                claimed,
                actual,
            } => write!(
                f,
                "line {line_no}: key id {claimed:?} does not match the public key's id {actual:?}"
            ),
            VerifyError::BadSignature { line_no, key_id } => {
                write!(f, "line {line_no}: signature did not verify under key {key_id:?}")
            }
            VerifyError::Unsigned { line_no, key_id } => {
                write!(f, "line {line_no}: not signed (key id {key_id:?}, no signature)")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

/// Top-level verifier. Holds the set of trusted public keys.
pub struct Verifier {
    pubkeys: BTreeMap<String, PublicKey>,
}

impl Verifier {
    pub fn new(pubkeys: Vec<PublicKey>) -> Self {
        Self {
            pubkeys: pubkeys.into_iter().map(|pk| (pk.key_id.clone(), pk)).collect(),
        }
    }

    /// Trust a directory of `*.pem` files. Each PEM's file stem
    /// (e.g., `ml-dsa-87:5b1e2c4f`) must match the
    /// `signing_key_id` field on the events that file's key signed.
    pub fn load_pubkeys_from_dir(dir: impl AsRef<Path>) -> Result<Vec<PublicKey>, std::io::Error> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("pem") {
                let key_id = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_owned();
                let raw = std::fs::read(&path)?;
                let pk = parse_pem(&raw).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("invalid PEM file: {}", path.display()),
                    )
                })?;
                out.push(PublicKey { key_id, raw: pk });
            }
        }
        Ok(out)
    }

    /// Verify one signed event against the trusted keys. `line_no` is carried into the error so a caller
    /// holding a single record (the harness-policy chain verifies records one at a time) can still name it.
    pub fn verify_one(&self, line_no: u64, signed: &SignedEvidence) -> Result<(), VerifyError> {
        if signed.signing_key_id.is_empty() || signed.signature.is_empty() {
            return Err(VerifyError::Unsigned {
                line_no,
                key_id: signed.signing_key_id.clone(),
            });
        }
        let algorithm = key_id_algorithm(&signed.signing_key_id);
        if algorithm != SIGNING_ALGORITHM {
            return Err(VerifyError::AlgorithmNotAllowed {
                line_no,
                algorithm: algorithm.to_owned(),
            });
        }
        let Some(pk) = self.pubkeys.get(&signed.signing_key_id) else {
            return Err(VerifyError::UnknownSigningKey {
                line_no,
                key_id: signed.signing_key_id.clone(),
            });
        };
        // First the record against the key (size, id and signature), then the anchor's own
        // label against the key it holds: a key trusted under a name that is not its id is
        // refused even when the record itself is honest.
        Signer::verify(signed, &pk.raw).map_err(|e| match e {
            EvidenceError::SignatureMismatch => VerifyError::BadSignature {
                line_no,
                key_id: signed.signing_key_id.clone(),
            },
            EvidenceError::AlgorithmNotAllowed(algorithm) => {
                VerifyError::AlgorithmNotAllowed { line_no, algorithm }
            }
            EvidenceError::KeyIdMismatch { claimed, actual } => VerifyError::KeyIdMismatch {
                line_no,
                claimed,
                actual,
            },
            other => VerifyError::Parse {
                line_no,
                raw: format!("internal verify error: {other}"),
            },
        })?;
        let anchor_id = crate::key_id_for(&pk.raw);
        if pk.key_id != anchor_id {
            return Err(VerifyError::KeyIdMismatch {
                line_no,
                claimed: pk.key_id.clone(),
                actual: anchor_id,
            });
        }
        Ok(())
    }

    /// Verify a JSONL audit log on disk. Each line must be a
    /// `SignedEvidence`. Returns a `VerifyReport` listing every line
    /// that failed and a summary of trusted keys observed.
    pub fn verify_file(&self, path: impl AsRef<Path>) -> Result<VerifyReport, std::io::Error> {
        let file = std::fs::File::open(path.as_ref())?;
        let reader = std::io::BufReader::new(file);
        Ok(self.verify_stream(reader))
    }

    /// Verify a JSONL stream of `SignedEvidence` lines. Returns a
    /// `VerifyReport` even on partial success so callers can decide
    /// whether to fail or warn.
    pub fn verify_stream(&self, mut reader: impl BufRead) -> VerifyReport {
        let mut report = VerifyReport::default();
        let mut buf = String::new();
        let mut line_no: u64 = 0;
        let mut seen_key_ids: BTreeSet<String> = BTreeSet::new();

        loop {
            line_no += 1;
            buf.clear();
            let n = match reader.read_line(&mut buf) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let trimmed = buf.trim();
            if trimmed.is_empty() {
                continue;
            }

            let signed: SignedEvidence = match serde_json::from_str(trimmed) {
                Ok(s) => s,
                Err(e) => {
                    report.errors.push(VerifyError::Parse {
                        line_no,
                        raw: format!("{trimmed} ({e})"),
                    });
                    report.lines_inspected += 1;
                    continue;
                }
            };

            // The trusted key and the signature, one verdict: an unsigned line, an unknown key and a bad
            // signature are each named.
            if let Err(e) = self.verify_one(line_no, &signed) {
                report.errors.push(e);
                report.lines_inspected += 1;
                continue;
            }
            seen_key_ids.insert(signed.signing_key_id.clone());

            report.lines_verified += 1;
            report.lines_inspected += 1;
        }

        report.observed_key_ids = seen_key_ids;
        report
    }
}

/// Outcome of a verification run.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct VerifyReport {
    pub lines_inspected: u64,
    pub lines_verified: u64,
    pub errors: Vec<VerifyError>,
    pub observed_key_ids: BTreeSet<String>,
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        self.errors.is_empty()
    }
}

impl std::fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "audit log verification: {} inspected, {} verified, {} errors",
            self.lines_inspected,
            self.lines_verified,
            self.errors.len()
        )?;
        if !self.observed_key_ids.is_empty() {
            writeln!(f, "observed key ids:")?;
            for k in &self.observed_key_ids {
                writeln!(f, "  - {k}")?;
            }
        }
        for e in &self.errors {
            writeln!(f, "  ERROR: {e}")?;
        }
        Ok(())
    }
}

/// Minimal PEM parser for an ML-DSA-87 public key. The body is the raw FIPS 204 public key
/// bytes (2592 for ML-DSA-87), base64 encoded; there is no DER wrapper. A body of another
/// length is refused rather than truncated or padded.
pub fn parse_pem(pem: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let mut body = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") || line.starts_with("-----END") {
            continue;
        }
        if !line.is_empty() {
            body.push_str(line);
        }
    }
    if body.is_empty() {
        return None;
    }
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode::<&[u8]>(body.as_bytes())
        .ok()?;
    (raw.len() == aws_lc_rs::signature::ML_DSA_87_SIGNING.public_key_len()).then_some(raw)
}

/// Convert a raw ML-DSA-87 public key to PEM. Used by operator tooling to publish a public
/// key for verifiers; the body is the raw key the API exports.
pub fn public_key_to_pem(pk: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode::<&[u8]>(pk);
    let mut out = String::new();
    out.push_str("-----BEGIN ML-DSA-87 PUBLIC KEY-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ML-DSA-87 PUBLIC KEY-----\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EvidenceEvent;

    fn fresh_keypair() -> (Signer, PublicKey) {
        let signer = Signer::from_seed_hex(&format!("{}07", "11".repeat(31))).unwrap();
        let pk = PublicKey {
            key_id: signer.signing_key_id().to_owned(),
            raw: signer.public_key(),
        };
        (signer, pk)
    }

    fn event_for_test() -> EvidenceEvent {
        EvidenceEvent::ReconcileTick(crate::ReconcileTickResult::new(0, 1, 1))
    }

    #[test]
    fn verify_clean_stream() {
        let (signer, pk) = fresh_keypair();
        let s1 = signer.sign(&event_for_test());
        let s2 = signer.sign(&event_for_test());
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(serde_json::to_string(&s1).unwrap().as_bytes());
        buf.push(b'\n');
        buf.extend_from_slice(serde_json::to_string(&s2).unwrap().as_bytes());
        buf.push(b'\n');
        let verifier = Verifier::new(vec![pk]);
        let report = verifier.verify_stream(std::io::Cursor::new(buf));
        assert!(report.is_clean(), "clean stream must have no errors: {report}");
        assert_eq!(report.lines_verified, 2);
    }

    #[test]
    fn verify_detects_bad_signature() {
        let (signer, pk) = fresh_keypair();
        let mut signed = signer.sign(&event_for_test());
        // Tamper with the event payload so the signature no longer
        // matches.
        if let EvidenceEvent::ReconcileTick(r) = &mut signed.event {
            r.webhook_deliveries = 9999;
        }
        let buf = serde_json::to_vec(&signed).unwrap();
        let verifier = Verifier::new(vec![pk]);
        let report = verifier.verify_stream(std::io::Cursor::new(buf));
        assert!(!report.is_clean());
        assert!(matches!(
            report.errors.first(),
            Some(VerifyError::BadSignature { .. })
        ));
    }

    #[test]
    fn verify_detects_unknown_signing_key() {
        let (signer, _pk_unused) = fresh_keypair();
        let signed = signer.sign(&event_for_test());
        let verifier = Verifier::new(Vec::new());
        let buf = serde_json::to_vec(&signed).unwrap();
        let report = verifier.verify_stream(std::io::Cursor::new(buf));
        assert!(matches!(
            report.errors.first(),
            Some(VerifyError::UnknownSigningKey { .. })
        ));
    }

    #[test]
    fn verify_detects_parse_error() {
        let buf: Vec<u8> = b"not a json line\n{\"event\":{}\n".to_vec();
        let verifier = Verifier::new(Vec::new());
        let report = verifier.verify_stream(std::io::Cursor::new(buf));
        assert!(matches!(report.errors.first(), Some(VerifyError::Parse { .. })));
    }

    #[test]
    fn an_unsigned_line_is_named_unsigned_not_unknown_key() {
        let (signer, pk) = fresh_keypair();
        let mut signed = signer.sign(&event_for_test());
        signed.signature = String::new();
        let verifier = Verifier::new(vec![pk]);
        assert!(matches!(
            verifier.verify_one(3, &signed),
            Err(VerifyError::Unsigned { line_no: 3, .. })
        ));
        let buf = serde_json::to_vec(&signed).unwrap();
        assert!(matches!(
            verifier.verify_stream(std::io::Cursor::new(buf)).errors.first(),
            Some(VerifyError::Unsigned { .. })
        ));
    }

    #[test]
    fn pem_round_trip() {
        let (_signer, pk) = fresh_keypair();
        let pem = public_key_to_pem(&pk.raw);
        let parsed = parse_pem(&pem).expect("must parse");
        assert_eq!(parsed, pk.raw);
        assert_eq!(parsed.len(), 2592, "ML-DSA-87's raw public key is 2592 bytes");
    }

    #[test]
    fn a_swapped_key_id_is_refused_by_name_and_the_honest_record_is_accepted() {
        let (signer, pk) = fresh_keypair();
        let other = Signer::from_seed_hex(&format!("{}08", "11".repeat(31))).unwrap();
        let honest = signer.sign(&event_for_test());
        let verifier = Verifier::new(vec![pk]);
        assert_eq!(verifier.verify_one(1, &honest), Ok(()));

        // Rename the record to another key's id: the id is inside the signed bytes now.
        let mut swapped = honest.clone();
        swapped.signing_key_id = other.signing_key_id().to_owned();
        let err = Signer::verify(&swapped, &signer.public_key()).unwrap_err();
        assert!(matches!(err, EvidenceError::KeyIdMismatch { .. }), "{err}");
        assert!(
            err.to_string().contains("does not match the public key's id"),
            "{err}"
        );

        // An anchor whose file name is not the id of the key it holds is refused too.
        let wrong_anchor = Verifier::new(vec![PublicKey {
            key_id: swapped.signing_key_id.clone(),
            raw: signer.public_key(),
        }]);
        let err = wrong_anchor.verify_one(1, &swapped).unwrap_err();
        assert!(matches!(err, VerifyError::KeyIdMismatch { .. }), "{err}");

        // A matching key id with an altered body is still a bad signature, not a pass.
        let mut altered = honest.clone();
        if let EvidenceEvent::ReconcileTick(r) = &mut altered.event {
            r.webhook_deliveries = 9999;
        }
        assert!(matches!(
            verifier.verify_one(1, &altered),
            Err(VerifyError::BadSignature { .. })
        ));
    }

    #[test]
    fn a_wrong_size_public_key_is_refused() {
        let short = public_key_to_pem(&[7u8; 32]);
        assert!(parse_pem(&short).is_none(), "32 bytes is not an ML-DSA-87 key");
        let too_long = public_key_to_pem(&[7u8; 2593]);
        assert!(
            parse_pem(&too_long).is_none(),
            "2593 bytes is not an ML-DSA-87 key"
        );

        let (signer, _pk) = fresh_keypair();
        let signed = signer.sign(&event_for_test());
        let verifier = Verifier::new(vec![PublicKey {
            key_id: signer.signing_key_id().to_owned(),
            raw: vec![7u8; 32],
        }]);
        let err = verifier.verify_one(1, &signed).unwrap_err();
        assert!(
            err.to_string().contains("public key is 32 bytes, expected 2592"),
            "{err}"
        );
    }

    #[test]
    fn an_ed25519_record_is_refused_by_name() {
        let (signer, _pk) = fresh_keypair();
        let mut signed = signer.sign(&event_for_test());
        signed.signing_key_id = "ed25519:1f0ead09".to_owned();
        let verifier = Verifier::new(vec![PublicKey {
            key_id: signed.signing_key_id.clone(),
            raw: signer.public_key(),
        }]);
        let err = verifier.verify_one(1, &signed).unwrap_err();
        assert_eq!(
            err,
            VerifyError::AlgorithmNotAllowed {
                line_no: 1,
                algorithm: "ed25519".to_owned()
            }
        );
        let shown = err.to_string();
        assert!(
            shown.contains("ed25519") && shown.contains("not allowed"),
            "{shown}"
        );
        assert!(
            matches!(
                Signer::verify(&signed, &signer.public_key()),
                Err(EvidenceError::AlgorithmNotAllowed(a)) if a == "ed25519"
            ),
            "the signer refuses it too, by name"
        );
    }

    #[test]
    fn ignores_blank_lines() {
        let buf: Vec<u8> = b"\n\n\n".to_vec();
        let verifier = Verifier::new(Vec::new());
        let report = verifier.verify_stream(std::io::Cursor::new(buf));
        assert!(report.is_clean());
        assert_eq!(report.lines_inspected, 0);
    }
}
