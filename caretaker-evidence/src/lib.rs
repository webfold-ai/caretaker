//! Append-only evidence stream for caretaker's compliance posture.
//!
//! Every event an auditor might request (§3 of `docs/COMPLIANCE.md`)
//! flows through here. The stream is the canonical record of what
//! caretaker did, when, and under what authorisation.
//!
//! ## Threat model
//!
//! The evidence stream is **the** trust anchor for every compliance
//! control in `docs/COMPLIANCE.md`. Two threats:
//!
//! 1. **Tampering** — an operator deletes or rewrites history.
//!    Mitigation: every event carries an ML-DSA-87 (FIPS 204) signature over the
//!    canonical JSON of the event (excluding the signature field
//!    itself); verification is `Signer::verify(&SignedEvidence, pk)`;
//!    the signing key id, which names the algorithm and a digest of the
//!    public key, is recorded in each event.
//!
//! 2. **Disclosure** — the stream leaks secret material. Mitigation:
//!    `EvidenceEvent` has no token / bearer / webhook-secret fields.
//!    Token redaction events are themselves structured (just the field
//!    name, never the value). The dedicated regression test
//!    `redaction_event_does_not_carry_secret` pins this contract.
//!
//! ## Hot-path contract
//!
//! `emit` is fire-and-forget on the hot path. Sinks log internal
//! failures via `tracing::error!` and never block the daemon. There
//! is no `Result` returned from `emit` because the daemon would never
//! inspect it.
//!
//! ```ignore
//! // Production wiring: install a sink at startup, then `emit` is
//! // fire-and-forget.
//! evidence::install_sink(Arc::new(StdoutJsonlSink::new()?));
//! evidence::emit(&evidence::EvidenceEvent::AuthorizerVerdict(...));
//! ```
//!
//! ## Memory & CPU
//!
//! No background threads are spawned. The global sink is a
//! `Mutex<Option<Arc<dyn EventSink>>>`; the inner Arc is reference-
//! counted. Sinks own only a `Signer` (the ML-DSA-87 key pair and its
//! key id string) and an open `File` handle. Sinks
//! are `Send + Sync` and never `Drop` for the lifetime of the process.

#![forbid(unsafe_code)]

use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{error, instrument};

/// Where evidence events land.
pub mod publication;
pub mod qa_store;
pub mod verify;

/// Reader/projection for external [forgemark](https://github.com/entireio/forgemark)
/// benchmark result documents → [`ForgeBenchResult`] events.
pub mod forgemark;

pub trait EventSink: Send + Sync {
    /// Called once per event. Sinks that fail internally log via
    /// `tracing::error!`; the daemon never blocks on sink failures.
    fn emit(&self, event: &EvidenceEvent);
}

/// A no-op sink for tests and for the daemon's default state (no
/// evidence configured). Every event is dropped silently.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl EventSink for NullSink {
    fn emit(&self, _event: &EvidenceEvent) {}
}

/// Stdout-JSONL sink. Writes one line per signed event to a writer
/// owned by the sink (a `Vec<u8>` for in-memory / tests, or a
/// `std::io::Stdout` lock for production).
pub struct StdoutJsonlSink {
    writer: Mutex<Vec<u8>>,
    sign: Signer,
}

impl StdoutJsonlSink {
    /// Construct a sink that writes to an in-memory `Vec<u8>`. Used by
    /// tests + by the `StdoutWriter` adapter in production (which
    /// drains the buffer to stdout on every emit).
    pub fn in_memory(signer: Signer) -> Self {
        Self {
            writer: Mutex::new(Vec::new()),
            sign: signer,
        }
    }

    /// Take a snapshot of the underlying buffer (for testing).
    pub fn snapshot(&self) -> Vec<u8> {
        self.writer.lock().clone()
    }
}

impl EventSink for StdoutJsonlSink {
    fn emit(&self, event: &EvidenceEvent) {
        let signed = self.sign.sign(event);
        let line = match serde_json::to_string(&signed) {
            Ok(s) => s,
            Err(e) => {
                error!(error = %e, "evidence: serialise failed; event dropped");
                return;
            }
        };
        let mut w = self.writer.lock();
        w.extend_from_slice(line.as_bytes());
        w.push(b'\n');
    }
}

/// Stdout adapter: a thin EventSink that wraps another sink and
/// echoes each line to stdout after it is written. Used in
/// production: the wrapped sink keeps the audit-log copy on disk; the
/// adapter pushes a copy to stdout for the platform log shipper.
pub struct StdoutFanOutSink {
    inner: Arc<dyn EventSink>,
}

impl StdoutFanOutSink {
    pub fn wrap(inner: Arc<dyn EventSink>) -> Self {
        Self { inner }
    }
}

impl EventSink for StdoutFanOutSink {
    fn emit(&self, event: &EvidenceEvent) {
        // Emit to the wrapped sink first (durable copy).
        self.inner.emit(event);
        // Then echo to stdout. We serialise again here, which is the
        // cost of decoupling the audit log from the platform log
        // shipper. The serialisation is ~10µs per event on a modern
        // machine and the daemon emits <10 events/sec; the cost is
        // dwarfed by the merge-engine work.
        let signed = if let Some(s) = IN_MEMORY_SIGNER.with(|c| c.borrow().clone()) {
            s.sign(event)
        } else {
            SignedEvidence::from(event.clone())
        };
        if let Ok(line) = serde_json::to_string(&signed) {
            println!("{line}");
        }
    }
}

thread_local! {
    /// Thread-local signer for the stdout fan-out. Set once at
    /// daemon startup; `None` is fine — the fan-out falls back to
    /// unsigned output in that case (and logs a warning).
    static IN_MEMORY_SIGNER: std::cell::RefCell<Option<Signer>> =
        const { std::cell::RefCell::new(None) };
}

/// Install a thread-local signer used by the stdout fan-out. This
/// lets `StdoutFanOutSink` (which doesn't own the signer) produce
/// signed lines for stdout without taking a Signer in its
/// constructor.
pub fn install_thread_local_signer(signer: Signer) {
    IN_MEMORY_SIGNER.with(|c| *c.borrow_mut() = Some(signer));
}

/// Multi-sink fan-out. Wraps multiple sinks; an event is emitted to
/// each. Errors from one sink don't block the others (the contract:
/// `emit` doesn't return a result, sinks log internally).
pub struct FanOutSink {
    sinks: Vec<Arc<dyn EventSink>>,
}

impl FanOutSink {
    pub fn new(sinks: Vec<Arc<dyn EventSink>>) -> Self {
        Self { sinks }
    }
}

impl EventSink for FanOutSink {
    fn emit(&self, event: &EvidenceEvent) {
        for sink in &self.sinks {
            sink.emit(event);
        }
    }
}

/// File-backed JSONL sink. Writes one signed event per line to a
/// file. The file is opened in append mode at construction time; if
/// the file is moved or rotated externally, the sink will continue
/// writing to its current inode (rotation handled by external tooling
/// — Phase 2: `benchmarks/rotate_evidence.sh`).
pub struct JsonlFileSink {
    writer: Mutex<std::fs::File>,
    sign: Signer,
}

impl JsonlFileSink {
    /// Open (or create) a file and wrap it as a sink.
    pub fn open(path: impl AsRef<std::path::Path>, signer: Signer) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path.as_ref())?;
        Ok(Self {
            writer: Mutex::new(file),
            sign: signer,
        })
    }
}

impl EventSink for JsonlFileSink {
    fn emit(&self, event: &EvidenceEvent) {
        let signed = self.sign.sign(event);
        let line = match serde_json::to_string(&signed) {
            Ok(s) => s,
            Err(e) => {
                error!(error = %e, "evidence: serialise failed; event dropped");
                return;
            }
        };
        use std::io::Write;
        let mut w = self.writer.lock();
        if let Err(e) = writeln!(w, "{line}") {
            error!(error = %e, "evidence: write failed; event dropped");
        }
    }
}

// ---------- signing ----------

/// The algorithm id every new evidence record carries, and the only one the verifier accepts.
/// ML-DSA-87 is FIPS 204's highest parameter set (the CNSA 2.0 profile); there is no fallback.
pub const SIGNING_ALGORITHM: &str = "ml-dsa-87";

/// The key id of an ML-DSA-87 public key: the algorithm id and a digest of the key. The digest is
/// the first eight bytes of BLAKE3 over the raw public key, hex encoded, so an anchor holding the
/// public key can recompute it and a record can never name a key it was not signed by.
pub fn key_id_for(public_key: &[u8]) -> String {
    format!(
        "{}:{}",
        SIGNING_ALGORITHM,
        hex_encode(&blake3::hash(public_key).as_bytes()[..8])
    )
}

/// The algorithm prefix of a key id (`ml-dsa-87`, `ed25519`, …), or the whole id when it has no colon.
pub fn key_id_algorithm(key_id: &str) -> &str {
    key_id.split_once(':').map(|(a, _)| a).unwrap_or(key_id)
}

/// The bytes a signature covers: the algorithm id, the signing key id and the event body as one
/// canonical JSON object. The key id is inside the signature, not merely beside it, so a record
/// cannot be renamed to another key's id and still verify under the original key.
#[derive(serde::Serialize)]
struct SignedMessage<'a> {
    algorithm: &'a str,
    signing_key_id: &'a str,
    event: &'a EvidenceEvent,
}

/// ML-DSA-87 signer. The signing key lives in process memory for the
/// lifetime of the daemon. The signing key id (the algorithm id and a
/// digest of `public_key`) is logged at startup so an operator can
/// record it in the audit-log signing-key registry.
#[derive(Clone)]
pub struct Signer {
    key_pair: std::sync::Arc<aws_lc_rs::signature::PqdsaKeyPair>,
    signing_key_id: String,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("signing_key_id", &self.signing_key_id)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Generate a fresh ML-DSA-87 keypair. Used at startup; the resulting
    /// `signing_key_id` is logged in the daemon's boot line so an
    /// operator can record it in the audit-log signing-key registry.
    pub fn generate() -> Result<Self, EvidenceError> {
        use aws_lc_rs::signature::PqdsaKeyPair;
        let key_pair = PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_87_SIGNING)
            .map_err(|_| EvidenceError::Internal("ml-dsa-87 key generation failed".to_owned()))?;
        Ok(Self::from_key_pair(key_pair))
    }

    /// Generate a fresh keypair and return the private seed with it: 32 bytes as 64 hex
    /// characters, the form [`Self::from_seed_hex`] reads. The seed is the root secret; the
    /// caller stores it (mode 0400) and this crate never logs or prints it.
    pub fn generate_with_seed() -> Result<(Self, String), EvidenceError> {
        let mut seed = [0u8; 32];
        aws_lc_rs::rand::fill(&mut seed)
            .map_err(|_| EvidenceError::Internal("ml-dsa-87 seed generation failed".to_owned()))?;
        let seed_hex = hex_encode(&seed);
        let signer = Self::from_seed_hex(&seed_hex)?;
        Ok((signer, seed_hex))
    }

    /// Construct a signer from an existing key pair. The key id is recomputed
    /// from the public key.
    fn from_key_pair(key_pair: aws_lc_rs::signature::PqdsaKeyPair) -> Self {
        use aws_lc_rs::signature::KeyPair;
        let signing_key_id = key_id_for(key_pair.public_key().as_ref());
        Self {
            key_pair: std::sync::Arc::new(key_pair),
            signing_key_id,
        }
    }

    /// A signer from a stable ML-DSA-87 seed: 32 bytes written as 64 hex characters (surrounding
    /// whitespace is ignored). The same seed always gives the same key and the same key id, which
    /// is what lets evidence signed today be checked against a key an operator has registered.
    /// The error never echoes the input.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, EvidenceError> {
        let bad = || EvidenceError::Internal("signing seed must be 64 hex characters (32 bytes)".to_owned());
        let bytes = hex_decode(seed_hex.trim())
            .filter(|b| b.len() == 32)
            .ok_or_else(bad)?;
        let key_pair =
            aws_lc_rs::signature::PqdsaKeyPair::from_seed(&aws_lc_rs::signature::ML_DSA_87_SIGNING, &bytes)
                .map_err(|_| bad())?;
        Ok(Self::from_key_pair(key_pair))
    }

    /// A signer from a seed file (see [`Self::from_seed_hex`]). The file's permissions are checked
    /// BEFORE it is read: if group or other users have any access to it (mode & 0o077, the rule ssh
    /// applies to private keys) it is refused, naming the mode, and its contents are never loaded. A
    /// signing key every process on the host can read is not a key. Unix only; elsewhere there is no
    /// mode to check and none is claimed.
    pub fn from_seed_file(path: &std::path::Path) -> Result<Self, EvidenceError> {
        let shown = path.display();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .map_err(|e| EvidenceError::Internal(format!("signing key file {shown}: {e}")))?
                .permissions()
                .mode()
                & 0o777;
            if mode & 0o077 != 0 {
                return Err(EvidenceError::Internal(format!(
                    "signing key file {shown}: mode {mode:04o} lets group or other users access it; a signing key \
                     that other processes can read is not a key (chmod 600 {shown})"
                )));
            }
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| EvidenceError::Internal(format!("signing key file {shown}: {e}")))?;
        Self::from_seed_hex(&text)
            .map_err(|e| EvidenceError::Internal(format!("signing key file {shown}: {e}")))
    }

    /// Sign an event. The signature is computed over the canonical
    /// serialised JSON of the event minus the `signature` and
    /// `signing_key_id` fields.
    pub fn sign(&self, event: &EvidenceEvent) -> SignedEvidence {
        let mut signed = SignedEvidence::from(event.clone());
        signed.signing_key_id = self.signing_key_id.clone();
        let canonical = match signed.message_for_signing() {
            Ok(c) => c,
            Err(e) => {
                error!(error = %e, "evidence: canonical serialise failed");
                signed.signature = String::new();
                return signed;
            }
        };
        let mut sig = vec![0u8; aws_lc_rs::signature::ML_DSA_87_SIGNING.signature_len()];
        match self.key_pair.sign(&canonical, &mut sig) {
            Ok(len) => {
                sig.truncate(len);
                signed.signature = hex_encode(&sig);
            }
            Err(_) => {
                error!("evidence: ml-dsa-87 signing failed");
                signed.signature = String::new();
            }
        }
        signed
    }

    /// Sign arbitrary bytes with the same ML-DSA-87 key, with no evidence envelope: the
    /// update manifest (item 785 slice 2) is a document, not an event, and it is verified by
    /// [`verify_bytes`] under the anchor's public half. The signature is the raw FIPS 204
    /// signature bytes; a caller that records it hex-encodes it.
    pub fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, EvidenceError> {
        let mut sig = vec![0u8; aws_lc_rs::signature::ML_DSA_87_SIGNING.signature_len()];
        let len = self
            .key_pair
            .sign(message, &mut sig)
            .map_err(|_| EvidenceError::Internal("ml-dsa-87 signing failed".to_owned()))?;
        sig.truncate(len);
        Ok(sig)
    }

    /// Verify a signed event against a raw ML-DSA-87 public key. Used by auditors
    /// and by `caretakerctl evidence verify`. A record whose key id names another
    /// algorithm is refused by name: an Ed25519 record never verifies as ML-DSA.
    pub fn verify(signed: &SignedEvidence, public_key: &[u8]) -> Result<(), EvidenceError> {
        let algorithm = key_id_algorithm(&signed.signing_key_id);
        if algorithm != SIGNING_ALGORITHM {
            return Err(EvidenceError::AlgorithmNotAllowed(algorithm.to_owned()));
        }
        let expected = aws_lc_rs::signature::ML_DSA_87_SIGNING.public_key_len();
        if public_key.len() != expected {
            return Err(EvidenceError::BadPublicKeyLength {
                expected,
                actual: public_key.len(),
            });
        }
        // The key id is inside the signed bytes AND checked against the key here: a record
        // renamed to another key's id is refused before its signature is trusted.
        let actual = key_id_for(public_key);
        if actual != signed.signing_key_id {
            return Err(EvidenceError::KeyIdMismatch {
                claimed: signed.signing_key_id.clone(),
                actual,
            });
        }
        let canonical = signed
            .message_for_signing()
            .map_err(|e| EvidenceError::Internal(format!("serialise: {e}")))?;
        let sig = hex_decode(&signed.signature)
            .ok_or_else(|| EvidenceError::Internal("signature hex".to_owned()))?;
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_87, public_key)
            .verify(&canonical, &sig)
            .map_err(|_| EvidenceError::SignatureMismatch)
    }

    /// Access the raw public key (2592 bytes for ML-DSA-87) for verification and anchors.
    pub fn public_key(&self) -> Vec<u8> {
        use aws_lc_rs::signature::KeyPair;
        self.key_pair.public_key().as_ref().to_vec()
    }

    /// Access the signing key id (for logging).
    pub fn signing_key_id(&self) -> &str {
        &self.signing_key_id
    }
}

/// Verify arbitrary bytes under a raw ML-DSA-87 public key: the counterpart of
/// [`Signer::sign_bytes`]. The key length is checked first (a truncated anchor is refused by
/// name, never tried), then the FIPS 204 signature. There is no algorithm downgrade: this
/// function only ever verifies ML-DSA-87.
pub fn verify_bytes(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), EvidenceError> {
    let expected = aws_lc_rs::signature::ML_DSA_87_SIGNING.public_key_len();
    if public_key.len() != expected {
        return Err(EvidenceError::BadPublicKeyLength {
            expected,
            actual: public_key.len(),
        });
    }
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_87, public_key)
        .verify(message, signature)
        .map_err(|_| EvidenceError::SignatureMismatch)
}

/// Errors raised by the evidence crate. All errors are non-fatal;
/// they signal "the sink failed to write", not "the event is invalid".
#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("signature mismatch")]
    SignatureMismatch,

    /// The record names an algorithm this verifier does not accept. There is no downgrade:
    /// an `ed25519:` record is refused by name, never checked as something else.
    #[error("algorithm `{0}` is not allowed: only ml-dsa-87 records verify")]
    AlgorithmNotAllowed(String),

    /// The public key is not the size ML-DSA-87 defines.
    #[error("ml-dsa-87 public key is {actual} bytes, expected {expected}")]
    BadPublicKeyLength { expected: usize, actual: usize },

    /// The record's key id is not the id of the public key that would verify it.
    #[error("key id {claimed} does not match the public key's id {actual}")]
    KeyIdMismatch { claimed: String, actual: String },

    #[error("internal: {0}")]
    Internal(String),
}

/// A signed event line as it appears on the wire / on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEvidence {
    /// The event itself (without `signature` or `signing_key_id`).
    #[serde(flatten)]
    pub event: EvidenceEvent,
    /// ML-DSA-87 key id that signed this event (`ml-dsa-87:<key digest>`).
    /// Operator records these in the audit-log signing-key registry.
    pub signing_key_id: String,
    /// Hex-encoded ML-DSA-87 signature over the canonical JSON of
    /// `{algorithm, signing_key_id, event}` (this field itself is not signed).
    pub signature: String,
}

impl From<EvidenceEvent> for SignedEvidence {
    fn from(event: EvidenceEvent) -> Self {
        Self {
            event: redact_event(&event),
            signing_key_id: String::new(),
            signature: String::new(),
        }
    }
}

/// The evidence sink is an emission seam: every string in an event goes
/// through the ONE redaction core before it is signed or written. The JSON
/// round trip keeps the typed event (and therefore the signature over it)
/// while scrubbing token, userinfo and Bearer shapes out of every field.
fn redact_event(event: &EvidenceEvent) -> EvidenceEvent {
    let Ok(value) = serde_json::to_value(event) else {
        error!("evidence: could not serialise an event for redaction");
        return safe_fallback();
    };
    let Ok(text) = serde_json::to_string(&value) else {
        error!("evidence: could not render an event for redaction");
        return safe_fallback();
    };
    let redacted = caretaker_redact::redact_json_text(&text);
    match serde_json::from_str(&redacted) {
        Ok(event) => event,
        Err(e) => {
            error!(error = %e, "evidence: a redacted event no longer parsed; carrying a redaction event instead");
            safe_fallback()
        }
    }
}

/// What an event becomes when it cannot be redacted and re-parsed: a record
/// that says so, carrying no payload at all. Losing one event is recoverable;
/// leaking one is not.
fn safe_fallback() -> EvidenceEvent {
    EvidenceEvent::RedactionEvent(RedactionEvent::new(
        "evidence_event",
        "unredactable",
        "caretaker-evidence::redact_event",
    ))
}

impl SignedEvidence {
    /// The bytes a signature covers: the algorithm id, the key id and the event body, so all
    /// three are inside the signature (the signature field itself is not).
    ///
    /// Public because a signer whose private key lives outside this process (the OpenBao transit
    /// backend in `caretaker-harness-policy`) must send exactly these bytes to the signing service
    /// and nothing it built itself: one canonical form, one signer, one verifier.
    pub fn message_for_signing(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&SignedMessage {
            algorithm: SIGNING_ALGORITHM,
            signing_key_id: &self.signing_key_id,
            event: &self.event,
        })
    }
}

/// The twelve evidence events defined in `docs/COMPLIANCE.md` §3. Adding
/// a new variant is a backwards-compatible change; renaming or removing
/// a variant requires an evidence-format version bump.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceEvent {
    /// §3.1: rank-0 gate result. Satisfies PCI-DSS Req 6.3 / 6.4 / 11.5,
    /// ISO 27001 A.8.9 / A.8.32, ISO 9001 8.5.1 / 8.5.6, ISO 42001 A.6.4,
    /// SOC 2 CC8.1.
    Rank0Gate(Rank0GateResult),

    /// §3.2: authorizer verdict. Satisfies PCI-DSS Req 7 / 10,
    /// ISO 27001 A.5.15 / A.8.2, ISO 9001 8.5.1, ISO 42001 A.6.2.2 / A.8.4,
    /// SOC 2 CC6.1 / CC7.4.
    AuthorizerVerdict(AuthorizerVerdictEvent),

    /// Review-comment publication requires independent Telos and caretaker
    /// authorizer decisions, both bound to the reviewed commit pair.
    ReviewPolicyDecision(ReviewPolicyDecisionEvent),

    /// Aggregate specialist-model usage; never includes prompts, source, or credentials.
    ReviewModelUsage(ReviewModelUsageEvent),

    /// §3.3: threat-intel rejection. Satisfies PCI-DSS Req 11.5,
    /// ISO 27001 A.5.7 / A.5.24, ISO 9001 9.1.1, ISO 42001 A.8.4,
    /// SOC 2 CC7.4.
    ThreatIntelRejection(ThreatIntelRejectionEvent),

    /// §3.6: webhook delivery accepted by the handler.
    WebhookDelivery(WebhookDeliveryEvent),

    /// §3.7: merge attempt. Satisfies PCI-DSS Req 10.5.1,
    /// ISO 27001 A.8.15, ISO 9001 9.1.1, ISO 42001 A.8.6, SOC 2 CC7.3.
    MergeAttempt(MergeAttemptEvent),

    /// §3.4: cargo audit result.
    CargoAuditResult(CargoAuditResult),

    /// §3.5: cargo deny result.
    CargoDenyResult(CargoDenyResult),

    /// §3.8: token-redaction event. Records that redaction happened
    /// and on which field. **Never records the value.**
    RedactionEvent(RedactionEvent),

    /// §3.9: bench result.
    BenchResult(BenchResult),

    /// §3.10: reconciliation tick.
    ReconcileTick(ReconcileTickResult),

    /// §3.11: artifact published through the conduit artifact server
    /// (Plannotator-compatible). Records who, what, where — never the
    /// artifact body (that's already content-addressed by sha256 in
    /// the kvlog blob store; the audit only needs the pointer + intent).
    ArtifactPublished(ArtifactPublishedEvent),

    /// §3.13: external forge-transport benchmark result (forgemark).
    /// One event per measured concurrency level. Records the forge's
    /// ceiling so a caretaker-side regression can be attributed to the
    /// daemon or to the forge underneath it. Never carries a
    /// credential: forgemark authenticates out of band.
    ForgeBench(ForgeBenchResult),

    /// §3.12: OpenSSF Scorecard compliance action. Records what the
    /// profile ensured on which repo (file writes + ruleset upsert +
    /// measured score) — asset digests only, never file contents.
    OssfCompliance(OssfComplianceEvent),

    /// §3.14: a request to the runner-facing git endpoint. Lease subject, repo, refs, result;
    /// never a credential.
    RunnerGit(RunnerGitEvent),

    /// §3.15: a harness-policy record (Operately T3). `caretakerctl policy sign` and `policy apply` write
    /// one, and refuse with one: it carries who, what, when, the artefact's content digest, the reviewed
    /// change's diff digest, the review basis (the forge's answer: the pull request, its merge commit, the
    /// approving login and the review id) and the two links of the digest chain. The first record a floor
    /// writes other than R-X's audit line. Never a credential: `repository` is an origin URL or `-`.
    PolicyApply(PolicyApplyEvent),

    /// Digest of a domain-separated publication decision. No personal data or credentials.
    PublicationV1 { decision_blake3: String },
}

// ---------- event payload schemas ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rank0GateResult {
    pub ts: DateTime<Utc>,
    pub commit: String,
    pub gate: String,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tests_run: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tests_passed: Option<u32>,
    pub duration_ms: u64,
    pub runner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizerVerdictEvent {
    pub ts: DateTime<Utc>,
    pub principal: String,
    pub action: String,
    pub tenant_id: String,
    pub repository_id: String,
    pub change_id: String,
    pub decision: String,
    pub reason: String,
    pub policy_digest: String,
    pub authorizer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewPolicyDecisionEvent {
    pub ts: DateTime<Utc>,
    pub review_run_id: String,
    pub tenant_id: String,
    pub repository_id: String,
    pub change_id: String,
    pub base_sha: String,
    pub head_sha: String,
    pub action: String,
    pub telos_allowed: bool,
    pub telos_reason: String,
    pub telos_policy_versions: std::collections::BTreeMap<String, String>,
    pub caretaker_allowed: bool,
    pub caretaker_reason: String,
    pub caretaker_policy_digest: String,
    pub allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewModelUsageEvent {
    pub ts: DateTime<Utc>,
    pub review_run_id: String,
    pub repository_id: String,
    pub change_id: String,
    pub head_sha: String,
    pub purpose: String,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub prompt_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub completion_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelRejectionEvent {
    pub ts: DateTime<Utc>,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub delivery_id: Option<String>,
    pub rejection: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryEvent {
    pub ts: DateTime<Utc>,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub delivery_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub peer: Option<String>,
    pub event_kind: String,
    pub outcome: String,
    pub events_emitted: u32,
    pub authorizer_decision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPublishedEvent {
    pub ts: DateTime<Utc>,
    /// Conduit artifact server's artifact ID (content-addressed by sha256).
    pub artifact_id: String,
    /// Project the artifact was published under.
    pub project_id: String,
    /// Human-readable artifact name (typically the file basename).
    pub name: String,
    /// Tags applied at publish time (empty Vec is fine).
    pub tags: Vec<String>,
    /// sha256 of the published artifact body — the same key that's now
    /// the content-addressed handle for the kvlog blob and (if in a git
    /// repo) the refs/memoryfold/checkpoints/<sha256> ref.
    pub sha256: String,
    /// Bytes of the published artifact (matches the file size).
    pub bytes: u64,
    /// Who published (caller subject / agent id / "local" for CLI).
    pub author: String,
    /// Optional — the agent session that published (if known).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeAttemptEvent {
    pub ts: DateTime<Utc>,
    pub principal: String,
    pub tenant_id: String,
    pub repository_id: String,
    pub change_id: String,
    pub candidate_sha: String,
    pub expected_head_sha: String,
    pub expected_base_sha: String,
    pub decision: String,
    pub policy_digest: String,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CargoAuditResult {
    pub ts: DateTime<Utc>,
    pub vuln_count: u32,
    pub advisory_count: u32,
    pub graph_size: u32,
    pub result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CargoDenyResult {
    pub ts: DateTime<Utc>,
    pub advisories: String,
    pub bans: String,
    pub licenses: String,
    pub sources: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub override_count: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionEvent {
    pub ts: DateTime<Utc>,
    pub field_name: String,
    pub shape: String,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchResult {
    pub ts: DateTime<Utc>,
    pub bench: String,
    pub variant: String,
    pub n: u64,
    pub ns_per_op: f64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub p50_ns: Option<f64>,
    pub sample_size: u32,
    pub measurement_time_s: f64,
}

/// §3.13: one measured concurrency level of an external forgemark run.
///
/// The counterpart to [`BenchResult`], which measures caretaker. This
/// one measures the forge transport underneath it, so a
/// webhook-throughput regression can be attributed to the right layer.
/// Produced by [`crate::forgemark::events_from_json`], which validates
/// every field and rejects a target that carries credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeBenchResult {
    pub ts: DateTime<Utc>,
    /// caretaker commit the run was taken against; the forge number is
    /// only meaningful next to the code that was running.
    pub commit: String,
    /// forgemark run id (`run_id` in the result document).
    pub run_id: String,
    /// `branch` | `repo` | `clone` | `session`.
    pub strategy: String,
    /// Bare origin of the forge, e.g. `https://github.com`. Never
    /// carries userinfo, query, or fragment — the projection rejects
    /// targets that do.
    pub target: String,
    /// Operator label for a multi-target (format-2) run, when given.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub target_label: Option<String>,
    /// Concurrent agents in this level.
    pub concurrency: u32,
    /// Repos the level spread across (`repo` strategy).
    pub repos: u32,
    /// Measured window in seconds.
    pub window_sec: f64,
    /// Successful primary ops / second — the headline number.
    pub ops_per_sec: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    /// Attempts in the window (`pushes`; the clone strategy's op count).
    pub attempts: u64,
    pub ok: u64,
    pub cas_failures: u64,
    pub errors: u64,
    /// Read side, for `clone` / `session` runs; all zero on push runs.
    pub clone_ok: u64,
    pub clone_errors: u64,
    pub clone_p50_ms: f64,
    pub clone_p95_ms: f64,
    pub clone_p99_ms: f64,
    /// Commit shape the run pushed, e.g. `"1-10 x 2048B"`.
    pub commit_files: String,
    /// The distinct normalised errors, most frequent first, capped at
    /// [`ForgeBenchResult::MAX_RECORDED_ERRORS`]. Messages carrying a
    /// credential-shaped URL are dropped, never truncated-and-kept.
    pub top_errors: Vec<ForgeBenchErrorGroup>,
}

/// Normalised error message + occurrence count, from one forgemark level.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeBenchErrorGroup {
    pub message: String,
    pub count: u64,
}

impl ForgeBenchResult {
    /// How many distinct error messages one level records.
    pub const MAX_RECORDED_ERRORS: usize = 5;

    /// Project one validated forgemark level onto an event.
    pub fn from_level(
        ts: DateTime<Utc>,
        commit: &str,
        run_id: &str,
        strategy: &str,
        target: &str,
        target_label: &str,
        level: &crate::forgemark::LevelResult,
    ) -> Self {
        let mut groups: Vec<crate::forgemark::ErrGroup> = level.error_messages.clone();
        groups.retain(|g| safe_error_message(&g.message));
        groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.message.cmp(&b.message)));
        groups.truncate(Self::MAX_RECORDED_ERRORS);

        Self {
            ts,
            commit: commit.to_owned(),
            run_id: run_id.to_owned(),
            strategy: if level.strategy.is_empty() {
                strategy.to_owned()
            } else {
                level.strategy.clone()
            },
            target: target.to_owned(),
            target_label: (!target_label.is_empty()).then(|| target_label.to_owned()),
            // `concurrency < 1` is rejected by the caller; the clamp is
            // belt-and-braces for direct construction from this crate.
            concurrency: u32::try_from(level.concurrency).unwrap_or(u32::MAX),
            repos: level.repos,
            window_sec: level.window_sec,
            ops_per_sec: level.ops_per_sec,
            p50_ms: level.p50_ms,
            p95_ms: level.p95_ms,
            p99_ms: level.p99_ms,
            max_ms: level.max_ms,
            attempts: level.pushes,
            ok: level.ok,
            cas_failures: level.cas_failures,
            errors: level.other_errors,
            clone_ok: level.clone_ok,
            clone_errors: level.clone_errors,
            clone_p50_ms: level.clone_p50_ms,
            clone_p95_ms: level.clone_p95_ms,
            clone_p99_ms: level.clone_p99_ms,
            commit_files: level.commit_files.clone(),
            top_errors: groups
                .into_iter()
                .map(|g| ForgeBenchErrorGroup {
                    message: g.message,
                    count: g.count,
                })
                .collect(),
        }
    }

    /// Wrap for the evidence sink.
    pub fn into_event(self) -> EvidenceEvent {
        EvidenceEvent::ForgeBench(self)
    }
}

/// A forged-or-tampered result document could put a credential into an
/// error string. Anything URL-shaped with userinfo is dropped outright;
/// everything else is recorded as-is, so the operator can see the shape
/// of the failure the forge returned.
fn safe_error_message(message: &str) -> bool {
    let m = message.trim();
    if m.is_empty() {
        return false;
    }
    let url_with_userinfo = m.match_indices("://").any(|(i, _)| m[i + 3..].contains('@'));
    !url_with_userinfo
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileTickResult {
    pub ts: DateTime<Utc>,
    pub repos: u32,
    pub webhook_deliveries: u32,
    pub duration_ms: u64,
}

/// §3.12: OpenSSF Scorecard compliance action. Carries **paths and
/// digests only** — never workflow contents, never tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssfComplianceEvent {
    pub ts: DateTime<Utc>,
    /// Forge provider kind (`github` / `gitlab` / `gitea`).
    pub provider: String,
    /// `owner/repo` on the provider.
    pub repository: String,
    /// Profile name applied (`ossf-full` / `ossf-core`).
    pub profile: String,
    /// Paths the profile ensured (written or already identical).
    pub files: Vec<String>,
    /// Whether the default-branch ruleset was upserted.
    pub ruleset_upserted: bool,
    /// Ruleset name as upserted, when applicable.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ruleset_name: Option<String>,
    /// Scorecard score measured at apply/report time, when the repo is
    /// public and the scorecard API answered (0-100 scale / 10).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scorecard_score: Option<f64>,
}

/// §3.14: one request to the runner-facing git endpoint (Orca item 186). Carries the lease identity,
/// the repository and run, the refs the request named and its result — **never a bearer, a lease key
/// or a forge credential**, and never forge-supplied text (`reason` is a fixed code).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerGitEvent {
    pub ts: DateTime<Utc>,
    /// Tenant resolved from the lease (`-` when the request never authenticated).
    pub tenant_id: String,
    /// Lease subject: `subject:<sub>` or `key:<id>`; `-` when unauthenticated.
    pub principal: String,
    /// Repository slug from the request path (`-` when it was not a valid identifier).
    pub repository: String,
    /// Run / work-order id from the request path (`-` when it was not a valid identifier).
    pub work_order_id: String,
    /// `info_refs_upload_pack`, `info_refs_receive_pack`, `upload_pack`, `receive_pack` or `unknown`.
    pub operation: String,
    /// Refs named by a push (sanitised, bounded); empty for fetches.
    pub refs: Vec<String>,
    /// `allowed`, `denied` or `error`.
    pub outcome: String,
    /// Stable reason code (`ok`, `no_lease`, `lease_mismatch`, `forbidden_ref`, `oversized`, …).
    pub reason: String,
    /// HTTP status returned to the runner.
    pub status: u16,
    /// Request body bytes received from the runner.
    pub bytes_in: u64,
}

/// §3.15: a harness-policy record. `outcome` is `signed` (the `sign` step wrote the record for a reviewed
/// artefact), `applied` (the `apply` step installed it) or `refused`; `reason` is a stable code (`ok`,
/// `unreviewed-change`, `uncommitted-change`, `schema-invalid`, `check-failed`, `unsigned-record`,
/// `unknown-signing-key`, `bad-signature`, `tampered-artefact`); `command` is `sign` or `apply`. The two
/// `previous_*` digests chain the records: each names the previous applied policy and the previous record
/// line, so an edited or removed line breaks the chain at its successor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyApplyEvent {
    pub ts: DateTime<Utc>,
    pub outcome: String,
    pub reason: String,
    /// The sentence a person reads: what was refused and where. `-` when there is nothing to add; the
    /// receipt carries the per-stage detail.
    pub detail: String,
    pub command: String,
    /// `service:<principal>` or `human_<handle>`: the name on the record. The signature is the proof.
    pub actor: String,
    /// The repository's origin URL, or `-` when it has none. Never a credential.
    pub repository: String,
    /// The commit the review check judged, or `-`.
    pub commit: String,
    /// What the review proof rests on: `pull-request-approval`, `none` or `unverifiable`. A `signed` or
    /// `applied` record always carries `pull-request-approval`; a `refused` one says which, and the four
    /// `pr_*` fields below carry the basis (the pull request, its merge commit, the approving review).
    pub review_basis: String,
    /// The pull request number, or `-`.
    pub pr_number: String,
    /// The commit the pull request's merge put on the base branch, or `-`.
    pub pr_merge_commit: String,
    /// The login that approved the pull request (someone other than its author), or `-`.
    pub pr_reviewer: String,
    /// The approving review's id, or `-`.
    pub pr_review_id: String,
    pub policy_path: String,
    /// `sha256:<hex>` of the artefact bytes the record is about.
    pub policy_digest: String,
    /// `sha256:<hex>` of the reviewed change's diff, or `-`.
    pub diff_digest: String,
    /// The previous applied policy's content digest, or `-` at genesis.
    pub previous_policy_digest: String,
    /// The previous record line's digest, or `-` at genesis.
    pub previous_record_digest: String,
}

// ---------- the global sink + helper API ----------

static GLOBAL_SINK: Mutex<Option<Arc<dyn EventSink>>> = Mutex::new(None);

/// Install a process-global event sink. Called once at daemon startup.
/// Pass a `NullSink` to disable evidence collection (tests do this).
pub fn install_sink(sink: Arc<dyn EventSink>) {
    *GLOBAL_SINK.lock() = Some(sink);
}

/// Uninstall the sink. Used by tests; not by production code.
#[cfg(test)]
pub fn uninstall_sink() {
    *GLOBAL_SINK.lock() = None;
}

/// Reset the global sink to a NullSink. Available in tests so the
/// integration tests don't pollute each other through the static.
pub fn reset_sink() {
    *GLOBAL_SINK.lock() = Some(Arc::new(NullSink));
}

/// Emit an event to the installed sink. No-op when no sink is
/// installed. **Never blocks** the daemon's hot path on sink failure.
#[instrument(skip(event), fields(kind = event.kind_label()))]
pub fn emit(event: &EvidenceEvent) {
    let sink = GLOBAL_SINK.lock().clone();
    match sink {
        Some(s) => s.emit(event),
        None => {
            // Drop silently. The rank-0 test suite runs without a
            // sink installed; absence of a sink is normal during unit
            // tests.
        }
    }
}

impl EvidenceEvent {
    /// Stable label for tracing / log filtering.
    pub fn kind_label(&self) -> &'static str {
        match self {
            EvidenceEvent::Rank0Gate(_) => "rank0_gate",
            EvidenceEvent::AuthorizerVerdict(_) => "authorizer_verdict",
            EvidenceEvent::ReviewPolicyDecision(_) => "review_policy_decision",
            EvidenceEvent::ReviewModelUsage(_) => "review_model_usage",
            EvidenceEvent::ThreatIntelRejection(_) => "threat_intel_rejection",
            EvidenceEvent::WebhookDelivery(_) => "webhook_delivery",
            EvidenceEvent::MergeAttempt(_) => "merge_attempt",
            EvidenceEvent::CargoAuditResult(_) => "cargo_audit",
            EvidenceEvent::CargoDenyResult(_) => "cargo_deny",
            EvidenceEvent::RedactionEvent(_) => "redaction",
            EvidenceEvent::BenchResult(_) => "bench",
            EvidenceEvent::ReconcileTick(_) => "reconcile_tick",
            EvidenceEvent::ArtifactPublished(_) => "artifact_published",
            EvidenceEvent::ForgeBench(_) => "forge_bench",
            EvidenceEvent::OssfCompliance(_) => "ossf_compliance",
            EvidenceEvent::RunnerGit(_) => "runner_git",
            EvidenceEvent::PolicyApply(_) => "policy_apply",
            EvidenceEvent::PublicationV1 { .. } => "publication_v1",
        }
    }
}

// ---------- convenience constructors ----------

impl Rank0GateResult {
    pub fn new(
        gate: impl Into<String>,
        result: impl Into<String>,
        duration_ms: u64,
        runner: impl Into<String>,
    ) -> Self {
        Self {
            ts: Utc::now(),
            commit: String::new(), // caller fills in
            gate: gate.into(),
            result: result.into(),
            tests_run: None,
            tests_passed: None,
            duration_ms,
            runner: runner.into(),
        }
    }

    pub fn with_commit(mut self, commit: impl Into<String>) -> Self {
        self.commit = commit.into();
        self
    }

    pub fn with_tests(mut self, run: u32, passed: u32) -> Self {
        self.tests_run = Some(run);
        self.tests_passed = Some(passed);
        self
    }
}

impl AuthorizerVerdictEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn allow(
        principal: impl Into<String>,
        action: impl Into<String>,
        reason: impl Into<String>,
        policy_digest: impl Into<String>,
        authorizer: impl Into<String>,
        tenant: impl Into<String>,
        repo: impl Into<String>,
        change: impl Into<String>,
    ) -> Self {
        Self {
            ts: Utc::now(),
            principal: principal.into(),
            action: action.into(),
            tenant_id: tenant.into(),
            repository_id: repo.into(),
            change_id: change.into(),
            decision: "allow".to_owned(),
            reason: reason.into(),
            policy_digest: policy_digest.into(),
            authorizer: authorizer.into(),
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn deny(
        principal: impl Into<String>,
        action: impl Into<String>,
        reason: impl Into<String>,
        policy_digest: impl Into<String>,
        authorizer: impl Into<String>,
        tenant: impl Into<String>,
        repo: impl Into<String>,
        change: impl Into<String>,
    ) -> Self {
        Self {
            ts: Utc::now(),
            principal: principal.into(),
            action: action.into(),
            tenant_id: tenant.into(),
            repository_id: repo.into(),
            change_id: change.into(),
            decision: "deny".to_owned(),
            reason: reason.into(),
            policy_digest: policy_digest.into(),
            authorizer: authorizer.into(),
        }
    }
}

impl ThreatIntelRejectionEvent {
    pub fn new(path: impl Into<String>, rejection: impl Into<String>) -> Self {
        Self {
            ts: Utc::now(),
            path: path.into(),
            delivery_id: None,
            rejection: rejection.into(),
            peer: None,
            user_agent: None,
        }
    }
    pub fn with_delivery_id(mut self, id: impl Into<String>) -> Self {
        self.delivery_id = Some(id.into());
        self
    }
    pub fn with_peer(mut self, p: impl Into<String>) -> Self {
        self.peer = Some(p.into());
        self
    }
    pub fn with_user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }
}

impl WebhookDeliveryEvent {
    pub fn new(
        path: impl Into<String>,
        event_kind: impl Into<String>,
        outcome: impl Into<String>,
        authorizer_decision: impl Into<String>,
        events_emitted: u32,
    ) -> Self {
        Self {
            ts: Utc::now(),
            path: path.into(),
            delivery_id: None,
            peer: None,
            event_kind: event_kind.into(),
            outcome: outcome.into(),
            events_emitted,
            authorizer_decision: authorizer_decision.into(),
        }
    }
    pub fn with_delivery_id(mut self, id: impl Into<String>) -> Self {
        self.delivery_id = Some(id.into());
        self
    }
    pub fn with_peer(mut self, p: impl Into<String>) -> Self {
        self.peer = Some(p.into());
        self
    }
}

impl MergeAttemptEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn allow(
        principal: impl Into<String>,
        tenant: impl Into<String>,
        repo: impl Into<String>,
        change: impl Into<String>,
        candidate: impl Into<String>,
        head: impl Into<String>,
        base: impl Into<String>,
        policy_digest: impl Into<String>,
        tier: impl Into<String>,
    ) -> Self {
        Self {
            ts: Utc::now(),
            principal: principal.into(),
            tenant_id: tenant.into(),
            repository_id: repo.into(),
            change_id: change.into(),
            candidate_sha: candidate.into(),
            expected_head_sha: head.into(),
            expected_base_sha: base.into(),
            decision: "allow".to_owned(),
            policy_digest: policy_digest.into(),
            tier: tier.into(),
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn deny(
        principal: impl Into<String>,
        tenant: impl Into<String>,
        repo: impl Into<String>,
        change: impl Into<String>,
        candidate: impl Into<String>,
        head: impl Into<String>,
        base: impl Into<String>,
        policy_digest: impl Into<String>,
        tier: impl Into<String>,
    ) -> Self {
        Self {
            ts: Utc::now(),
            principal: principal.into(),
            tenant_id: tenant.into(),
            repository_id: repo.into(),
            change_id: change.into(),
            candidate_sha: candidate.into(),
            expected_head_sha: head.into(),
            expected_base_sha: base.into(),
            decision: "deny".to_owned(),
            policy_digest: policy_digest.into(),
            tier: tier.into(),
        }
    }
}

impl CargoAuditResult {
    pub fn clean(vuln_count: u32, advisory_count: u32, graph_size: u32) -> Self {
        Self {
            ts: Utc::now(),
            vuln_count,
            advisory_count,
            graph_size,
            result: "clean".to_owned(),
        }
    }
}

impl CargoDenyResult {
    pub fn all_ok() -> Self {
        Self {
            ts: Utc::now(),
            advisories: "ok".to_owned(),
            bans: "ok".to_owned(),
            licenses: "ok".to_owned(),
            sources: "ok".to_owned(),
            override_count: None,
        }
    }
}

impl RedactionEvent {
    pub fn new(field_name: impl Into<String>, shape: impl Into<String>, actor: impl Into<String>) -> Self {
        Self {
            ts: Utc::now(),
            field_name: field_name.into(),
            shape: shape.into(),
            actor: actor.into(),
        }
    }
}

impl BenchResult {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bench: impl Into<String>,
        variant: impl Into<String>,
        n: u64,
        ns_per_op: f64,
        sample_size: u32,
        measurement_time_s: f64,
    ) -> Self {
        Self {
            ts: Utc::now(),
            bench: bench.into(),
            variant: variant.into(),
            n,
            ns_per_op,
            p50_ns: None,
            sample_size,
            measurement_time_s,
        }
    }
}

impl ReconcileTickResult {
    pub fn new(repos: u32, webhook_deliveries: u32, duration_ms: u64) -> Self {
        Self {
            ts: Utc::now(),
            repos,
            webhook_deliveries,
            duration_ms,
        }
    }
}

// ---------- helpers ----------

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn a_seed_file_that_group_or_other_can_access_is_refused_before_it_is_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed");
        // Garbage content: if the file were read the error would be about the seed, not the mode.
        std::fs::write(&path, "garbage that is not a seed").unwrap();
        for (mode, shown) in [
            (0o644, "0644"),
            (0o640, "0640"),
            (0o604, "0604"),
            (0o660, "0660"),
            (0o666, "0666"),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = Signer::from_seed_file(&path).unwrap_err().to_string();
            assert!(
                err.contains(shown) && err.contains("group or other"),
                "{shown}: {err}"
            );
            assert!(
                !err.contains("64 hex"),
                "{shown}: the file must be refused before it is read: {err}"
            );
            assert!(
                !err.contains("garbage"),
                "{shown}: the error must not echo the file: {err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_owner_only_seed_file_is_accepted_at_0400_and_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed");
        std::fs::write(&path, "00".repeat(31) + "07\n").unwrap();
        let expected = Signer::from_seed_hex(&("00".repeat(31) + "07")).unwrap();
        for mode in [0o400, 0o600] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let s = Signer::from_seed_file(&path).unwrap_or_else(|e| panic!("{mode:o}: {e}"));
            assert_eq!(s.signing_key_id(), expected.signing_key_id());
        }
        // A missing file is still an error.
        assert!(Signer::from_seed_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_seed_gives_the_same_signer_every_time_and_bad_seeds_are_refused() {
        let seed = "00".repeat(31) + "07";
        let a = Signer::from_seed_hex(&seed).unwrap();
        let b = Signer::from_seed_hex(&format!("  {seed}\n")).unwrap();
        assert_eq!(a.signing_key_id(), b.signing_key_id());
        assert_eq!(a.public_key(), b.public_key());
        let other = Signer::from_seed_hex(&("00".repeat(31) + "08")).unwrap();
        assert_ne!(a.signing_key_id(), other.signing_key_id());
        // Not the generated key either.
        assert_ne!(a.signing_key_id(), Signer::generate().unwrap().signing_key_id());
        for bad in ["", "zz", &"00".repeat(31), &"00".repeat(33)] {
            let err = Signer::from_seed_hex(bad).unwrap_err().to_string();
            assert!(err.contains("64 hex"), "{err}");
        }
    }

    use super::*;

    #[test]
    fn signer_round_trip() {
        let signer = Signer::generate().unwrap();
        let event = EvidenceEvent::Rank0Gate(Rank0GateResult::new("cargo-test", "ok", 1234, "ci"));
        let signed = signer.sign(&event);
        assert!(!signed.signature.is_empty(), "signature should be present");
        assert!(!signed.signing_key_id.is_empty(), "key id should be present");
        // Verify with the signer's public key.
        assert!(Signer::verify(&signed, &signer.public_key()).is_ok());
    }

    #[test]
    fn raw_bytes_round_trip_under_the_same_key_and_refuse_tampering() {
        let signer = Signer::from_seed_hex(&("00".repeat(31) + "07")).unwrap();
        let message = b"caretaker update manifest: version 0.6.1, artifact sha256:...";
        let signature = signer.sign_bytes(message).unwrap();
        assert!(!signature.is_empty());
        verify_bytes(&signer.public_key(), message, &signature).expect("the signer's own key verifies");

        // A byte changed after signing is refused.
        let mut tampered = message.to_vec();
        tampered[0] ^= 1;
        assert!(matches!(
            verify_bytes(&signer.public_key(), &tampered, &signature),
            Err(EvidenceError::SignatureMismatch)
        ));
        // Another key is refused.
        let other = Signer::from_seed_hex(&("00".repeat(31) + "08")).unwrap();
        assert!(matches!(
            verify_bytes(&other.public_key(), message, &signature),
            Err(EvidenceError::SignatureMismatch)
        ));
        // A signature of the wrong shape is refused, never panicking.
        assert!(verify_bytes(&signer.public_key(), message, b"short").is_err());
        // A truncated anchor is refused by name before any verification.
        assert!(matches!(
            verify_bytes(&signer.public_key()[..32], message, &signature),
            Err(EvidenceError::BadPublicKeyLength { .. })
        ));
    }

    #[test]
    fn signature_mismatch_for_tampered_event() {
        let signer = Signer::generate().unwrap();
        let event = EvidenceEvent::Rank0Gate(Rank0GateResult::new("cargo-test", "ok", 1234, "ci"));
        let mut signed = signer.sign(&event);
        // Tamper: change the result field after signing.
        if let EvidenceEvent::Rank0Gate(ref mut r) = signed.event {
            r.result = "tampered".to_owned();
        }
        assert!(Signer::verify(&signed, &signer.public_key()).is_err());
    }

    #[test]
    fn null_sink_drops_events() {
        let sink = NullSink;
        sink.emit(&EvidenceEvent::RedactionEvent(RedactionEvent::new(
            "test", "String", "test",
        )));
    }

    #[test]
    fn stdout_jsonl_sink_writes_valid_json_per_line() {
        let sink = StdoutJsonlSink::in_memory(Signer::generate().unwrap());
        sink.emit(&EvidenceEvent::Rank0Gate(Rank0GateResult::new(
            "cargo-test",
            "ok",
            42,
            "ci",
        )));
        sink.emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(
            27, 0, 145,
        )));
        let output = String::from_utf8(sink.snapshot()).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in &lines {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(v.get("kind").is_some());
            assert!(v.get("signing_key_id").is_some());
            assert!(v.get("signature").is_some());
        }
    }

    #[test]
    fn hex_round_trip() {
        let bytes = b"hello";
        let s = hex_encode(bytes);
        assert_eq!(s, "68656c6c6f");
        let back = hex_decode(&s).unwrap();
        assert_eq!(back, bytes);
    }

    #[test]
    fn jsonl_file_sink_round_trip() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let sink = JsonlFileSink::open(tmp.path(), Signer::generate().unwrap()).unwrap();
        sink.emit(&EvidenceEvent::MergeAttempt(MergeAttemptEvent::allow(
            "merge-queue-controller",
            "tenant_01",
            "repo_01",
            "chg_01",
            "1111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222",
            "3333333333333333333333333333333333333333",
            "sha256:cedar-stub-v1",
            "tier-1",
        )));
        // Read back and verify it parses.
        let contents = std::fs::read_to_string(tmp.path()).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 1);
        let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v.get("kind").unwrap(), "merge_attempt");
        assert_eq!(v.get("principal").unwrap(), "merge-queue-controller");
        assert_eq!(v.get("decision").unwrap(), "allow");
        assert_eq!(v.get("tier").unwrap(), "tier-1");
    }

    #[test]
    fn fan_out_sink_calls_all() {
        let s1 = Arc::new(StdoutJsonlSink::in_memory(Signer::generate().unwrap()));
        let s2 = Arc::new(StdoutJsonlSink::in_memory(Signer::generate().unwrap()));
        let fan = FanOutSink::new(vec![s1.clone(), s2.clone()]);
        fan.emit(&EvidenceEvent::RedactionEvent(RedactionEvent::new(
            "gitea_token",
            "Option<String>",
            "RunForgeConfig::fmt",
        )));
        assert!(!s1.snapshot().is_empty());
        assert!(!s2.snapshot().is_empty());
    }

    #[test]
    fn evidence_event_kind_labels_are_stable() {
        // Pin: changing the label string breaks every log filter in
        // production. Update with care.
        assert_eq!(
            EvidenceEvent::Rank0Gate(Rank0GateResult::new("g", "ok", 0, "ci")).kind_label(),
            "rank0_gate"
        );
        assert_eq!(
            EvidenceEvent::AuthorizerVerdict(crate::AuthorizerVerdictEvent::allow(
                "p", "a", "r", "pd", "az", "t", "r", "c"
            ))
            .kind_label(),
            "authorizer_verdict"
        );
    }

    #[test]
    fn redaction_event_does_not_carry_secret() {
        // Critical: the redaction event records ONLY the field name.
        // A regression that accidentally serialises the secret would
        // undo the entire compliance posture in one bug. Pin it.
        let event = EvidenceEvent::RedactionEvent(RedactionEvent::new(
            "gitea_token",
            "Option<String>",
            "RunForgeConfig::fmt",
        ));
        let json = serde_json::to_string(&event).unwrap();
        assert!(!json.contains("password"), "should not contain secret field");
        assert!(!json.contains("bearer"), "should not contain secret field");
        assert!(!json.contains("tok_"), "should not contain token-shaped value");
        // The field name IS recorded (that's the point).
        assert!(json.contains("gitea_token"));
    }

    #[test]
    fn the_sink_redacts_a_token_a_userinfo_url_and_a_bearer_header() {
        // The evidence record is an emission seam: the signed line must not
        // carry the synthetic shapes, and the mutation control (the raw event)
        // must, so deleting the seam turns this red.
        let token = "ghp_SYNTHETIC0000000000000000000000000000";
        let url = "https://user:SYNTHETIC-password-000@example.invalid/repo.git";
        let bearer = "Bearer SYNTHETIC-bearer-000000000000000000000000";
        let opaque = "https://a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2@github.invalid/o/r";
        let email = "jane.doe@example.com";
        let ssn = "123-45-6789";
        let event = EvidenceEvent::Rank0Gate(Rank0GateResult::new(
            "gate",
            format!("token {token} url {url} header {bearer} opaque {opaque} mail {email} ssn {ssn}"),
            0,
            "ci",
        ));
        let raw = serde_json::to_string(&event).unwrap();
        assert!(raw.contains(token));
        assert!(raw.contains(email));
        assert!(raw.contains(ssn));

        let sink = StdoutJsonlSink::in_memory(Signer::generate().unwrap());
        sink.emit(&event);
        let line = String::from_utf8(sink.snapshot()).unwrap();
        for needle in [
            token,
            "SYNTHETIC-password-000",
            "SYNTHETIC-bearer-000000000000000000000000",
            "a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2",
            email,
            ssn,
        ] {
            assert!(
                !line.contains(needle),
                "the evidence sink leaked {needle:?}: {line}"
            );
        }
        assert!(
            line.contains(caretaker_redact::PLACEHOLDER) || line.contains("[GITHUB_TOKEN]"),
            "no redaction marker: {line}"
        );
    }

    #[test]
    fn emit_with_no_sink_installed_is_noop() {
        uninstall_sink();
        // Should not panic.
        emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(0, 0, 0)));
    }

    #[test]
    fn install_sink_then_emit_reaches_sink() {
        let sink = Arc::new(StdoutJsonlSink::in_memory(Signer::generate().unwrap()));
        install_sink(sink.clone());
        emit(&EvidenceEvent::ReconcileTick(ReconcileTickResult::new(7, 3, 42)));
        uninstall_sink();
        let snapshot = sink.snapshot();
        assert!(!snapshot.is_empty(), "sink should have received the event");
        assert!(
            snapshot.starts_with(b"{\"kind\":\"reconcile_tick\""),
            "expected JSONL line starting with kind"
        );
    }

    #[test]
    fn a_policy_record_keeps_its_label_and_its_digests_through_the_signing_path() {
        // Pin: the label is what log filters and the chain verifier select on.
        let event = EvidenceEvent::PolicyApply(PolicyApplyEvent {
            ts: Utc::now(),
            outcome: "applied".to_owned(),
            reason: "ok".to_owned(),
            detail: "-".to_owned(),
            command: "apply".to_owned(),
            actor: "service:policy-evaluator".to_owned(),
            repository: "https://github.com/webfold-ai/caretaker.git".to_owned(),
            commit: "01944d7c1d2e3f405162738495061728394a5b6c".to_owned(),
            review_basis: "pull-request-approval".to_owned(),
            pr_number: "122".to_owned(),
            pr_merge_commit: "01944d7c1d2e3f405162738495061728394a5b6c".to_owned(),
            pr_reviewer: "reviewer-one".to_owned(),
            pr_review_id: "11".to_owned(),
            policy_path: "policy/harness-policy.toml".to_owned(),
            policy_digest: format!("sha256:{}", "ab".repeat(32)),
            diff_digest: format!("sha256:{}", "cd".repeat(32)),
            previous_policy_digest: "-".to_owned(),
            previous_record_digest: "-".to_owned(),
        });
        assert_eq!(event.kind_label(), "policy_apply");
        // The emission seam redacts every string before signing; a content digest is not a credential shape
        // and must arrive byte-for-byte, or the chain verifier would refuse every record.
        let signer = Signer::generate().unwrap();
        let signed = signer.sign(&event);
        assert!(Signer::verify(&signed, &signer.public_key()).is_ok());
        let EvidenceEvent::PolicyApply(back) = &signed.event else {
            panic!("wrong variant")
        };
        assert_eq!(back.policy_digest, format!("sha256:{}", "ab".repeat(32)));
        assert_eq!(back.commit, "01944d7c1d2e3f405162738495061728394a5b6c");
        assert_eq!(back.actor, "service:policy-evaluator");
        let line = serde_json::to_string(&signed).unwrap();
        assert!(line.starts_with("{\"kind\":\"policy_apply\""), "{line}");
    }
}
