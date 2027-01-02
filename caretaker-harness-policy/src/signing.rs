//! The signing seam: one trait, two backends.
//!
//! A policy record is signed by [`RecordSigner::sign`], and the only two implementations are:
//!
//! * [`caretaker_evidence::Signer`] - the ML-DSA-87 key pair in process memory, from a seed file. It is
//!   the air-gapped and test route, and it is what every existing record was signed with.
//! * [`crate::openbao::OpenBaoTransit`] - the key lives in OpenBao's transit engine and this process
//!   holds only a token. The production route: no host an agent can read holds the private key.
//!
//! Both produce a [`SignedEvidence`] whose `signing_key_id` is [`caretaker_evidence::key_id_for`] of
//! the public key, and whose signature is hex over [`SignedEvidence::message_for_signing`]. The
//! verifier never learns which backend signed. A backend that cannot sign returns [`SignError`]:
//! there is no empty-signature success and no fallback from one backend to the other.

use caretaker_evidence::{EvidenceEvent, SignedEvidence, Signer};

use crate::openbao::OpenBaoError;

/// Why a signing backend could not produce a signature. The variant is the class a receipt names;
/// no variant carries a token, and only the OpenBao error carries an address (in its log, not in the
/// receipt's reason).
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("OpenBao transit could not sign: {0}")]
    OpenBao(#[from] OpenBaoError),

    #[error("the event could not be canonicalised for signing: {0}")]
    Canonical(#[from] serde_json::Error),

    #[error("the signing backend produced no signature")]
    Empty,
}

impl SignError {
    /// The stable class a `refused` receipt names: no token, no URL, no key material.
    pub fn class(&self) -> String {
        match self {
            SignError::OpenBao(OpenBaoError::NoToken) => "openbao-no-token".to_owned(),
            SignError::OpenBao(OpenBaoError::TokenFile { .. }) => "openbao-token-file".to_owned(),
            SignError::OpenBao(OpenBaoError::Http { status, .. }) => {
                format!("openbao-http-{status}")
            }
            SignError::OpenBao(OpenBaoError::Transport { .. }) => "openbao-transport".to_owned(),
            SignError::OpenBao(OpenBaoError::Malformed { .. }) => "openbao-malformed".to_owned(),
            SignError::OpenBao(OpenBaoError::KeyType { .. }) => "openbao-key-type".to_owned(),
            SignError::OpenBao(OpenBaoError::PublicKeyLength { .. }) => {
                "openbao-public-key-length".to_owned()
            }
            SignError::OpenBao(OpenBaoError::InvalidSpec(_)) => "openbao-invalid-spec".to_owned(),
            SignError::OpenBao(OpenBaoError::NoAddress) => "openbao-no-address".to_owned(),
            SignError::Canonical(_) => "canonical".to_owned(),
            SignError::Empty => "empty-signature".to_owned(),
        }
    }
}

/// What the policy engine needs from a signing backend.
pub trait RecordSigner {
    /// Sign an event, returning the envelope the evidence stream carries, or the typed reason it
    /// could not be signed. Never an envelope with an empty signature.
    fn sign(&self, event: &EvidenceEvent) -> Result<SignedEvidence, SignError>;

    /// The key id the record names (`ml-dsa-87:<digest of the public key>`).
    fn signing_key_id(&self) -> &str;

    /// The raw ML-DSA-87 public key, for an anchor or a verifier in a test.
    fn public_key(&self) -> Vec<u8>;
}

impl RecordSigner for Signer {
    fn sign(&self, event: &EvidenceEvent) -> Result<SignedEvidence, SignError> {
        let signed = Signer::sign(self, event);
        if signed.signature.is_empty() {
            return Err(SignError::Empty);
        }
        Ok(signed)
    }

    fn signing_key_id(&self) -> &str {
        Signer::signing_key_id(self)
    }

    fn public_key(&self) -> Vec<u8> {
        Signer::public_key(self)
    }
}

/// Implemented by the trusted transaction boundary. Recheck the authenticated
/// workspace role, active binding, DID authentication proof and exact Telos
/// human call in one transaction. Consume the challenge before returning.
/// A request body or a managed runner observation is never a source of approval.
pub trait PublicationApprovals {
    fn redeem(
        &self,
        decision: &caretaker_evidence::publication::Decision,
    ) -> Result<caretaker_evidence::publication::Authority, &'static str>;
}

/// Use a distinct transit mount/key ACL from audit logging. A denied transaction
/// never reaches Transit. A failed signature requires a fresh approval.
pub fn sign_publication(
    signer: &dyn RecordSigner,
    approvals: &dyn PublicationApprovals,
    decision: &caretaker_evidence::publication::Decision,
    now: u64,
) -> Result<SignedEvidence, &'static str> {
    let authority = approvals.redeem(decision)?;
    let event = decision.event(&authority, now)?;
    if signer.signing_key_id() != authority.key_id {
        return Err("wrong_transit_key");
    }
    let proof = signer.sign(&event).map_err(|_| "publication_signing_failed")?;
    decision.verify(&authority, now, &signer.public_key(), &proof)?;
    Ok(proof)
}
