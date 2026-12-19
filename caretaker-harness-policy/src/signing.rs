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
//! verifier never learns which backend signed.

use caretaker_evidence::{EvidenceEvent, SignedEvidence, Signer};

/// What the policy engine needs from a signing backend.
pub trait RecordSigner {
    /// Sign an event, returning the envelope the evidence stream carries.
    fn sign(&self, event: &EvidenceEvent) -> SignedEvidence;

    /// The key id the record names (`ml-dsa-87:<digest of the public key>`).
    fn signing_key_id(&self) -> &str;

    /// The raw ML-DSA-87 public key, for an anchor or a verifier in a test.
    fn public_key(&self) -> Vec<u8>;
}

impl RecordSigner for Signer {
    fn sign(&self, event: &EvidenceEvent) -> SignedEvidence {
        Signer::sign(self, event)
    }

    fn signing_key_id(&self) -> &str {
        Signer::signing_key_id(self)
    }

    fn public_key(&self) -> Vec<u8> {
        Signer::public_key(self)
    }
}
