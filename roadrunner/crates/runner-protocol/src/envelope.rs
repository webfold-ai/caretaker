//! HMAC-signed envelopes for anything crossing the runner ↔ control-plane boundary — a lease
//! offer, a job result report. Deliberately minimal (one MAC, one payload, no key rotation/nonce
//! machinery) per the "keep the control plane clean" brief; `saga-envelope` in the `saga`
//! workspace solves the same shaped problem for infra-deploy jobs with a richer feature set
//! (decision ids, obligations) this workspace's jobs don't need — this is not a port of it, just
//! the same minimal HMAC pattern applied here independently.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEnvelope<T> {
    pub payload: T,
    /// Hex-encoded HMAC-SHA256 over the canonical JSON encoding of `payload`.
    pub signature: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("failed to serialize payload for signing: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("signature does not match payload")]
    SignatureMismatch,
    #[error("signing key must not be empty")]
    EmptyKey,
}

fn mac_for(payload_bytes: &[u8], key: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    if key.is_empty() {
        return Err(EnvelopeError::EmptyKey);
    }
    // HMAC accepts any key length (it hashes long keys down internally), so this cannot fail
    // for a non-empty key.
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any non-empty key length");
    mac.update(payload_bytes);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Sign `payload` with `key`, producing a [`SignedEnvelope`] ready to serialize onto the wire.
pub fn sign<T: Serialize>(payload: T, key: &[u8]) -> Result<SignedEnvelope<T>, EnvelopeError> {
    let bytes = serde_json::to_vec(&payload)?;
    let mac = mac_for(&bytes, key)?;
    Ok(SignedEnvelope {
        payload,
        signature: hex::encode(mac),
    })
}

/// Verify `envelope.signature` against `envelope.payload` re-serialized and re-MACed with `key`.
/// Constant-time comparison (`subtle`) — a timing side-channel on envelope verification would let
/// an attacker forge a valid signature byte-by-byte.
pub fn verify<T: Serialize>(envelope: &SignedEnvelope<T>, key: &[u8]) -> Result<(), EnvelopeError> {
    let bytes = serde_json::to_vec(&envelope.payload)?;
    let expected = mac_for(&bytes, key)?;
    let given = hex::decode(&envelope.signature).map_err(|_| EnvelopeError::SignatureMismatch)?;
    if expected.len() != given.len() || expected.ct_eq(&given).unwrap_u8() != 1 {
        return Err(EnvelopeError::SignatureMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Payload {
        job_id: String,
        attempt: u32,
    }

    const KEY: &[u8] = b"test-signing-key";

    #[test]
    fn a_correctly_signed_envelope_verifies() {
        let envelope = sign(
            Payload {
                job_id: "j1".to_string(),
                attempt: 1,
            },
            KEY,
        )
        .expect("signing must succeed");
        verify(&envelope, KEY).expect("verification must succeed");
    }

    #[test]
    fn a_tampered_payload_fails_verification() {
        let mut envelope = sign(
            Payload {
                job_id: "j1".to_string(),
                attempt: 1,
            },
            KEY,
        )
        .expect("signing must succeed");
        envelope.payload.attempt = 2;
        let err = verify(&envelope, KEY).expect_err("tampered payload must fail verification");
        assert!(matches!(err, EnvelopeError::SignatureMismatch));
    }

    #[test]
    fn the_wrong_key_fails_verification() {
        let envelope = sign(
            Payload {
                job_id: "j1".to_string(),
                attempt: 1,
            },
            KEY,
        )
        .expect("signing must succeed");
        let err =
            verify(&envelope, b"a-completely-different-key").expect_err("wrong key must fail");
        assert!(matches!(err, EnvelopeError::SignatureMismatch));
    }

    #[test]
    fn an_empty_key_is_rejected_outright() {
        let err = sign(
            Payload {
                job_id: "j1".to_string(),
                attempt: 1,
            },
            b"",
        )
        .expect_err("empty key must be rejected");
        assert!(matches!(err, EnvelopeError::EmptyKey));
    }

    #[test]
    fn a_garbled_signature_hex_fails_verification_not_a_panic() {
        let mut envelope = sign(
            Payload {
                job_id: "j1".to_string(),
                attempt: 1,
            },
            KEY,
        )
        .expect("signing must succeed");
        envelope.signature = "not-valid-hex!!".to_string();
        let err = verify(&envelope, KEY).expect_err("garbled hex must fail cleanly");
        assert!(matches!(err, EnvelopeError::SignatureMismatch));
    }
}
