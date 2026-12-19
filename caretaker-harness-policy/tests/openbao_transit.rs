//! OpenBao transit signing, against a real `bao server -dev`: the production route for the policy
//! signing key.
//!
//! The tests run when `OPENBAO_ADDR` and `OPENBAO_TOKEN` name a dev server (the box runs
//! `docker run ... openbao/openbao:2.7.3 server -dev`); without them each test prints why it did not
//! run and returns. That is a skip with a reason, never a green test that checked nothing: the
//! positive path and every control below are real requests when the server is there.
//!
//! What they prove: the record OpenBao signs verifies under the existing `Verifier`; a tampered
//! message is refused; a record signed by one transit key is refused by name under another
//! (`key-id-mismatch`); an Ed25519 record is refused by name; a `mldsa-65` key is refused by name at
//! connect; a token-less call fails closed (no seed fallback); the private key is not exportable and
//! appears in no captured log line.

#[path = "common/fixture.rs"]
mod fixture;

use std::io::Write;
use std::sync::{Arc, Mutex};

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::{PolicyActor, ReceiptOutcome};
use caretaker_evidence::verify::{PublicKey, Verifier};
use caretaker_evidence::EvidenceEvent;
use caretaker_harness_policy::openbao::{self, OpenBaoTransit, TransitEndpoint};
use caretaker_harness_policy::record::{self, ChainHeads, RecordSpec};
use caretaker_harness_policy::verify::{self, RecordVerdict};
use caretaker_harness_policy::RecordSigner;
use fixture::Fixture;
use serde_json::json;

/// The dev server's address and token, or `None` with a printed reason.
fn dev(test: &str) -> Option<(String, String)> {
    let address = std::env::var(openbao::ADDR_ENV).ok().filter(|a| !a.is_empty());
    let token = std::env::var(openbao::TOKEN_ENV).ok().filter(|t| !t.is_empty());
    match (address, token) {
        (Some(address), Some(token)) => {
            ensure_transit(&address, &token);
            Some((address, token))
        }
        _ => {
            eprintln!(
                "openbao_transit::{test}: skipped - set {} and {} to a `bao server -dev` (needs the OpenBao container)",
                openbao::ADDR_ENV,
                openbao::TOKEN_ENV
            );
            None
        }
    }
}

/// A fresh `bao server -dev` has no transit engine: mount it (a second mount is the same answer).
fn ensure_transit(address: &str, token: &str) {
    let response = reqwest::blocking::Client::new()
        .post(format!("{address}/v1/sys/mounts/transit"))
        .header("X-Vault-Token", token)
        .json(&json!({ "type": "transit" }))
        .send()
        .unwrap();
    if !response.status().is_success() {
        let body = response.text().unwrap_or_default();
        assert!(body.contains("already in use"), "mounting transit failed: {body}");
    }
}

fn endpoint(address: &str, key: &str) -> TransitEndpoint {
    TransitEndpoint::parse(&format!("transit:{address}/v1/transit/keys/{key}"), None).unwrap()
}

fn unique(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

fn sample_event() -> EvidenceEvent {
    let digest = Digest::sha256_hex(&"ab".repeat(32));
    let actor: PolicyActor = "service:policy-evaluator".parse().unwrap();
    let heads = ChainHeads::default();
    record::build_event(&RecordSpec {
        command: "sign",
        outcome: "signed",
        reason: "ok",
        detail: "the reviewed artefact is signed into the evidence stream",
        actor: &actor,
        repository: "https://example.invalid/o/r.git",
        proof: None,
        policy_path: "policy/harness-policy.toml",
        policy_digest: &digest,
        diff_digest: None,
        heads: &heads,
    })
}

fn verifier_for(key_id: &str, public_key: &[u8]) -> Verifier {
    Verifier::new(vec![PublicKey {
        key_id: key_id.to_owned(),
        raw: public_key.to_vec(),
    }])
}

/// A transit key of another type, created through the API directly (the client only makes mldsa-87).
fn create_other_key(address: &str, token: &str, key: &str, key_type: &str) {
    let url = format!("{address}/v1/transit/keys/{key}");
    let response = reqwest::blocking::Client::new()
        .post(url)
        .header("X-Vault-Token", token)
        .json(&json!({ "type": key_type }))
        .send()
        .unwrap();
    assert!(response.status().is_success(), "{key_type}: {response:?}");
}

/// Captures every tracing line the code under test writes, so the test can grep it.
#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap_or_default()
    }
}

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn a_record_signed_through_transit_verifies_with_the_existing_verifier() {
    let Some((address, token)) = dev("a_record_signed_through_transit_verifies") else {
        return;
    };
    let endpoint = endpoint(&address, &unique("positive"));
    let created = openbao::create_transit_key(&endpoint, token.clone()).unwrap();
    let signer = OpenBaoTransit::connect(endpoint, token).unwrap();
    assert_eq!(signer.signing_key_id(), created.signing_key_id);

    let (signed, line) = record::sign_line(&signer, &sample_event()).unwrap();
    assert_eq!(signed.signing_key_id, signer.signing_key_id());
    assert!(!signed.signature.is_empty());
    let trusted = verifier_for(signer.signing_key_id(), &signer.public_key());
    let report = trusted.verify_stream(std::io::Cursor::new(format!("{line}\n").as_bytes()));
    assert!(report.is_clean(), "{report}");
    assert_eq!(report.lines_verified, 1);
}

#[test]
fn a_tampered_message_is_refused() {
    let Some((address, token)) = dev("a_tampered_message_is_refused") else {
        return;
    };
    let endpoint = endpoint(&address, &unique("tamper"));
    openbao::create_transit_key(&endpoint, token.clone()).unwrap();
    let signer = OpenBaoTransit::connect(endpoint, token).unwrap();
    let (mut signed, _) = record::sign_line(&signer, &sample_event()).unwrap();
    let EvidenceEvent::PolicyApply(payload) = &mut signed.event else {
        panic!("the sample is a policy record")
    };
    payload.detail.push_str(" (edited after signing)");

    let trusted = verifier_for(signer.signing_key_id(), &signer.public_key());
    let verdict = verify::verify_record(&signed, &trusted, 1);
    assert!(matches!(verdict, RecordVerdict::BadSignature { .. }), "{verdict}");
}

#[test]
fn a_record_signed_by_another_key_is_refused_by_name() {
    let Some((address, token)) = dev("a_record_signed_by_another_key_is_refused_by_name") else {
        return;
    };
    let endpoint_a = endpoint(&address, &unique("key-a"));
    let endpoint_b = endpoint(&address, &unique("key-b"));
    let created_a = openbao::create_transit_key(&endpoint_a, token.clone()).unwrap();
    openbao::create_transit_key(&endpoint_b, token.clone()).unwrap();
    let signer_b = OpenBaoTransit::connect(endpoint_b, token).unwrap();
    let (signed, _) = record::sign_line(&signer_b, &sample_event()).unwrap();

    // An anchor labelled as B's key id but holding A's public key: the record claims B and the
    // key under that name is A, which is the mismatch the verifier refuses by name.
    let mislabelled = verifier_for(signer_b.signing_key_id(), &created_a.public_key);
    let verdict = verify::verify_record(&signed, &mislabelled, 1);
    assert!(
        matches!(verdict, RecordVerdict::KeyIdMismatch { .. }),
        "{verdict}"
    );
    assert!(verdict.to_string().contains("KEY ID MISMATCH"), "{verdict}");
}

#[test]
fn an_ed25519_record_is_refused_by_name() {
    let Some((address, token)) = dev("an_ed25519_record_is_refused_by_name") else {
        return;
    };
    let endpoint = endpoint(&address, &unique("ed25519"));
    openbao::create_transit_key(&endpoint, token.clone()).unwrap();
    let signer = OpenBaoTransit::connect(endpoint, token).unwrap();
    let (mut signed, _) = record::sign_line(&signer, &sample_event()).unwrap();
    signed.signing_key_id = format!("ed25519:{}", "00".repeat(8));

    let trusted = verifier_for(signer.signing_key_id(), &signer.public_key());
    let verdict = verify::verify_record(&signed, &trusted, 1);
    assert!(
        matches!(verdict, RecordVerdict::AlgorithmNotAllowed { ref algorithm } if algorithm == "ed25519"),
        "{verdict}"
    );
}

#[test]
fn a_wrong_key_type_is_refused_by_name_at_connect() {
    let Some((address, token)) = dev("a_wrong_key_type_is_refused_by_name_at_connect") else {
        return;
    };
    let key = unique("mldsa-65");
    create_other_key(&address, &token, &key, "mldsa-65");
    let error = match OpenBaoTransit::connect(endpoint(&address, &key), token) {
        Ok(_) => panic!("an mldsa-65 key must not become the ml-dsa-87 policy signer"),
        Err(error) => error,
    };
    let text = error.to_string();
    assert!(text.contains("mldsa-65"), "{text}");
    assert!(text.contains("refusing it by name"), "{text}");
}

#[test]
fn a_token_less_call_fails_closed_and_never_falls_back_to_a_seed() {
    let Some((address, _token)) = dev("a_token_less_call_fails_closed") else {
        return;
    };
    let endpoint = endpoint(&address, &unique("no-token"));
    let error = match OpenBaoTransit::connect(endpoint, String::new()) {
        Ok(_) => panic!("no token, no signer"),
        Err(error) => error,
    };
    let text = error.to_string();
    assert!(matches!(error, openbao::OpenBaoError::NoToken), "{text}");
    assert!(text.contains(openbao::TOKEN_FILE_ENV), "{text}");
}

#[test]
fn the_private_key_is_not_exportable_and_appears_in_no_log_line() {
    let Some((address, token)) = dev("the_private_key_is_not_exportable") else {
        return;
    };
    let key = unique("no-leak");
    let endpoint = endpoint(&address, &key);
    let created = openbao::create_transit_key(&endpoint, token.clone()).unwrap();

    // The private half cannot leave OpenBao through this token, by construction.
    let url = format!("{address}/v1/transit/export/signing-key/{key}");
    let response = reqwest::blocking::Client::new()
        .get(url)
        .header("X-Vault-Token", &token)
        .send()
        .unwrap();
    assert!(
        !response.status().is_success(),
        "exportable=false must refuse the private key export: {:?}",
        response.status()
    );

    let capture = Capture(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let signer = OpenBaoTransit::connect(endpoint, token).unwrap();
    let debug = format!("{signer:?}");
    tracing::subscriber::with_default(subscriber, || {
        let _ = record::sign_line(&signer, &sample_event()).unwrap();
    });

    let logs = capture.text();
    for haystack in [&logs, &debug] {
        assert!(
            !haystack.contains("PRIVATE KEY"),
            "no private key label: {haystack}"
        );
        assert!(!haystack.contains("BEGIN"), "no PEM block: {haystack}");
    }
    assert!(debug.contains(&created.signing_key_id), "{debug}");
}

#[test]
fn the_engine_signs_and_applies_a_policy_record_through_transit() {
    let Some((address, token)) = dev("the_engine_signs_and_applies_through_transit") else {
        return;
    };
    let mut fx = Fixture::new();
    fx.pr_merge(1);
    let endpoint = endpoint(&address, &unique("engine"));
    let created = openbao::create_transit_key(&endpoint, token.clone()).unwrap();
    let signer = OpenBaoTransit::connect(endpoint, token).unwrap();
    let trusted = verifier_for(&created.signing_key_id, &created.public_key);

    let signed = caretaker_harness_policy::sign(&fx.paths, &fx.actor, &signer, &fx.forge_head()).unwrap();
    assert_eq!(signed.outcome, ReceiptOutcome::Signed, "{signed:?}");
    assert_eq!(signed.signing_key_id.as_deref(), Some(signer.signing_key_id()));

    let applied =
        caretaker_harness_policy::apply(&fx.paths, &fx.actor, &signer, &trusted, &fx.forge_head()).unwrap();
    assert_eq!(applied.outcome, ReceiptOutcome::Applied, "{applied:?}");

    // The whole stream verifies under the transit key alone: the seed signer is not in the chain.
    let stream = std::fs::read(fx.evidence_file()).unwrap();
    let report = trusted.verify_stream(std::io::Cursor::new(stream));
    assert!(report.is_clean(), "{report}");
}

/// A signed record with an empty signature is what a failed transit call must leave: prove the
/// verifier refuses it (the fail-closed shape), without needing a server.
#[test]
fn an_unsigned_envelope_is_refused() {
    let signer = caretaker_evidence::Signer::from_seed_hex(&format!("{}07", "11".repeat(31))).unwrap();
    let (mut signed, _) = record::sign_line(&signer, &sample_event()).unwrap();
    signed.signature.clear();
    let trusted = verifier_for(signer.signing_key_id(), &signer.public_key());
    let verdict = verify::verify_record(&signed, &trusted, 1);
    assert!(matches!(verdict, RecordVerdict::Unsigned { .. }), "{verdict}");
}
