//! The typed ids of an evidence line are not secrets.
//!
//! A `chg_` or `polrec_` id is a 26-character Crockford base32 ULID behind a typed prefix
//! (`caretaker-domain::identifier`). Until the shared core's `is_ulid` knew the typed prefixes (telos,
//! the `is_ulid` fix), its entropy rule read such an id as a secret and replaced it in every signed
//! evidence line, this repository's own policy receipts included. Zero of the typed ids in an
//! evidence line may change. A credential word in front of the same ULID is not a typed id, and must
//! still go: the prefix is an allowlist, not a character class.

use caretaker_redact::{redact_json_text, redact_text, PLACEHOLDER};
use ulid::Ulid;

/// Every prefix `caretaker-domain::identifier` declares (its `typed_id!` rows); keep the two in step.
const PREFIXES: [&str; 16] = [
    "chg_", "plan_", "evt_", "evi_", "art_", "tenant_", "repo_", "camp_", "patch_", "review_", "finding_",
    "bsl_", "snap_", "qarun_", "qafind_", "polrec_",
];

/// A valid ULID from a fixed timestamp and a fixed 80-bit payload: deterministic, no clock, no RNG.
fn ulid(ms: u64, payload: u128) -> String {
    Ulid::from_parts(ms, payload).to_string()
}

fn change_and_receipt() -> (String, String) {
    let change = ulid(1_760_000_000_000, 0xde5f_2a3b_17c4_8d0e_6f5a);
    let receipt = ulid(1_760_000_000_001, 0x91c7_4e0b_f6d3_58a2_b7e9);
    (format!("chg_{change}"), format!("polrec_{receipt}"))
}

#[test]
fn a_change_id_and_a_policy_receipt_id_survive_an_evidence_line_unchanged() {
    let (change, receipt) = change_and_receipt();
    assert_eq!(change.len(), "chg_".len() + 26, "{change}");
    assert_eq!(receipt.len(), "polrec_".len() + 26, "{receipt}");
    let line = serde_json::json!({
        "kind": "policy_apply",
        "outcome": "applied",
        "reason": "ok",
        "change": change,
        "receipt_id": receipt,
    })
    .to_string();
    assert_eq!(redact_text(&line), line);
    assert_eq!(redact_json_text(&line), line);
}

#[test]
fn every_typed_id_of_the_domain_survives_alone_whatever_its_payload() {
    // Two payloads per prefix: one that reads as ordered bytes (low entropy) and one that reads as
    // random (high). Neither is a secret; neither may be replaced.
    let mut changed = Vec::new();
    for prefix in PREFIXES {
        for (ms, payload) in [
            (1_760_000_000_000_u64, 0x0000_0102_0304_0506_0708_090a_0b0c_u128),
            (1_760_000_000_001, 0xde5f_2a3b_17c4_8d0e_6f5a),
        ] {
            let id = format!("{prefix}{}", ulid(ms, payload));
            let out = redact_text(&id);
            if out != id {
                changed.push(prefix);
            }
        }
    }
    assert!(
        changed.is_empty(),
        "{} of {} typed ids changed, prefixes: {changed:?}",
        changed.len(),
        PREFIXES.len() * 2
    );
}

#[test]
fn a_commit_token_over_the_same_ulid_is_still_redacted() {
    // Mutation control: the typed id is kept by its prefix, so a credential word in front of the
    // same ULID must not be kept. `token_<typed id>` is the shape of a commit token.
    let (change, _) = change_and_receipt();
    let bare = &change["chg_".len()..];
    assert_eq!(bare.len(), 26);

    let input = format!("token_chg_{bare}");
    let out = redact_text(&input);
    assert!(!out.contains(bare), "{input} -> {out}");
    assert!(out.contains(PLACEHOLDER), "{input} -> {out}");

    let line =
        serde_json::json!({"kind": "policy_apply", "detail": format!("token_chg_{bare} was presented")})
            .to_string();
    let out = redact_json_text(&line);
    assert!(!out.contains(bare), "the token survived an evidence line");
    assert!(out.contains(PLACEHOLDER), "nothing replaced it: {out}");
}
