//! The ULID controls: caretaker's own identifiers are not secrets.
//!
//! The item 635 finding (measured by the T3 lane on caretaker's policy apply path, 17 Dec):
//! a prefixed ULID did not survive the redaction seam - `chg_` ids in signed evidence
//! lines came out as the marker, and a signed line whose id is replaced is a corrupted
//! receipt. Caretaker mints its identifiers with `typed_id!`
//! (`caretaker-domain/src/identifier.rs`): `format!("{prefix}{ulid}")` over
//! `::ulid::Ulid::new()`, so every id is `<resource>_` then 26 Crockford base32
//! characters - a 48-bit millisecond timestamp, then 80 random bits. The entropy layer
//! read the whole word as a token and replaced it whenever it cleared 4.5 bits/byte.
//! Measured on the core at main before this rule: **416 of the 3200** prefixed ids
//! below (13 per cent; `polrec_` and `qafind_` at 35 per cent), **6615 of 32000** minted
//! live with the real clock and randomness, 0 of the 200 bare ones.
//!
//! # The fixture is caretaker's own output
//!
//! `fixtures/caretaker-ulids.txt` is 200 ULIDs printed by the `ulid` crate at 1.2.1, the
//! version caretaker's `Cargo.lock` resolves for `ulid = "1"`:
//! `Ulid::from_parts(1_577_836_800_000 + i * 948_000_000, SHA-256("item635/<i>")[..10])`,
//! timestamps spread over 2020-01-01..2025-12-22 and upper case as the crate prints them.
//! The generator below reproduces every line from those arguments, so the reproduction
//! is checked against the crate's output and not assumed. The test then reads each id
//! under every prefix caretaker mints.
//!
//! # What stays redacted
//!
//! The allowlist, not the character class, is what separates an id from a key: a
//! credential word before a ULID suffix, an id in a credential context, an unknown
//! prefix, and a timestamp outside the window are all still replaced.
//!
//! Every id here is synthetic; no credential is involved.

use std::time::{SystemTime, UNIX_EPOCH};

use conduit_redact::{redact, redact_output, redact_output_auto, redact_output_json, PLACEHOLDER};
use sha2::{Digest, Sha256};

/// The Crockford base32 alphabet (`ulid` 1.2.1 `src/base32.rs` `ALPHABET`).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// caretaker's resource prefixes, verbatim from the `typed_id!` invocations in
/// `caretaker-domain/src/identifier.rs`: lines 72-86 at main `01944d7e`, plus
/// `PolicyReceiptId` (line 87) on the policy-artefact branch that carries the signed
/// apply path (`5b7033a9`, caretaker PR 122).
const CARETAKER_PREFIXES: [&str; 16] = [
    "chg_", "plan_", "evt_", "evi_", "art_", "tenant_", "repo_", "camp_", "patch_", "review_",
    "finding_", "bsl_", "snap_", "qarun_", "qafind_", "polrec_",
];

/// The fixture's first timestamp: 2020-01-01T00:00:00Z in milliseconds.
const FIRST_MS: u64 = 1_577_836_800_000;
/// 200 steps of about 11 days: the last id is minted on 2025-12-22.
const STEP_MS: u64 = 948_000_000;

/// The entropy layer's threshold, restated for the samples that must clear it.
const ENTROPY_THRESHOLD: f64 = 4.5;

/// Encode a 128-bit value the way `ulid` 1.2.1 `base32::encode_to_array` does: 26
/// Crockford base32 characters, most significant first.
fn encode_ulid(mut value: u128) -> String {
    let mut out = [b'0'; 26];
    for slot in out.iter_mut().rev() {
        *slot = ALPHABET[(value & 0x1f) as usize];
        value >>= 5;
    }
    String::from_utf8(out.to_vec()).expect("base32 is ASCII")
}

/// `Ulid::from_parts(ms, random)`: the 48-bit timestamp above the 80 random bits.
fn ulid(ms: u64, random: u128) -> String {
    encode_ulid((u128::from(ms) << 80) | (random & ((1u128 << 80) - 1)))
}

/// The fixture's generator, argument for argument.
fn fixture_ulid(i: usize) -> String {
    let digest = Sha256::digest(format!("item635/{i}").as_bytes());
    // The 80 random bits sit in the value's low bytes; the top 48 stay zero.
    let mut bytes = [0u8; 16];
    bytes[6..].copy_from_slice(&digest[..10]);
    ulid(FIRST_MS + i as u64 * STEP_MS, u128::from_be_bytes(bytes))
}

fn fixture() -> Vec<&'static str> {
    let raw = include_str!("fixtures/caretaker-ulids.txt");
    let ids: Vec<&str> = raw
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(ids.len(), 200, "the fixture is 200 ULIDs");
    ids
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Shannon entropy in bits per byte, as the entropy layer computes it.
fn shannon(word: &str) -> f64 {
    let mut freq = [0u32; 256];
    for &byte in word.as_bytes() {
        freq[byte as usize] += 1;
    }
    let len = word.len() as f64;
    freq.iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = f64::from(count) / len;
            -p * p.log2()
        })
        .sum()
}

/// A ULID minted at `ms` (or the first millisecond after it that allows the feat) whose
/// 16 random characters are distinct and unused by its timestamp - the loudest word that
/// timestamp can produce - behind `prefix`, with the bare ULID returned beside it. The
/// word clears the entropy threshold by construction, so the only thing that can keep it
/// is the id rule.
fn loudest(prefix: &str, ms: u64) -> (String, String) {
    (0..10_000u64)
        .find_map(|k| {
            let stamp = ulid(ms + k, 0);
            let used = &stamp.as_bytes()[..10];
            let mut random = 0u128;
            let mut chosen = 0;
            for (digit, symbol) in ALPHABET.iter().enumerate() {
                if used.contains(symbol) {
                    continue;
                }
                random = (random << 5) | digit as u128;
                chosen += 1;
                if chosen == 16 {
                    break;
                }
            }
            assert_eq!(chosen, 16, "a 32-symbol alphabet always has 16 spare");
            let bare = ulid(ms + k, random);
            let word = format!("{prefix}{bare}");
            (shannon(&word) > ENTROPY_THRESHOLD).then_some((word, bare))
        })
        .unwrap_or_else(|| {
            panic!("no ULID at or after {ms} clears the threshold behind {prefix:?}")
        })
}

#[test]
fn the_fixture_is_caretaker_s_generator_output() {
    for (i, line) in fixture().iter().enumerate() {
        assert_eq!(&fixture_ulid(i), line, "generator mismatch at {i}");
        assert!(
            line.bytes().all(|b| ALPHABET.contains(&b)),
            "{line} is not upper-case Crockford base32, the way the crate prints"
        );
        assert!(
            line.starts_with('0'),
            "{line}: a 48-bit timestamp starts with 0 until 2242"
        );
    }
}

#[test]
fn the_caretaker_prefixed_ulid_control_is_zero_of_two_hundred_per_prefix() {
    let fixture = fixture();
    let mut changed = 0;
    for prefix in CARETAKER_PREFIXES {
        let mut per_prefix = 0;
        for ulid in &fixture {
            let id = format!("{prefix}{ulid}");
            let out = redact_output(&id);
            if out.counts.total() != 0 {
                changed += 1;
                per_prefix += 1;
                println!("CHANGED {id} -> {}", out.text);
            }
        }
        println!("{prefix}<ulid>: {per_prefix} of 200 changed");
        assert_eq!(per_prefix, 0, "{prefix}: {per_prefix} of 200 changed");
    }
    println!("CARETAKER_ULID_CHANGED={changed} of 3200");
}

#[test]
fn the_bare_ulid_control_is_zero_of_two_hundred() {
    for ulid in fixture() {
        for (seam, out) in [
            ("output", redact_output(ulid)),
            ("transcript", redact(ulid)),
        ] {
            assert_eq!(out.text, ulid, "{seam} seam changed {ulid}");
            assert_eq!(out.counts.total(), 0, "{seam} seam tallied {ulid}");
        }
    }
    // And one that clears the threshold by construction: 26 distinct characters is
    // H = log2(26) = 4.70, above 4.5 - kept because it is a timestamped ULID.
    let (bare, _) = loudest("", now_ms());
    assert!(shannon(&bare) > ENTROPY_THRESHOLD);
    let out = redact_output(&bare);
    assert_eq!(out.text, bare, "{:?}", out.counts.entries());
    println!("BARE_ULID_CHANGED=0 of 200 (+1 loudest, kept)");
}

#[test]
fn caretaker_ids_survive_a_compound_identifier() {
    // The same cut the LangWatch compounds get (`compound_ids.rs`): an id
    // followed by `:` or `/` is one segment of a compound, and the id rules
    // read the segment. A path, a colon-joined receipt and a dotted file name,
    // with the quiet fixture and with a ULID that clears the threshold behind
    // `chg_` - the only kind the layer ever replaces.
    let fixture = fixture();
    let quiet = fixture[34];
    let (loud, _) = loudest("chg_", 1_767_225_600_000);
    let mut kept = 0;
    for id in [
        format!("chg_{quiet}"),
        format!("tenant_{quiet}"),
        loud.clone(),
    ] {
        for sample in [
            format!("{id}:applied"),
            format!("receipt polrec_{quiet} for {id}"),
            format!("/changes/{id}/review"),
            format!("{id}.json"),
            format!("evt_{quiet}:{id}:finding_{quiet}"),
        ] {
            for (seam, out) in [
                ("output", redact_output(&sample)),
                ("transcript", redact(&sample)),
            ] {
                assert_eq!(
                    out.text,
                    sample,
                    "{seam} changed {sample}: {:?}",
                    out.counts.entries()
                );
                assert_eq!(out.counts.total(), 0);
                kept += 1;
            }
        }
    }
    println!("CARETAKER_COMPOUND_KEPT={kept} samples (2 quiet, 1 loud) x 2 seams");
}

#[test]
fn a_lower_case_id_is_an_id_too() {
    // ULIDs are case-insensitive and caretaker's `FromStr` keeps whatever case it is
    // handed after the prefix, so both spellings are ids.
    let mut changed = 0;
    for ulid in fixture() {
        let lower = ulid.to_ascii_lowercase();
        for id in [lower.clone(), format!("chg_{lower}")] {
            let out = redact_output(&id);
            if out.counts.total() != 0 {
                changed += 1;
                println!("CHANGED {id} -> {}", out.text);
            }
        }
    }
    println!("LOWER_CASE_ULID_CHANGED={changed} of 400");
    assert_eq!(changed, 0);
}

#[test]
fn caretaker_ids_survive_a_signed_evidence_line() {
    // The shapes caretaker writes through its evidence seam (`caretaker-evidence`
    // `SignedEvidence::from` runs `redact_json_text` over the event): ids as plain
    // string leaves of the domain events, a policy record whose detail names the
    // change. `fixture()[34]` is one of the ids the core at main replaced under every
    // one of these prefixes.
    let fixture = fixture();
    let hot = fixture[34];
    let other = fixture[35];
    let lines = [
        format!(
            r#"{{"kind":"policy_apply","ts":"2026-12-17T10:53:44.123456Z","outcome":"applied","reason":"ok","detail":"the change chg_{hot} is reviewed and its bytes are the signed bytes","command":"apply","actor":"human_alice","repository":"https://example.invalid/o/r.git","commit":"0123abcd","policy_path":"policy/harness-policy.toml","policy_digest":"sha256:{}","diff_digest":"sha256:{}","previous_policy_digest":"-","previous_record_digest":"sha256:{}","signing_key_id":"policy-signer-1","signature":"{}"}}"#,
            "ab".repeat(32),
            "cd".repeat(32),
            "ef".repeat(32),
            "11".repeat(64)
        ),
        format!(
            r#"{{"kind":"change_discovered","event_id":"evt_{hot}","change_id":"chg_{hot}","plan_id":"plan_{other}","tenant_id":"tenant_{other}","repository_id":"repo_{other}","source":"github","signing_key_id":"k1","signature":"{}"}}"#,
            "22".repeat(64)
        ),
        format!(
            r#"{{"kind":"review_submitted","review_run":{{"id":"review_{hot}","change_id":"chg_{other}","findings":[{{"id":"finding_{hot}"}},{{"id":"finding_{other}"}}]}},"patch_id":"patch_{other}","campaign_id":"camp_{other}","signing_key_id":"k1","signature":"{}"}}"#,
            "33".repeat(64)
        ),
        format!(
            r#"{{"kind":"evaluation_completed","evidence":[{{"id":"evi_{hot}","artifacts":[{{"id":"art_{other}"}}]}}],"qa_run":{{"id":"qarun_{hot}","snapshot_id":"snap_{other}","baseline_id":"bsl_{hot}","findings":[{{"id":"qafind_{other}"}}]}},"signing_key_id":"k1","signature":"{}"}}"#,
            "44".repeat(64)
        ),
    ];
    // The walk re-serialises (keys sorted), so the comparison is value against value.
    let parsed = |text: &str| serde_json::from_str::<serde_json::Value>(text).expect("still JSON");
    for line in &lines {
        assert!(line.contains(hot), "fixture ids missing");
        let out = redact_output_json(line);
        assert_eq!(out.counts.total(), 0, "{:?}", out.counts.entries());
        assert_eq!(
            parsed(&out.text),
            parsed(line),
            "a line was changed: {}",
            out.text
        );
        let auto = redact_output_auto(line);
        assert_eq!(auto.counts.total(), 0, "{:?}", auto.counts.entries());
        assert_eq!(
            parsed(&auto.text),
            parsed(line),
            "the auto dispatch changed a line"
        );
    }
    let stream = lines.join("\n");
    let out = redact_output_json(&stream);
    assert_eq!(out.counts.total(), 0, "{:?}", out.counts.entries());
    let rendered: Vec<serde_json::Value> = out.text.lines().map(parsed).collect();
    let wanted: Vec<serde_json::Value> = lines.iter().map(|l| parsed(l)).collect();
    assert_eq!(rendered, wanted, "a JSONL stream was changed");
    // And the line `caretakerctl policy apply` prints, with the receipt's own id in it
    // (`polrec_` is on the branch that carries the apply path).
    let log = format!("policy apply: applied ok; receipt polrec_{hot} for chg_{other}");
    for out in [redact_output(&log), redact_output_auto(&log)] {
        assert_eq!(out.text, log, "{:?}", out.counts.entries());
        assert_eq!(out.counts.total(), 0);
    }
    // Control: the same envelope with a credential in it is still redacted, so the
    // walk really ran over every leaf.
    let leaky = lines[0].replace("https://example.invalid", "postgres://app:hunter2@db/x");
    assert!(
        leaky.contains("hunter2"),
        "the control carries no credential"
    );
    let out = redact_output_json(&leaky);
    assert!(out.text.contains(PLACEHOLDER), "{}", out.text);
    assert!(!out.text.contains("hunter2"));
}

#[test]
fn a_credential_word_before_a_ulid_suffix_is_redacted() {
    // The adversary the narrow review found for KSUIDs, in caretaker's casing: upper
    // case and digits only, so the mixed-case test alone declines every one of them.
    let mut redacted = 0;
    for ulid in fixture() {
        for prefix in [
            "token", "apikey", "secret", "bearer", "key", "TOKEN", "Api-Key",
        ] {
            let text = format!("{prefix}_{ulid}");
            let out = redact_output(&text);
            assert!(
                out.counts.total() >= 1,
                "exempted a credential prefix: {text}"
            );
            assert!(!out.text.contains(ulid), "{prefix}: {}", out.text);
            assert!(out.text.contains(PLACEHOLDER), "{prefix}: {}", out.text);
            redacted += 1;
        }
    }
    println!("CREDENTIAL_PREFIX_ULID_REDACTED={redacted} of 1400");
}

#[test]
fn a_ulid_in_a_credential_context_is_still_redacted() {
    // Narrowing the entropy rule must not weaken a context that names a credential:
    // the label, the bearer header and the userinfo are the evidence.
    let ulid = fixture()[34];
    for id in [format!("chg_{ulid}"), ulid.to_string()] {
        for (name, text) in [
            ("token=", format!("token={id}")),
            ("api_key", format!("api_key: {id}")),
            ("Bearer", format!("Authorization: Bearer {id}")),
            ("userinfo", format!("https://user:{id}@host.example/x")),
            ("json key", format!(r#"{{"access_token":"{id}"}}"#)),
        ] {
            let out = redact_output(&text);
            assert!(!out.text.contains(&id), "{name} leaked: {}", out.text);
            assert!(out.text.contains(PLACEHOLDER), "{name}: {}", out.text);
        }
    }
}

#[test]
fn an_unknown_prefix_before_a_ulid_is_not_an_id() {
    // A resource caretaker does not mint is not an id: the word is judged by its
    // entropy exactly as before, and a ULID that clears the threshold is replaced.
    // The same ULID bare and behind a caretaker prefix is kept - the prefix decides.
    let ms = 1_767_225_600_000; // 2026-01-01T00:00:00Z
    for prefix in [
        "invoice_",
        "widget_",
        "order_",
        "user_",
        "Chg_",
        "staging_chg_",
    ] {
        let (word, bare) = loudest(prefix, ms);
        let out = redact_output(&word);
        assert!(
            out.counts.total() >= 1,
            "an unknown prefix was exempted: {word} (H={:.3})",
            shannon(&word)
        );
        assert!(!out.text.contains(&bare), "{word}: {}", out.text);
        assert_eq!(
            redact_output(&bare).text,
            bare,
            "the bare ULID was replaced: {bare}"
        );
    }
    let (known, bare) = loudest("chg_", ms);
    assert_eq!(redact_output(&known).text, known);
    assert_eq!(redact_output(&bare).text, bare);
}

#[test]
fn a_ulid_outside_the_timestamp_window_is_not_an_id() {
    // Not before 2020, not after now + 1 day: the timestamp is the structure that
    // separates an id from a key, so a ULID-shaped word without one is a word.
    let now = now_ms();
    for (label, ms) in [
        ("2019-06-01", 1_559_347_200_000u64),
        ("now + 2 days", now + 2 * 86_400_000),
        ("now + 30 days", now + 30 * 86_400_000),
    ] {
        let (bare, _) = loudest("", ms);
        let (prefixed, _) = loudest("chg_", ms);
        for word in [&bare, &prefixed] {
            let out = redact_output(word);
            assert!(
                out.counts.total() >= 1,
                "{label}: a ULID outside the window was kept: {word}"
            );
            assert!(out.text.contains(PLACEHOLDER), "{label}: {word}");
        }
        println!("{label}: {bare} and {prefixed} replaced");
    }
    // The window itself is open: a minute ago is an id.
    let (recent, _) = loudest("polrec_", now - 60_000);
    assert_eq!(redact_output(&recent).text, recent);
}

#[test]
fn an_id_the_core_at_main_replaced_is_kept_and_its_scrambled_twin_is_not() {
    // `fixture()[34]` behind `chg_` clears the threshold, which is why the core at main
    // replaced it. The rule keeps it. Its twin - the same 26 characters with the
    // timestamp moved behind the random part - has the same entropy and no timestamp,
    // so it is a word again and is replaced: the control can fail.
    let ulid = fixture()[34];
    let id = format!("chg_{ulid}");
    assert!(
        shannon(&id) > ENTROPY_THRESHOLD,
        "the sample no longer clears the threshold: {id}"
    );
    assert_eq!(redact_output(&id).text, id);
    let twin = format!("chg_{}{}", &ulid[16..], &ulid[..16]);
    assert_eq!(shannon(&twin), shannon(&id));
    let out = redact_output(&twin);
    assert!(out.counts.total() >= 1, "the twin was kept: {twin}");
    assert!(out.text.contains(PLACEHOLDER));
}
