//! The clock is a parameter: `redact_output_at` measures the ULID window against
//! the clock it is handed, and the native `redact_output` agrees with it at the
//! same instant.
//!
//! # Why this file exists
//!
//! Orca item 635 follow-up (measured by the LangWatch chat, 17 Dec): the
//! LangWatch wasm binding builds this crate for `wasm32-unknown-unknown`, where
//! `std::time::SystemTime::now()` panics ("time not implemented on this
//! platform"). The merged ULID rule (`ulid_ids.rs`) read the clock for the
//! window's upper bound, so the binding trapped - `unreachable` - on the first
//! bare ULID and, independently, on the first prefixed ULID of caretaker's
//! fixture. The 600 KSUID controls survived because their window is a constant.
//!
//! The read now lives in one function gated `#[cfg(not(target_arch =
//! "wasm32"))]`; every entry under it takes the clock as a parameter
//! (`entropy::detect(input, now_ms)`, `is_ulid(word, now_ms)`); and the
//! clock-less entries are not compiled on wasm32 at all, so a binding that still
//! calls one gets a compile error instead of a trap at run time.
//! `scripts/check-wasm32.sh` builds the binding's crate type for that target and
//! runs a ULID through the contract's export, so neither can regress silently.
//!
//! # What is measured here
//!
//! * caretaker's fixture (`fixtures/caretaker-ulids.txt`, 200 ULIDs, 2020..2025)
//!   through `redact_output_at` at a fixed clock, bare and under every prefix:
//!   **0 of 3400 changed**;
//! * the window is the caller's: the same word is an id on one clock and a key on
//!   another, to the millisecond, with no live read in the test;
//! * natively, `redact_output(text)` and `redact_output_at(text, now)` agree -
//!   text and tally - on every one of those words at one read of the clock.
//!
//! Every id here is synthetic; no credential is involved.

use conduit_redact::{redact_output_at, redact_output_text_at, PLACEHOLDER};

/// One day, the window's forward skew (`ULID_CLOCK_SKEW_MS` in `entropy.rs`).
const CLOCK_SKEW_MS: u64 = 86_400_000;

/// A fixed clock for the fixture: 2026-06-01T00:00:00Z, after every stamp in it.
const FIXED_NOW_MS: u64 = 1_780_272_000_000;

/// The Crockford base32 alphabet (`ulid` 1.2.1 `src/base32.rs` `ALPHABET`).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// caretaker's resource prefixes, as `ulid_ids.rs` lists them.
const CARETAKER_PREFIXES: [&str; 16] = [
    "chg_", "plan_", "evt_", "evi_", "art_", "tenant_", "repo_", "camp_", "patch_", "review_",
    "finding_", "bsl_", "snap_", "qarun_", "qafind_", "polrec_",
];

/// The entropy layer's threshold, restated for the samples that must clear it.
const ENTROPY_THRESHOLD: f64 = 4.5;

/// Encode a 128-bit value the way `ulid` 1.2.1 `base32::encode_to_array` does.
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

/// A ULID minted at `ms` (or the first millisecond after it that allows the feat)
/// behind `prefix`, whose word clears the entropy threshold by construction - the
/// only kind of ULID the entropy layer ever flags, so the only kind on which the
/// window can be observed. Same construction as `ulid_ids.rs`'s `loudest`.
fn loudest(prefix: &str, ms: u64) -> String {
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
            let word = format!("{prefix}{}", ulid(ms + k, random));
            (shannon(&word) > ENTROPY_THRESHOLD).then_some(word)
        })
        .unwrap_or_else(|| {
            panic!("no ULID at or after {ms} clears the threshold behind {prefix:?}")
        })
}

/// The 48-bit millisecond timestamp a ULID-shaped word leads with.
fn stamp_ms(ulid: &str) -> u64 {
    let bare = ulid.rsplit_once('_').map_or(ulid, |(_, bare)| bare);
    assert_eq!(bare.len(), 26, "{ulid} carries no bare ULID");
    bare.as_bytes()[..10]
        .iter()
        .try_fold(0u64, |value, &byte| {
            ALPHABET
                .iter()
                .position(|a| a.eq_ignore_ascii_case(&byte))
                .map(|digit| (value << 5) | digit as u64)
        })
        .expect("Crockford base32")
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

/// Every spelling of the fixture: bare, and under each of caretaker's 16 prefixes.
fn fixture_words() -> Vec<String> {
    let mut words = Vec::with_capacity(200 * 17);
    for ulid in fixture() {
        words.push(ulid.to_string());
        for prefix in CARETAKER_PREFIXES {
            words.push(format!("{prefix}{ulid}"));
        }
    }
    words
}

/// The fixture's generator, argument for argument (`ulid_ids.rs`): proves the
/// stamps the window is measured against are the ones in the file.
fn fixture_stamp(i: usize) -> u64 {
    1_577_836_800_000 + i as u64 * 948_000_000
}

#[test]
fn the_fixture_survives_the_clock_aware_entry_at_a_fixed_clock() {
    for (i, ulid) in fixture().iter().enumerate() {
        assert_eq!(
            stamp_ms(ulid),
            fixture_stamp(i),
            "{ulid}: generator mismatch"
        );
    }
    let mut changed = 0;
    let mut seen = 0;
    for now in [FIXED_NOW_MS, u64::MAX] {
        for word in fixture_words() {
            let out = redact_output_at(&word, now);
            seen += 1;
            if out.text != word || out.counts.total() != 0 {
                changed += 1;
                println!("CHANGED at now={now}: {word} -> {}", out.text);
            }
        }
    }
    println!(
        "CLOCK_AWARE_FIXTURE_CHANGED={changed} of {seen} (3400 at 2026-06-01, 3400 at u64::MAX)"
    );
    assert_eq!(changed, 0);
}

#[test]
fn an_empty_input_is_returned_untouched_whatever_the_clock() {
    for now in [0, FIXED_NOW_MS, u64::MAX] {
        let out = redact_output_at("", now);
        assert_eq!(out.text, "");
        assert_eq!(out.counts.total(), 0);
        assert_eq!(redact_output_text_at("", now), "");
    }
}

#[test]
fn the_window_is_the_callers_clock_to_the_millisecond() {
    // One high-entropy word per shape, minted on a known clock: an id to a clock
    // that has reached it, a key to one that is more than a day behind it.
    for prefix in ["", "chg_"] {
        let word = loudest(prefix, FIXED_NOW_MS - CLOCK_SKEW_MS);
        let minted = stamp_ms(&word);
        let bare = &word[prefix.len()..];
        assert!(
            shannon(&word) > ENTROPY_THRESHOLD,
            "{word} no longer clears the threshold"
        );
        // On its own clock, and a day behind it: kept.
        for now in [minted, minted + 1, minted - CLOCK_SKEW_MS] {
            let out = redact_output_at(&word, now);
            assert_eq!(
                out.text,
                word,
                "now={now} replaced {word}: {:?}",
                out.counts.entries()
            );
            assert_eq!(out.counts.total(), 0);
        }
        // One millisecond further behind, and the epoch: replaced.
        for now in [minted - CLOCK_SKEW_MS - 1, 0] {
            let out = redact_output_at(&word, now);
            assert!(
                out.counts.total() >= 1,
                "now={now} kept {word}, minted {minted}"
            );
            assert!(out.text.contains(PLACEHOLDER), "{}", out.text);
            assert!(!out.text.contains(bare), "{}", out.text);
        }
        let kept_from = minted - CLOCK_SKEW_MS;
        println!("{word}: minted {minted}, kept at now>={kept_from}, replaced below");
    }
}

#[test]
fn a_clock_behind_the_fixture_replaces_only_what_is_both_new_and_loud() {
    // The fixture's own stamps, against a clock stopped in 2023: every id minted
    // more than a day ahead of that clock is out of the window. None of the 200
    // clears the entropy threshold (that is the 0 of 200 at main), so the window
    // closing is invisible on them - which is why the loud sample is here.
    let stopped = 1_672_531_200_000u64; // 2023-01-01T00:00:00Z
    let (early, late): (Vec<&str>, Vec<&str>) = fixture()
        .into_iter()
        .partition(|ulid| stamp_ms(ulid) <= stopped + CLOCK_SKEW_MS);
    assert!(
        !early.is_empty() && !late.is_empty(),
        "the fixture straddles the stopped clock: {} early, {} late",
        early.len(),
        late.len()
    );
    let mut changed = 0;
    for ulid in early.iter().chain(late.iter()) {
        let out = redact_output_at(ulid, stopped);
        if out.counts.total() != 0 {
            changed += 1;
        }
    }
    assert_eq!(
        changed, 0,
        "a quiet fixture id was replaced at the stopped clock"
    );
    // The loud one, minted on the last fixture stamp: kept by the fixture's own
    // clock, replaced by the stopped one.
    let last = fixture()[199];
    let loud = loudest("", stamp_ms(last));
    assert_eq!(redact_output_at(&loud, FIXED_NOW_MS).text, loud);
    let out = redact_output_at(&loud, stopped);
    assert!(out.counts.total() >= 1, "{loud} kept at the stopped clock");
    assert!(out.text.contains(PLACEHOLDER));
}

#[test]
fn a_credential_is_redacted_whatever_the_clock() {
    // The window only ever exempts an id from the entropy layer; a context that
    // names a credential never consulted it. Checked at the three clocks that
    // matter: the epoch (every id is "future"), a real one, and the far future
    // (the window never closes).
    let ulid = fixture()[34];
    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "dozjgNryP4J3jVmNHl0w5NX_MnYUBVLMCJa-_Qm4tZ"
    );
    let samples = [
        format!("token=chg_{ulid}"),
        format!("Authorization: Bearer {ulid}"),
        "postgres://app:hunter2@db/x".to_string(),
        format!("api_key: {ulid}"),
        "ghp_16C7e42F292c6912E7710c838347Ae178B4a".to_string(),
        format!("x-api-key: {jwt}"),
    ];
    let mut redacted = 0;
    for now in [0, FIXED_NOW_MS, u64::MAX] {
        for sample in &samples {
            let out = redact_output_at(sample, now);
            assert!(
                out.counts.total() >= 1,
                "now={now} kept a credential: {sample}"
            );
            assert!(out.text.contains(PLACEHOLDER), "{}", out.text);
            assert_ne!(out.text, *sample);
            redacted += 1;
        }
    }
    println!("CREDENTIAL_CLOCK_REDACTED={redacted} of 18");
}

#[test]
fn the_string_form_is_the_text_of_the_struct() {
    for (sample, now) in [
        ("", 0),
        ("nothing to redact here", FIXED_NOW_MS),
        ("token=supersecretvalue123", u64::MAX),
    ] {
        assert_eq!(
            redact_output_text_at(sample, now),
            redact_output_at(sample, now).text,
            "{sample:?} at {now}"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn the_native_entry_and_the_clock_aware_entry_agree_at_the_same_instant() {
    // `redact_output` reads the clock itself; `redact_output_at` takes the one
    // read here. The two reads are microseconds apart, so the words compared are
    // every spelling of the fixture plus window samples placed a minute away
    // from either edge - never on it, where a tick between the reads is a real
    // difference between the two clocks and not a disagreement.
    use conduit_redact::redact_output;

    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let mut words = fixture_words();
    for ms in [
        now - 60_000,
        now + CLOCK_SKEW_MS - 60_000,
        now + CLOCK_SKEW_MS + 60_000,
        now + 2 * CLOCK_SKEW_MS,
        1_559_347_200_000, // 2019-06-01, before the window opens
    ] {
        words.push(loudest("", ms));
        words.push(loudest("polrec_", ms));
    }
    words.push("postgres://app:hunter2@db/x".to_string());
    words.push(format!("token={}", fixture()[7]));
    words.push(String::new());

    let mut compared = 0;
    for word in &words {
        let native = redact_output(word);
        let aware = redact_output_at(word, now);
        assert_eq!(native, aware, "{word:?} at now={now}");
        compared += 1;
    }
    println!("NATIVE_VS_CLOCK_AWARE_AGREE={compared} of {}", words.len());
}
