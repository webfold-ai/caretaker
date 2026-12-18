//! The compound-identifier controls: the LangWatch fork's local-environment
//! ids survive the seam inside the compound identifiers the fork writes.
//!
//! # The finding (Orca item 625, the LangWatch chat's staging classification)
//!
//! The counts-only classification ran the final WASM (`b873b3c8`, built from
//! the core at `cc6867a9`) over the staging event log: 45 rows, 24 flagged, and
//! every substring the redactor replaced was a `local_`-environment KSUID
//! **inside a compound identifier** - 27 removed segments in 24 idempotency keys
//! (21 `organization`, 3 `authzcmd`, 2 `rolebinding`, 1 `project`), 14 aggregate
//! ids (all `organization`) and 2 payloads. The aggregate field is
//! `<org-id>:billing-source`; the source constructs
//! `custom_role_changed:<event-id>:<org-id>:<holder-id>`. Zero credentials among
//! the flagged records.
//!
//! Two defects in the core, and the fix is in `entropy.rs`:
//!
//! 1. the environment segment of the fork's id was an allowlist of six names.
//!    The fork has no environment enum (`node.environment` is any
//!    `checkPrefix`-valid string), so an unlisted real environment was redacted,
//!    which the #30 review named as the gap. It is a shape now,
//!    `[a-z][a-z0-9]{0,15}_`, before a resource from the fork's own resource
//!    allowlist (which stays: it is what stops `token_`). The list is *the
//!    resources the fork mints*, read from its source: `resources.ts` is one
//!    file that names them, and `authzcmd` - minted by
//!    `authz-billing-role.service.ts:86` `generate("authzcmd")` without being
//!    listed there - is carried with that citation.
//! 2. the id rules were handed the *word* the digest rules glue across `:` and
//!    `/`, so a KSUID followed by `:fixture` was never recognised and the token
//!    fell to the entropy threshold - which is what replaced every one of the
//!    staging substrings, `local` being on the old list. The id rules now read
//!    the token's own segment of the compound: an id segment is kept, a
//!    credential segment is redacted, and every separator survives
//!    byte-for-byte.
//!
//! # The fixture is the fork's constructor's output
//!
//! `fixtures/langwatch-local-ksuid-ids.txt` is 1000 ids printed by the fork's own
//! `packages/ksuid` (`new Ksuid({...}).toString()`, each round-tripped through
//! `Ksuid.parse`) in the `audit.mjs` mode `fixed-id-controls` construction with
//! environment `local`: 200 each for `organization`, `project`, `rolebinding`,
//! `event` and `authzcmd` - the resources the staging log names - from timestamp
//! `1797494400 + i`, `RANDOM` scheme `82`, instance `SHA-256("item625/<i>")[..8]`
//! and `sequenceId` `i`. The same script drove the generator the fork uses for
//! `authzcmd` - `generate("authzcmd")`, the call at
//! `modules/authz/process/src/services/authz-billing-role.service.ts:86` - with
//! the environment `local`, the clock and the instance pinned, and checked that
//! it prints the constructor's string (`local_authzcmd_000000DSl7KYOs2ASeEz4Z9ws6YaG`).
//! The generator below reproduces every line from those
//! arguments before measuring, and every minted resource is then read under
//! `local_` at the same 200 payloads: **0 of 200 changed per resource**.
//!
//! The synthetic example the classification carried - the fork's constructor
//! with instance bytes 1..8 and sequence 9 - is
//! `local_organization_000000DSl7KYOHMnFeiCMC9WhXyXp`, and it is checked here
//! against the constructor's arguments rather than trusted.
//!
//! # What stays redacted
//!
//! The credential contexts (`token=`, `api_key:`, `Bearer`, URL userinfo, a JSON
//! credential key); a credential word before a *minted* resource
//! (`token_project_<suffix>` - shape-valid as an environment, so the id rule
//! accepts it and the credential layer keeps precedence); a compound of which
//! one segment is a credential (only that segment goes); and a resource the
//! fork does not mint (`invoice`). The standard KSUID, the prefixed `prod` form,
//! the ULID, the digest and the credential controls are the other files' and
//! are unchanged.
//!
//! Every id here is synthetic; no credential is involved.

use conduit_redact::{
    detect_output_categories, redact, redact_auto, redact_json, redact_output, redact_output_at,
    redact_output_auto, redact_output_json, Category, PLACEHOLDER,
};
use sha2::{Digest, Sha256};

const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The resources the committed fixture carries, in file order.
const FIXTURE_RESOURCES: [&str; 5] = [
    "organization",
    "project",
    "rolebinding",
    "event",
    "authzcmd",
];

/// The fork's resource prefixes as `entropy.rs` carries them: 66 of the 68
/// names of `packages/ksuid/src/resources.ts` (`KSUID_RESOURCES`) - the other
/// two, `ait` and `invite`, are capability tokens (`capability_tokens` in
/// `credential.rs`) - plus `authzcmd`, minted by `authz-billing-role.service.ts:86`
/// and not listed there.
const LANGWATCH_RESOURCES: &[&str] = &[
    "agent",
    "agenttesttrace",
    "agenttestworkflow",
    "annotationscore",
    "automationclaim",
    "batchresult",
    "bulkfile",
    "call",
    "cost",
    "eval",
    "event",
    "experiment",
    "exprunresult",
    "mdcfg",
    "mdcs",
    "provider",
    "mpscope",
    "monitor",
    "organization",
    "pod",
    "presignedupload",
    "project",
    "record",
    "scenario",
    "scenariobatch",
    "scenariorun",
    "suite",
    "span",
    "storedobject",
    "team",
    "thread",
    "trigger",
    "logrecord",
    "tracesummary",
    "trackedevent",
    "user",
    "promptthread",
    "datasetrecord",
    "group",
    "insight",
    "insightreader",
    "insightrun",
    "rolebinding",
    "apikeyrole",
    "bugreport",
    "dataset",
    "langyconv",
    "langymsg",
    "langyturn",
    "langycall",
    "langywait",
    "langyctlreq",
    "langyinst",
    "langyaction",
    "topicrun",
    "topicrunhist",
    "topicmodel",
    "pminstance",
    "pminbox",
    "pmoutbox",
    "webhookendpoint",
    "export",
    "traceedit",
    "workflow",
    "workflowtrace",
    "workflowversion",
    "authzcmd",
];

/// The entropy layer's threshold, restated for the samples that must clear it.
const ENTROPY_THRESHOLD: f64 = 4.5;

/// Encode a big-endian byte value as fixed-width base62, as the fork's
/// `base62.ts` `encode` does.
fn encode(mut bytes: Vec<u8>, digits: usize) -> String {
    let mut out = vec![b'0'; digits];
    for slot in out.iter_mut().rev() {
        let mut remainder = 0u32;
        for byte in bytes.iter_mut() {
            let current = (remainder << 8) | u32::from(*byte);
            *byte = (current / 62) as u8;
            remainder = current % 62;
        }
        *slot = ALPHABET[remainder as usize];
    }
    String::from_utf8(out).expect("base62 is ASCII")
}

/// The fork's 21 bytes for the `fixed-id-controls` construction at `i`: the
/// 48-bit timestamp `1797494400 + i` at bytes 2..8 (bytes 0..2 stay zero), the
/// `RANDOM` scheme `82` and the first eight bytes of `SHA-256("item625/<i>")`
/// as the instance at 8..17, `i` as the sequence at 17..21 (`ksuid.ts`
/// `toString`).
fn payload(i: usize) -> [u8; 21] {
    let mut value = [0u8; 21];
    value[2..8].copy_from_slice(&(1_797_494_400u64 + i as u64).to_be_bytes()[2..8]);
    value[8] = 82;
    value[9..17].copy_from_slice(&Sha256::digest(format!("item625/{i}").as_bytes())[..8]);
    value[17..21].copy_from_slice(&(i as u32).to_be_bytes());
    value
}

/// The fork's id in its `local_` form: `local_<resource>_` plus the 29 base62
/// characters of [`payload`].
fn local_id(resource: &str, i: usize) -> String {
    format!("local_{resource}_{}", encode(payload(i).to_vec(), 29))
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

/// The first `i` of the construction whose `<prefix><payload>` word clears
/// the entropy threshold - the only kind the layer ever flags, so the only
/// kind on which a rule can be observed to keep or to replace. `None` when no
/// payload of the first ten thousand clears it behind `prefix`: the layer has
/// nothing to replace there, whatever the rule says.
fn loudest_behind(prefix: &str) -> Option<(usize, String)> {
    (0..10_000usize).find_map(|i| {
        let id = format!("{prefix}{}", encode(payload(i).to_vec(), 29));
        (shannon(&id) > ENTROPY_THRESHOLD).then_some((i, id))
    })
}

/// [`loudest_behind`] under `local_<resource>_`, the fork's `local_` form.
fn loudest(resource: &str) -> Option<(usize, String)> {
    loudest_behind(&format!("local_{resource}_"))
}

fn fixture() -> Vec<&'static str> {
    let raw = include_str!("fixtures/langwatch-local-ksuid-ids.txt");
    let ids: Vec<&str> = raw
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(
        ids.len(),
        1000,
        "the fixture is 200 ids under each of 5 resources"
    );
    ids
}

fn parsed(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str(text).ok()
}

#[test]
fn the_fixture_is_the_fork_s_constructor_output() {
    for (i, id) in fixture().iter().enumerate() {
        let resource = FIXTURE_RESOURCES[i / 200];
        assert_eq!(
            &local_id(resource, i % 200),
            id,
            "generator mismatch at {i}"
        );
        assert_eq!(id.len(), 5 + 1 + resource.len() + 1 + 29, "{id}");
        assert!(id.starts_with("local_"), "{id}");
    }
    // The environment is not in the bytes: the same payload is behind the
    // `prod` form of the committed #30 fixture.
    let prod = include_str!("fixtures/langwatch-ksuid-ids.txt");
    let first_prod = prod.lines().next().expect("the #30 fixture's first id");
    assert_eq!(
        &fixture()[200]["local_".len()..],
        first_prod,
        "the local_ payload differs from the prod_ one at i=0"
    );
    // The synthetic example the classification carried, from its arguments:
    // instance bytes 1..8, sequence 9, the construction's first timestamp.
    let mut fixed = [0u8; 21];
    fixed[2..8].copy_from_slice(&1_797_494_400u64.to_be_bytes()[2..8]);
    fixed[8] = 82;
    fixed[9..17].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    fixed[17..21].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(
        format!("local_organization_{}", encode(fixed.to_vec(), 29)),
        "local_organization_000000DSl7KYOHMnFeiCMC9WhXyXp",
        "the fork's constructor no longer prints the classification's example"
    );
}

#[test]
fn the_local_environment_control_is_zero_of_two_hundred_per_resource() {
    let fixture = fixture();
    let mut changed = 0;
    let mut seen = 0;
    for resource in LANGWATCH_RESOURCES {
        let resource = *resource;
        let mut per_resource = 0;
        for i in 0..200 {
            // The four fixture resources are read from the fork's own output;
            // every other resource from the generator that output checked.
            let id = match FIXTURE_RESOURCES.contains(&resource) {
                true => fixture[FIXTURE_RESOURCES
                    .iter()
                    .position(|r| *r == resource)
                    .expect("a fixture resource")
                    * 200
                    + i]
                    .to_string(),
                false => local_id(resource, i),
            };
            for (seam, out) in [("output", redact_output(&id)), ("transcript", redact(&id))] {
                seen += 1;
                if out.counts.total() != 0 || out.text != id {
                    changed += 1;
                    per_resource += 1;
                    println!("CHANGED ({seam}) {id} -> {}", out.text);
                }
            }
        }
        println!("local_{resource}_<payload>: {per_resource} of 400 changed");
        assert_eq!(
            per_resource, 0,
            "local_{resource}_: {per_resource} of 400 changed"
        );
    }
    println!(
        "LOCAL_KSUID_CHANGED={changed} of {seen} (200 under each of 67 resources, both seams)"
    );
    assert_eq!(changed, 0);
}

#[test]
fn an_unlisted_environment_is_still_an_environment() {
    // The #30 review's list - `production`, `e2e`, `fake`, `prod`, `prod2` - was
    // redacted by the six-name allowlist; each is shape-valid now, so every one
    // of the 200 payloads behind it survives at both seams, like `local`.
    let fixture = fixture();
    let mut changed = 0;
    let mut seen = 0;
    for environment in [
        "production",
        "e2e",
        "fake",
        "prod",
        "prod2",
        "preview2",
        "euwest1",
        "sandbox2",
        "a",
        "abcdefghijklmnop",
    ] {
        let mut per_environment = 0;
        for line in fixture.iter().take(200) {
            let id = format!("{environment}_{}", &line["local_".len()..]);
            for out in [redact_output(&id), redact(&id)] {
                seen += 1;
                if out.counts.total() != 0 || out.text != id {
                    changed += 1;
                    per_environment += 1;
                    println!("CHANGED {id} -> {}", out.text);
                }
            }
            // Inside the staging shape too.
            let sample = format!("{id}:billing-source");
            seen += 1;
            let out = redact_output(&sample);
            if out.counts.total() != 0 || out.text != sample {
                changed += 1;
                per_environment += 1;
                println!("CHANGED {sample} -> {}", out.text);
            }
        }
        println!("{environment}_organization_<payload>: {per_environment} of 600 changed");
        assert_eq!(
            per_environment, 0,
            "{environment}_: {per_environment} of 600 changed"
        );
    }
    println!("UNLISTED_ENVIRONMENT_CHANGED={changed} of {seen} (10 environments x 200 payloads, bare x 2 seams + :billing-source)");
    assert_eq!(changed, 0);
}

#[test]
fn a_word_that_is_not_the_environment_shape_stays_a_word() {
    // The bounds are load-bearing: a loud payload behind a segment that is
    // not an environment of the fork's shape is judged by its entropy, bare
    // and inside the staging shape - a leading digit, an upper-case letter, a
    // hyphen, a trailing underscore and a 17-character name. The loud sample
    // is searched behind each prefix, so each one clears the threshold.
    let mut replaced = 0;
    for environment in ["1abc", "Local", "local-west", "abcdefghijklmnopq", "local_"] {
        let (i, id) = loudest_behind(&format!("{environment}_organization_"))
            .unwrap_or_else(|| panic!("no loud id behind {environment}_organization_"));
        assert!(shannon(&id) > ENTROPY_THRESHOLD, "{environment}@{i}");
        for sample in [id.clone(), format!("{id}:billing-source")] {
            let out = redact_output(&sample);
            assert!(out.counts.total() >= 1, "kept {sample}");
            assert!(!out.text.contains(&id), "{sample}: {}", out.text);
            replaced += 1;
        }
    }
    println!("NOT_AN_ENVIRONMENT_REPLACED={replaced} of 10");
}

#[test]
fn the_staging_compound_identifiers_survive_byte_for_byte() {
    // The three compound forms the classification named, at the construction's
    // first payload: the aggregate id, an idempotency key and the synthetic
    // example. Plus the same ids under every separator the core cuts at.
    let org = local_id("organization", 0);
    let event = local_id("event", 0);
    let holder = local_id("rolebinding", 0);
    let project = local_id("project", 0);
    let authzcmd = local_id("authzcmd", 0);
    let loud_org = loudest("organization")
        .expect("organization has a loud payload")
        .1;
    let loud_event = loudest("event").expect("event has a loud payload").1;
    assert_eq!(
        org, "local_organization_000000DSl7KYOs2ASeEz4Z9ws6YaG",
        "the fixture's first organization id"
    );
    let samples = [
        format!("{org}:fixture"),
        format!("{org}:billing-source"),
        format!("{org}:seat_snapshot"),
        format!("custom_role_changed:{event}:{org}:{holder}"),
        format!("lw.organization.created:{project}:{org}:signed_up"),
        format!("lw.authz.grant.attached:{authzcmd}:{holder}:7"),
        format!("{authzcmd}:{holder}:7"),
        format!("{org}.json"),
        format!("{org},{event};{holder}|{project}"),
        format!("/api/v1/organizations/{org}/billing"),
        format!("organizations/{org}/"),
        format!("\"{org}\""),
        format!("{{\"aggregateId\":\"{org}:billing-source\",\"idempotencyKey\":\"custom_role_changed:{event}:{org}:{holder}\"}}"),
        format!("  {}\n", org),
        // The same shapes with a payload that clears the threshold, so the id
        // rule - not a quiet word - is what keeps them.
        format!("{loud_org}:billing-source"),
        format!("custom_role_changed:{loud_event}:{loud_org}:{loud_org}"),
        format!("/api/v1/organizations/{loud_org}/billing"),
    ];
    let mut kept = 0;
    for sample in &samples {
        let json = parsed(sample).is_some();
        for (seam, out) in [
            ("output", redact_output(sample)),
            ("transcript", redact(sample)),
            ("output_json", redact_output_json(sample)),
            ("json", redact_json(sample)),
            ("output_auto", redact_output_auto(sample)),
            ("auto", redact_auto(sample)),
        ] {
            assert_eq!(
                out.counts.total(),
                0,
                "{seam} tallied {sample:?}: {:?}",
                out.counts.entries()
            );
            // The walking seams re-serialise a document (keys sorted, compact),
            // so those compare parsed values; everything else is byte-identical.
            if json && (seam.ends_with("json") || seam.ends_with("auto")) {
                assert_eq!(
                    parsed(&out.text),
                    parsed(sample),
                    "{seam} changed {sample:?}"
                );
            } else {
                assert_eq!(out.text, *sample, "{seam} changed {sample:?}");
            }
        }
        assert!(
            detect_output_categories(sample).is_empty(),
            "a layer flagged {sample:?}"
        );
        kept += 1;
    }
    // A JSONL stream of envelope rows, the shape the staging event log has.
    let rows = (0..45)
        .map(|i| {
            let org = local_id("organization", i % 200);
            let event = local_id("event", (i * 7) % 200);
            format!(
                r#"{{"EventType":"lw.obs.coding_assistant_billing.recorded","AggregateId":"{org}:billing-source","IdempotencyKey":"{org}:seat_snapshot:{i}","EventPayload":{{"changeId":"custom_role_changed:{event}:{org}:holder-{i}"}}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let wanted: Vec<serde_json::Value> = rows.lines().map(|l| parsed(l).expect("a row")).collect();
    let out = redact_output_json(&rows);
    assert_eq!(out.counts.total(), 0, "{:?}", out.counts.entries());
    let rendered: Vec<serde_json::Value> = out
        .text
        .lines()
        .map(|l| parsed(l).expect("still JSON"))
        .collect();
    assert_eq!(rendered, wanted, "a JSONL row was changed");
    let auto = redact_output_auto(&rows);
    assert_eq!(auto.counts.total(), 0, "{:?}", auto.counts.entries());
    let rendered: Vec<serde_json::Value> = auto
        .text
        .lines()
        .map(|l| parsed(l).expect("still JSON"))
        .collect();
    assert_eq!(rendered, wanted);
    // The flat seams are byte-identical on the same stream.
    assert_eq!(redact_output(&rows).text, rows);
    assert_eq!(redact(&rows).text, rows);
    println!("COMPOUND_KEPT={kept} samples x 6 seams + a 45-row JSONL stream x 5 seams");
}

#[test]
fn a_loud_id_inside_a_compound_is_kept_under_every_minted_resource() {
    // The 200 fixture payloads are quiet under most prefixes; the layer only
    // ever replaces a word that clears the threshold, so the control that can
    // fail is a loud one. Behind every minted resource that has one, in the
    // staging shapes, at both seams: the id is kept. The resources with no loud
    // payload in the construction are counted and skipped: the layer never
    // sees them.
    //
    // One neighbour is recorded rather than hidden: `apikeyrole` carries a
    // credential word, and pii-core's SECRET class (the terredactal layer, not
    // this rule) reads what follows `local_apikeyrole_…:` as the secret - the
    // next segment and everything to the next space go, the id stays, at
    // `main` too (`pii_core_reads_what_follows_an_apikeyrole_id_as_a_secret`
    // records it). Here the colon-joined shape puts that resource's id last,
    // so the shape measures the id rule and nothing else.
    let mut kept = 0;
    let mut quiet = Vec::new();
    for resource in LANGWATCH_RESOURCES {
        let resource = *resource;
        let Some((i, id)) = loudest(resource) else {
            quiet.push(resource);
            continue;
        };
        assert!(shannon(&id) > ENTROPY_THRESHOLD, "{resource}@{i} is quiet");
        let colon_joined = match resource {
            "apikeyrole" => format!("custom_role_changed:holder:{id}"),
            _ => format!("custom_role_changed:{id}:{id}:holder"),
        };
        for sample in [
            format!("{id}|fixture"),
            colon_joined,
            format!("/organizations/{id}/billing"),
            format!("{id}.json"),
        ] {
            for (seam, out) in [
                ("output", redact_output(&sample)),
                ("transcript", redact(&sample)),
            ] {
                assert_eq!(
                    out.text,
                    sample,
                    "{resource}@{i} on the {seam} seam: {:?}",
                    out.counts.entries()
                );
                assert_eq!(out.counts.total(), 0, "{resource}@{i}");
            }
            kept += 1;
        }
    }
    println!(
        "LOUD_LOCAL_COMPOUND_KEPT={kept} samples ({} resources with a loud payload x 4 shapes) x 2 seams; quiet under every payload: {}",
        LANGWATCH_RESOURCES.len() - quiet.len(),
        quiet.join(",")
    );
}

#[test]
fn the_credential_contexts_still_redact_a_local_id() {
    // Narrowing the id rule must not weaken a context that names a credential:
    // the label, the bearer header, the userinfo and the JSON key are the evidence.
    let id = local_id("organization", 0);
    let suffix = id.rsplit_once('_').expect("prefix_encoded").1.to_string();
    let mut redacted = 0;
    for (name, text) in [
        ("token=", format!("token={id}")),
        ("api_key", format!("api_key: {id}")),
        ("Bearer", format!("Authorization: Bearer {id}")),
        ("userinfo", format!("https://user:{id}@host.example/x")),
        ("json key", format!(r#"{{"access_token":"{id}"}}"#)),
        ("api_key, no space", format!("api_key:{id}")),
        ("token, upper", format!("TOKEN={id}")),
        ("bare suffix", format!("token={suffix}")),
    ] {
        for out in [
            redact_output(&text),
            redact(&text),
            redact_output_auto(&text),
        ] {
            assert!(!out.text.contains(&id), "{name} leaked: {}", out.text);
            assert!(out.text.contains(PLACEHOLDER), "{name}: {}", out.text);
            redacted += 1;
        }
        let out = redact_output(&text);
        assert!(
            !out.text.contains(&suffix),
            "{name}: the suffix survived: {}",
            out.text
        );
    }
    println!("CREDENTIAL_CONTEXT_REDACTED={redacted} of 24");
}

#[test]
fn a_credential_word_keeps_precedence_over_a_minted_resource() {
    // `token_project_<suffix>` reads as an environment of the fork's shape
    // before a minted resource - the shape cannot tell `token` from `local` -
    // so the id rule accepts the word (stated in the entropy unit test) and
    // ONLY the credential layer stands between it and the transcript. It
    // redacts the value regardless of what precedes it.
    let suffix = local_id("project", 0)
        .rsplit_once('_')
        .expect("prefix_encoded")
        .1
        .to_string();
    // The sample clears the entropy threshold, so at this head it is the
    // credential layer alone that replaces it: the mutation that removes
    // `prefixed_credential` turns this test red.
    assert!(shannon(&format!("token_project_{suffix}")) > ENTROPY_THRESHOLD);
    let mut redacted = 0;
    for word in [
        "token", "apikey", "api_key", "secret", "bearer", "key", "password", "TOKEN",
    ] {
        for resource in [
            "project",
            "organization",
            "event",
            "rolebinding",
            "authzcmd",
        ] {
            let id = format!("{word}_{resource}_{suffix}");
            // The id beside it carries another payload, so the credential's
            // own value can be told from the neighbour that share its shape.
            let other = local_id("organization", 1);
            assert!(!other.contains(&suffix));
            for (label, text) in [
                ("bare", id.clone()),
                ("after a colon", format!("{other}:{id}:fixture")),
                ("after a path", format!("/api/{id}/x")),
                ("in json", format!(r#"{{"ref":"{id}"}}"#)),
            ] {
                let out = redact_output(&text);
                assert!(
                    out.counts.total() >= 1,
                    "exempted a credential prefix: {text}"
                );
                // The credential word and its value are gone; on the colon-joined
                // sample the id beside it may carry the same payload, so it is
                // the whole credential word that must not survive.
                assert!(!out.text.contains(&id), "{label} {text}: {}", out.text);
                assert!(
                    !out.text.contains(&format!("{resource}_{suffix}")),
                    "{label} {text}: the value survived: {}",
                    out.text
                );
                assert!(
                    out.text.contains(PLACEHOLDER),
                    "{label} {text}: {}",
                    out.text
                );
                let out = redact(&text);
                assert!(out.counts.total() >= 1, "transcript seam exempted {text}");
                redacted += 1;
            }
        }
    }
    // The id beside it is kept: only the credential word's value went.
    let other = local_id("organization", 1);
    let text = format!("{other}:token_project_{suffix}|fixture");
    let out = redact_output(&text);
    assert_eq!(
        out.text,
        format!("{other}:token_{PLACEHOLDER}|fixture"),
        "{}",
        out.text
    );
    println!("CREDENTIAL_WORD_OVER_MINTED_RESOURCE_REDACTED={redacted} of 160");
}

#[test]
fn pii_core_reads_what_follows_an_apikeyrole_id_as_a_secret() {
    // Recorded, not endorsed, and not this rule's: `apikeyrole` is a resource
    // the fork mints, and pii-core's SECRET class (the terredactal layer) reads
    // the run after `apikey…:` as the secret. So an `apikeyrole` id followed by
    // a colon loses the next segment - at `main` as well, where the entropy
    // layer replaced the id itself too. Out of this change's scope (a detector
    // in another crate); the transcript seam does not run that layer, and the
    // id is kept at this head.
    let id = local_id("apikeyrole", 0);
    let out = redact_output(&format!("custom_role_changed:{id}:{id}:holder"));
    assert!(out.text.contains(&id), "{}", out.text);
    assert_eq!(
        out.text,
        format!("custom_role_changed:{id}:{PLACEHOLDER}"),
        "{}",
        out.text
    );
    assert_eq!(out.counts.get(Category::Terredactal), 1);
    assert_eq!(out.counts.total(), 1);
    assert_eq!(
        redact(&format!("custom_role_changed:{id}:{id}:holder"))
            .counts
            .total(),
        0
    );
    // The same word after an id whose resource carries no credential word is
    // left alone, which is what pins it to the keyword.
    let org = local_id("organization", 0);
    assert_eq!(
        redact_output(&format!("custom_role_changed:{org}:{org}:holder")).text,
        format!("custom_role_changed:{org}:{org}:holder")
    );
}

#[test]
fn a_compound_with_one_credential_segment_redacts_only_that_segment() {
    // An id on each side, a credential in the middle: the id segments are kept,
    // the separators survive byte-for-byte, and only the credential goes. The
    // credential words here are the prefixed form (`token_<opaque>`), a
    // provider token and an opaque key - each a whole segment, which is what
    // "one segment is a credential" means. Two things are deliberately not
    // among the joiners: `api_key=<value>` is not a segment (its value is the
    // run to the next space, comma, semicolon or ampersand, and that run is
    // what the credential layer replaces, as before), and a `:` right after a
    // `token…`/`secret…` word is read by pii-core's SECRET class as the start
    // of the value after it (`the token: fixture` loses `fixture` at `main`
    // too) - a detector of its own, not this rule's.
    let org = local_id("organization", 0);
    let project = local_id("project", 1);
    let suffix = org.rsplit_once('_').expect("prefix_encoded").1.to_string();
    let key = format!("{}{}", "xJ3kQ9vB2mZ7pL5rT8", "wN4cF6yH1sD0gAe4Ru");
    let ghp = format!("ghp_{}", "z63FfkCzJr4i0B3JrTAwR4y9ojfljoQoaF1L");
    let cases: [(&str, String, String); 6] = [
        (
            "token_ segment, pipe-joined",
            format!("{org}|token_{suffix}|fixture"),
            format!("{org}|token_{PLACEHOLDER}|fixture"),
        ),
        (
            "bearer segment, joined by dots",
            format!("{project}.Bearer-{suffix}.x"),
            format!("{project}.Bearer-{PLACEHOLDER}.x"),
        ),
        (
            "provider token segment on a path",
            format!("/orgs/{org}/{ghp}/x"),
            format!("/orgs/{org}/{PLACEHOLDER}/x"),
        ),
        (
            "opaque key segment between two ids",
            format!("custom_role_changed:{org}:{key}:{project}:holder"),
            format!("custom_role_changed:{org}:{PLACEHOLDER}:{project}:holder"),
        ),
        (
            "quoted credential beside a quoted id",
            format!(r#"{{"ref":"{org}","token":"{key}"}}"#),
            format!(r#"{{"ref":"{org}","token":"{PLACEHOLDER}"}}"#),
        ),
        (
            "token_ segment last, colon-joined",
            format!("{org}:{project}:token_{suffix}"),
            format!("{org}:{project}:token_{PLACEHOLDER}"),
        ),
    ];
    let mut replacements = 0;
    for (label, text, wanted) in cases {
        let out = redact_output(&text);
        assert_eq!(out.text, wanted, "{label}: {}", out.text);
        assert_eq!(out.counts.total(), 1, "{label}: {:?}", out.counts.entries());
        assert!(
            out.text.contains(&org) || out.text.contains(&project),
            "{}",
            out.text
        );
        // Idempotent: the placeholder is not re-read as a credential.
        let again = redact_output(&out.text);
        assert_eq!(again.text, out.text, "{label}: second pass {}", again.text);
        assert_eq!(
            again.counts.total(),
            0,
            "{label}: {:?}",
            again.counts.entries()
        );
        replacements += 1;
    }
    println!("ONE_CREDENTIAL_SEGMENT={replacements} compounds, 1 replacement each, ids and separators intact");
}

#[test]
fn a_resource_the_fork_does_not_mint_is_still_judged_by_its_entropy() {
    // The resource allowlist stays a list, and a resource the fork does not
    // mint (`invoice`) is not an id to this rule: a loud one behind `local_` is
    // replaced inside a compound exactly as bare. The credential-word resources
    // are read on the pipe-joined shapes only: their `/`-joined form is swallowed
    // whole by the credential layer's prefixed-value run (its value class has
    // `/` in it), which merges with the entropy span - at `main` too.
    let mut replaced = 0;
    for resource in ["invoice", "token", "apikey"] {
        let (i, id) = loudest(resource).unwrap_or_else(|| panic!("no loud id behind {resource}"));
        let bare = redact_output(&id);
        assert!(
            bare.counts.total() >= 1,
            "{resource}@{i} bare was kept: {id}"
        );
        let mut samples = vec![
            (format!("{id}|fixture"), "|fixture"),
            (format!("custom_role_changed|x|{id}|holder"), "|holder"),
        ];
        if !matches!(resource, "token" | "apikey") {
            samples.push((format!("/orgs/{id}/billing"), "/billing"));
        }
        for (sample, kept) in samples {
            let out = redact_output(&sample);
            assert!(
                out.counts.total() >= 1,
                "{resource}@{i} kept inside {sample}"
            );
            assert!(!out.text.contains(&id), "{sample}: {}", out.text);
            // The separator and the neighbour are intact.
            assert!(out.text.contains(kept), "{sample}: {}", out.text);
            replaced += 1;
        }
    }
    println!("UNKNOWN_RESOURCE_INSIDE_A_COMPOUND_REPLACED={replaced} of 7");
}

#[test]
fn the_authzcmd_command_ids_survive_the_staging_shapes() {
    // `authzcmd` is minted by the fork's authorization-command service
    // (`modules/authz/process/src/services/authz-billing-role.service.ts:86`,
    // `commandId: commandId ?? generate("authzcmd").toString()`) and not listed
    // in `resources.ts`; the staging log carried 3 of its 27 removed
    // idempotency-key segments as `local_authzcmd_<29>` - a 44-character id
    // followed by `:<digit>`, and once `:local_rolebinding_<29>:<digit>` -
    // under `lw.authz.grant.attached`. The list is the resources the fork
    // mints, so the id is an id: 0 of 200 bare and in those shapes, at both
    // seams. At the previous head (c249297b) 128 of 200 of these were replaced.
    let fixture = fixture();
    let mut changed = 0;
    let mut seen = 0;
    let mut loud = 0;
    for (line, id) in fixture.iter().enumerate().skip(800) {
        let i = line - 800;
        assert_eq!(id, &local_id("authzcmd", i), "fixture order");
        assert_eq!(id.len(), 44, "{id}");
        if shannon(id) > ENTROPY_THRESHOLD {
            loud += 1;
        }
        let rolebinding = local_id("rolebinding", i);
        for sample in [
            id.to_string(),
            format!("{id}:{i}"),
            format!("{id}:{rolebinding}:{i}"),
            format!("lw.authz.grant.attached:{id}:{rolebinding}:{i}"),
            format!("/ledger/commands/{id}"),
        ] {
            for (seam, out) in [
                ("output", redact_output(&sample)),
                ("transcript", redact(&sample)),
            ] {
                seen += 1;
                if out.counts.total() != 0 || out.text != sample {
                    changed += 1;
                    println!("CHANGED ({seam}) {sample} -> {}", out.text);
                }
            }
        }
    }
    assert!(
        loud > 0,
        "none of the 200 clears the threshold; the control cannot fail"
    );
    println!(
        "AUTHZCMD_CHANGED={changed} of {seen} (200 ids x 5 shapes x 2 seams; {loud} of 200 clear the threshold)"
    );
    assert_eq!(changed, 0);
    // And a credential word before it is still redacted: the resource is
    // minted, so the id rule accepts `token_authzcmd_<suffix>` and only the
    // credential layer stands between it and the transcript.
    let suffix = local_id("authzcmd", 0)
        .rsplit_once('_')
        .expect("prefix_encoded")
        .1
        .to_string();
    let mut redacted = 0;
    for text in [
        format!("token_authzcmd_{suffix}"),
        format!("local_organization_{suffix}:token_authzcmd_{suffix}|fixture"),
        format!("api_key_authzcmd_{suffix}"),
        format!("secret_authzcmd_{suffix}"),
    ] {
        let out = redact_output(&text);
        assert!(
            out.counts.total() >= 1,
            "exempted a credential prefix: {text}"
        );
        assert!(
            !out.text.contains(&format!("authzcmd_{suffix}")),
            "{text}: {}",
            out.text
        );
        assert!(out.text.contains(PLACEHOLDER), "{text}: {}", out.text);
        assert!(redact(&text).counts.total() >= 1, "{text}");
        redacted += 1;
    }
    let out = redact_output(&format!(
        "local_organization_{suffix}:token_authzcmd_{suffix}|fixture"
    ));
    assert_eq!(
        out.text,
        format!("local_organization_{suffix}:token_{PLACEHOLDER}|fixture"),
        "{}",
        out.text
    );
    println!("TOKEN_AUTHZCMD_REDACTED={redacted} of 4");
}

#[test]
fn the_staging_rows_through_the_json_walk() {
    // The event log as it is stored: one JSON object per row, the compound ids
    // as plain string leaves. The walk re-serialises, so the comparison is
    // value against value; nothing is tallied.
    let rows: Vec<serde_json::Value> = (0..45)
        .map(|i| {
            let org = local_id("organization", i % 200);
            serde_json::json!({
                "TenantId": local_id("organization", 199),
                "EventType": "lw.obs.coding_assistant_billing.recorded",
                "AggregateId": format!("{org}:billing-source"),
                "IdempotencyKey": format!("{org}:seat_snapshot:{i}"),
                "EventPayload": {"changeId": format!("custom_role_changed:{}:{org}:holder-9", local_id("event", i % 200))},
            })
        })
        .collect();
    let stream = rows
        .iter()
        .map(|row| row.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    for out in [redact_output_json(&stream), redact_json(&stream)] {
        assert_eq!(out.counts.total(), 0, "{:?}", out.counts.entries());
        let rendered: Vec<serde_json::Value> = out
            .text
            .lines()
            .map(|l| parsed(l).expect("still JSON"))
            .collect();
        assert_eq!(rendered, rows, "a row was changed");
    }
    // Control: the same walk with a credential in one leaf of four rows
    // redacts that leaf and nothing else - every org id but those four
    // changeIds is still there (45 rows x 4, less 4).
    let leaky = rows
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let mut row = row.clone();
            if i % 10 == 7 {
                row["EventPayload"] = serde_json::json!({"apiKey": "supersecretvalue123"});
            }
            row
        })
        .map(|row| row.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let out = redact_output_json(&leaky);
    assert_eq!(out.counts.total(), 4, "{:?}", out.counts.entries());
    assert!(out.text.contains(PLACEHOLDER), "{}", out.text);
    assert!(!out.text.contains("supersecretvalue123"));
    assert_eq!(out.text.matches("local_organization_").count(), 45 * 4 - 4);
}

#[test]
fn the_other_id_classes_are_unchanged_inside_a_compound() {
    // The standard KSUID, the prefixed `prod` form and the caretaker ULID,
    // each inside a compound: kept, at a fixed clock through the clock-aware
    // entry (the ULID window) and natively.
    let prod = include_str!("fixtures/langwatch-ksuid-ids.txt");
    let prod_id = prod
        .lines()
        .next()
        .expect("the #30 fixture's first id")
        .to_string();
    let ulids = include_str!("fixtures/caretaker-ulids.txt");
    let ulid = ulids
        .lines()
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .expect("the #33 fixture's first id")
        .to_string();
    // A standard KSUID: 27 base62 chars over 20 bytes, the #30 test's own
    // construction at i=0 (timestamp 1797494400, RANDOM scheme, the SHA-256
    // instance, `project`, prod, sequence 0).
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&1_797_494_400u32.to_be_bytes());
    value[4] = 82;
    value[9..17].copy_from_slice(&Sha256::digest(b"item625/0")[..8]);
    value[17] = 1;
    let standard = encode(value.to_vec(), 27);
    assert_eq!(standard.len(), 27);
    assert_eq!(
        redact_output(&standard).text,
        standard,
        "the standard KSUID bare"
    );
    let now = 1_780_272_000_000u64; // 2026-06-01T00:00:00Z
    let mut kept = 0;
    for id in [&standard, &prod_id, &format!("chg_{ulid}"), &ulid] {
        for sample in [
            format!("{id}:fixture"),
            format!("a:{id}:b"),
            format!("/x/{id}/y"),
            format!("{id}.json"),
            format!("{{\"k\":\"{id}\"}}"),
        ] {
            let out = redact_output_at(&sample, now);
            assert_eq!(out.text, sample, "{sample}: {:?}", out.counts.entries());
            assert_eq!(out.counts.total(), 0);
            assert_eq!(redact_output(&sample).text, sample);
            kept += 1;
        }
    }
    println!("OTHER_ID_CLASSES_KEPT_IN_COMPOUNDS={kept} samples x 2 entries");
}

/// The review's N2 values: an id each id class keeps on its own.
fn labelled_values() -> Vec<(&'static str, String)> {
    let ulids = include_str!("fixtures/caretaker-ulids.txt");
    let ulid = ulids
        .lines()
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .expect("the #33 fixture's first id")
        .to_string();
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&1_797_494_400u32.to_be_bytes());
    value[4] = 82;
    value[9..17].copy_from_slice(&Sha256::digest(b"item625/0")[..8]);
    value[17] = 1;
    vec![
        ("fork id", local_id("organization", 0)),
        (
            "loud fork id",
            loudest("organization")
                .expect("organization has a loud payload")
                .1,
        ),
        ("bare KSUID", encode(value.to_vec(), 27)),
        ("ULID", ulid.clone()),
        ("caretaker ULID", format!("chg_{ulid}")),
    ]
}

#[test]
fn a_labelled_credential_word_takes_precedence_over_the_id_rules() {
    // N2 of the independent review (ctx_25a69fcd959a): the id rules keep an id
    // on its own, so a credential word, a bare colon and an id - `token:<id>`
    // - was the one labelled credential the credential layer's prose guard let
    // through. Measured at 079756d4 over 9 words x 5 id values: transcript seam
    // 40 of 45 kept, output seam 20 of 45 (pii-core names five words), the JSON
    // walk 25 of 45 on both. The label wins now: a value of an id's shape
    // behind a lone credential word honours the bare `:`, and a lone
    // credential word as a JSON key over an id-shaped value is key evidence.
    // The fork mints tokens that are KSUID-shaped, so `token:<ksuid>` is
    // exactly the shape a leaked token's label would take.
    let values = labelled_values();
    let mut redacted = 0;
    for label in ["token", "api_key", "secret", "password"] {
        for (name, value) in &values {
            for (form, text) in [
                ("bare colon", format!("{label}:{value}")),
                ("spaced colon", format!("{label}: {value}")),
                ("equals", format!("{label}={value}")),
                ("json", format!(r#"{{"{label}":"{value}"}}"#)),
            ] {
                for (seam, out) in [
                    ("output", redact_output(&text)),
                    ("transcript", redact(&text)),
                    ("output_auto", redact_output_auto(&text)),
                    ("auto", redact_auto(&text)),
                ] {
                    assert!(
                        !out.text.contains(value.as_str()),
                        "{seam} {form} {label}:{name} leaked: {}",
                        out.text
                    );
                    assert!(
                        out.text.contains(PLACEHOLDER),
                        "{seam} {form} {label}:{name}"
                    );
                    assert!(out.counts.total() >= 1, "{seam} {form} {label}:{name}");
                    redacted += 1;
                }
            }
        }
    }
    // The id alone, with no label, is still an id on every seam.
    for (name, value) in &values {
        let out = redact_output(value);
        assert_eq!(out.text, *value, "{name} bare: {:?}", out.counts.entries());
        assert_eq!(redact(value).text, *value, "{name} bare, transcript seam");
    }
    println!("LABELLED_ID_REDACTED={redacted} of 320 (4 labels x 5 id values x 4 forms x 4 seams)");
}

#[test]
fn a_labelled_credential_word_with_a_non_id_value_is_unchanged() {
    // The same labels with a value that is not an id's shape: the prose guard
    // decides exactly as before the fix - a lone word and a bare colon is
    // prose unless the value is quoted, an identifier-shaped key is an
    // assignment whatever the value, and the JSON walk does not read a lone
    // `token`, `secret` or `credential` field over a word as a credential
    // (`password` it always has). Measured over the same 9 words before and
    // after: 72 word rows, identical.
    for label in ["token", "secret", "credential"] {
        let bare = format!("{label}:hunter2xyz");
        assert_eq!(redact(&bare).text, bare, "the prose guard moved: {bare}");
        let prose = format!("{label}: the parser emits one per line");
        assert_eq!(redact(&prose).text, prose);
        let yaml = format!("{label}: \"hunter2xyz\"");
        let out = redact(&yaml);
        assert!(
            !out.text.contains("hunter2xyz"),
            "the quoted form: {}",
            out.text
        );
        let json = format!(r#"{{"{label}":"hunter2xyz"}}"#);
        assert_eq!(
            redact_json(&json).text,
            json,
            "a lone word over a word became key evidence: {}",
            redact_json(&json).text
        );
    }
    // `password:` stays prose on the flat transcript seam, as before.
    assert_eq!(redact("password:hunter2xyz").text, "password:hunter2xyz");
    let out = redact("api_key:hunter2xyz");
    assert!(
        out.counts.total() >= 1,
        "an identifier-shaped key: {}",
        out.text
    );
    let out = redact("token=hunter2xyz");
    assert!(out.counts.total() >= 1, "the equals form: {}", out.text);
    // And a credential key that is not a credential word is not moved either.
    let count = r#"{"token_count":"local_organization_000000DSl7KYOs2ASeEz4Z9ws6YaG"}"#;
    assert_eq!(redact_json(count).text, count);
    let key = r#"{"key":"local_organization_000000DSl7KYOs2ASeEz4Z9ws6YaG"}"#;
    assert_eq!(redact_json(key).text, key);
    println!("NON_ID_LABELLED_ROWS_UNCHANGED=72 word rows + 3 json rows");
}

/// The six entries a JSON tool result reaches: the flat seams, both auto
/// dispatches and both walks.
fn six_entries(text: &str) -> Vec<(&'static str, conduit_redact::Redacted)> {
    vec![
        ("output", redact_output(text)),
        ("transcript", redact(text)),
        ("output_auto", redact_output_auto(text)),
        ("auto", redact_auto(text)),
        ("output_json", redact_output_json(text)),
        ("json", redact_json(text)),
    ]
}

#[test]
fn the_fork_s_capability_tokens_are_the_token_class() {
    // Review R2-3: the fork mints KSUID-shaped credentials. `ait` is the
    // connected agent's session token
    // (`modules/agent/process/src/services/connected-agent-long-poll.service.ts:126`,
    // `const token = generate(AGENT_INSTANCE_TOKEN_KSUID_RESOURCE).toString()`
    // saved as the session's `token`); `invite` is the invite code carried as
    // the capability in `/invite/accept?inviteCode=<code>`
    // (`modules/organization/process/src/features/invite/services/invite-creation.service.ts:225`,
    // `rules/invite-link.rules.ts:7`). Both names sat in `resources.ts`, so the
    // id allowlist exempted them from #30 on and a bare `local_ait_<29>` - a
    // live session token - was kept on every entry at main and at 1742193d.
    // The two names are out of the allowlist and the credential layer names
    // them, whatever their entropy - which matters, because most payloads
    // behind them are too quiet for the entropy layer: counted below.
    let quiet = encode(payload(0).to_vec(), 29);
    let (_, loud_id) = loudest_behind("local_ait_").expect("a loud ait payload");
    let loud = loud_id
        .rsplit_once('_')
        .expect("prefix_encoded")
        .1
        .to_string();
    assert!(shannon(&loud_id) > ENTROPY_THRESHOLD);
    let mut quiet_behind = 0;
    let mut loud_behind = 0;
    for resource in ["ait", "invite"] {
        for prefix in ["", "local_", "e2e_"] {
            let mut loud_count = 0;
            for i in 0..200 {
                let id = format!("{prefix}{resource}_{}", encode(payload(i).to_vec(), 29));
                if shannon(&id) > ENTROPY_THRESHOLD {
                    loud_count += 1;
                }
            }
            println!(
                "{prefix}{resource}_<payload>: {loud_count} of 200 clear the entropy threshold (the entropy layer alone)"
            );
            loud_behind += loud_count;
            quiet_behind += 200 - loud_count;
        }
    }
    println!(
        "CAPABILITY_TOKEN_ENTROPY_ALONE={loud_behind} of 1200 loud, {quiet_behind} quiet; the rule replaces 1200 of 1200"
    );
    let mut redacted = 0;
    for resource in ["ait", "invite"] {
        for prefix in ["", "local_", "e2e_"] {
            for (name, suffix) in [("quiet", &quiet), ("loud", &loud)] {
                let id = format!("{prefix}{resource}_{suffix}");
                // Bare: the whole value goes, on every entry.
                for (entry, out) in six_entries(&id) {
                    assert_eq!(out.text, PLACEHOLDER, "bare {id} on {entry} ({name})");
                    assert_eq!(out.counts.total(), 1, "bare {id} on {entry}");
                    redacted += 1;
                }
                // Labelled, in a compound, in a link, under a key that names
                // it and under one that does not.
                let session = format!("{{\"sessionToken\":\"{id}\"}}");
                let code = format!("{{\"inviteCode\":\"{id}\"}}");
                let url = format!(
                    "{{\"url\":\"https://app.example/invite/accept?inviteCode={id}&next=/x\"}}"
                );
                for text in [
                    format!("token:{id}"),
                    format!("Bearer {id}"),
                    format!("Cookie: session={id}; Path=/"),
                    format!("connected:{id}:ready"),
                    format!("/invite/accept?inviteCode={id}&next=/x"),
                    format!("x.{id}.y"),
                    session,
                    code,
                    url,
                ] {
                    for (entry, out) in six_entries(&text) {
                        assert!(
                            !out.text.contains(&id),
                            "{entry} ({name}) {text}: {}",
                            out.text
                        );
                        assert!(out.text.contains(PLACEHOLDER), "{entry} ({name}) {text}");
                        redacted += 1;
                    }
                }
            }
        }
    }
    // The link keeps everything but the capability.
    let out = redact_output_json(&format!(
        r#"{{"url":"https://app.example/invite/accept?inviteCode=local_invite_{quiet}&next=/x"}}"#
    ));
    assert!(
        out.text
            .contains("https://app.example/invite/accept?inviteCode=[REDACTED]&next=/x"),
        "{}",
        out.text
    );
    println!(
        "CAPABILITY_TOKEN_REDACTED={redacted} of 720 (2 resources x 3 environments x quiet and loud x bare + 9 contexts x 6 entries)"
    );
}

#[test]
fn a_camel_case_credential_key_is_read_by_every_walk() {
    // Review R2-1: the labelled-id clause lower-cased the key before a
    // segmenter that splits the humps itself, so `accessToken` arrived as one
    // segment and {"accessToken":<id>} was kept on both walks and both autos
    // while the flat seam replaced it - and telos-hook routes JSON through the
    // walk. Unmangled, the humps split. R2-2 (a camelCase key over a non-id
    // value, pre-existing) stays a follow-up.
    let id = local_id("organization", 0);
    let mut redacted = 0;
    for key in [
        "accessToken",
        "sessionToken",
        "refreshToken",
        "authToken",
        "AuthToken",
    ] {
        let text = format!(r#"{{"{key}":"{id}"}}"#);
        for (entry, out) in six_entries(&text) {
            assert!(!out.text.contains(&id), "{entry} {key}: {}", out.text);
            assert!(out.text.contains(PLACEHOLDER), "{entry} {key}");
            redacted += 1;
        }
        // Still JSON, still the same key.
        let parsed = redact_output_json(&text);
        let value: serde_json::Value = serde_json::from_str(&parsed.text).expect("still JSON");
        assert_eq!(value[key], serde_json::json!(PLACEHOLDER), "{key}");
    }
    for key in ["tokenId", "tokenCount", "invitedBy", "ref", "session"] {
        let text = format!(r#"{{"{key}":"{id}"}}"#);
        for (entry, out) in six_entries(&text) {
            let value: serde_json::Value = serde_json::from_str(&out.text).expect("still JSON");
            assert_eq!(
                value[key],
                serde_json::json!(id),
                "{entry} {key}: {}",
                out.text
            );
        }
    }
    println!(
        "CAMEL_CASE_KEY_REDACTED={redacted} of 30 (5 keys x 6 entries); 5 non-credential keys kept"
    );
}
