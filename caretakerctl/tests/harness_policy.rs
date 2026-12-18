//! `caretakerctl policy check | sign | apply | show | load` (the harness policy artefact; Operately T3):
//! the change path through the real binary, on a real git fixture, with real keys. The negative controls
//! here are the CLI half of the ones in `caretaker-harness-policy/src/apply.rs`: each is an exit code and a
//! recorded refusal. Real processes (`CARGO_BIN_EXE_caretakerctl`), no network.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use caretaker_domain::harness_policy::HARNESS_POLICY_PATH;
use caretaker_harness_policy::record::well_formed_digest;

#[path = "../../caretaker-harness-policy/tests/common/fixture.rs"]
mod fixture;

use fixture::{Fixture, StandInGh};

/// 64 hex characters: 31 `ab` pairs and a distinguishing `01`.
fn seed(pair: &str) -> String {
    format!("{}{pair}", "ab".repeat(31))
}

/// A fixture repository (with a GitHub origin) plus the files the CLI needs: a stand-in `gh` on `PATH`
/// (the binary asks the forge on every sign and apply), a 0600 seed file and a directory of trusted PEMs,
/// written by the binary's own `evidence pubkey`.
struct Cli {
    fx: Fixture,
    gh: StandInGh,
    seed_file: PathBuf,
    keys_dir: PathBuf,
}

fn cli() -> Cli {
    let fx = Fixture::new();
    fx.add_github_origin();
    let gh = StandInGh::install(fx.root());
    let seed_file = fx.root().join("policy-signing.seed");
    std::fs::write(&seed_file, format!("{}\n", seed("01"))).unwrap();
    std::fs::set_permissions(&seed_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let keys_dir = fx.root().join("keys");
    let out = ctl(
        &[
            "evidence",
            "pubkey",
            "--signing-key-file",
            seed_file.to_str().unwrap(),
            "--keys-dir",
            keys_dir.to_str().unwrap(),
        ],
        fx.root(),
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Cli {
        fx,
        gh,
        seed_file,
        keys_dir,
    }
}

fn ctl(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json(out: &Output) -> serde_json::Value {
    let text = stdout(out);
    let at = find_json(&text);
    assert!(
        at.is_some(),
        "no JSON object in stdout:\n{text}\nstderr:\n{}",
        stderr(out)
    );
    serde_json::from_str(at.unwrap_or_default()).unwrap()
}

/// The first `{` that starts a line: tracing goes to stderr, stdout carries only the command's JSON.
fn find_json(text: &str) -> Option<&str> {
    let at = text
        .find("\n{")
        .map(|i| i + 1)
        .or_else(|| text.starts_with('{').then_some(0))?;
    Some(&text[at..])
}

impl Cli {
    fn policy(&self, args: &[&str]) -> Output {
        let mut full = vec!["policy"];
        full.extend_from_slice(args);
        full.extend_from_slice(&["--repo", self.fx.root().to_str().unwrap()]);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_caretakerctl"));
        cmd.args(&full).current_dir(self.fx.root());
        for (k, v) in self.gh.env() {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    /// The forge's answer for a reviewed change: pull request `n` merged at the fixture's HEAD, its head
    /// holding the artefact's blob, approved by `reviewer-one` (review 11).
    fn reviewed(&self, n: u32) {
        self.gh.merged_pull(self.fx.root(), n, "someone");
        self.gh.artefact_file(self.fx.root(), None);
        self.gh
            .reviews(r#"[{"id":11,"state":"APPROVED","user":{"login":"reviewer-one"},"commit_id":"x"}]"#);
    }

    fn sign(&self) -> Output {
        self.policy(&[
            "sign",
            "--principal",
            "service:policy-evaluator",
            "--signing-key-file",
            self.seed_file.to_str().unwrap(),
        ])
    }

    fn apply(&self) -> Output {
        self.policy(&[
            "apply",
            "--principal",
            "service:policy-evaluator",
            "--signing-key-file",
            self.seed_file.to_str().unwrap(),
            "--keys-dir",
            self.keys_dir.to_str().unwrap(),
        ])
    }
}

#[test]
fn policy_check_passes_on_the_committed_artefact_and_refuses_a_broken_one() {
    let out = ctl(
        &[
            "policy",
            "check",
            "--repo",
            concat!(env!("CARGO_MANIFEST_DIR"), "/.."),
        ],
        Path::new("."),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let v = json(&out);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["path"], HARNESS_POLICY_PATH);
    assert!(v["checks"].as_array().is_some_and(|c| c.len() >= 15), "{v}");

    let c = cli();
    c.fx.write_artefact("max_rounds = 1\nschema = \"nope\"\n");
    let out = c.policy(&["check"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let v = json(&out);
    assert_eq!(v["ok"], false);
    assert_eq!(v["findings"][0]["code"], "schema-invalid", "{v}");
}

#[test]
fn the_round_trip_through_the_real_binary() {
    let mut c = cli();
    c.fx.pr_merge(1);
    c.reviewed(1);
    let out = c.policy(&["check"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = c.sign();
    assert!(out.status.success(), "{}\n{}", stdout(&out), stderr(&out));
    let signed = json(&out);
    assert_eq!(signed["outcome"], "signed", "{signed}");
    assert_eq!(signed["steps"].as_array().unwrap().len(), 7, "{signed}");

    let out = c.apply();
    assert!(out.status.success(), "{}\n{}", stdout(&out), stderr(&out));
    let applied = json(&out);
    assert_eq!(applied["outcome"], "applied", "{applied}");
    let receipt = applied["receipt_id"].as_str().unwrap().to_owned();
    let digest = applied["policy_digest"].as_str().unwrap().to_owned();

    let out = c.policy(&[
        "show",
        "--receipt",
        &receipt,
        "--keys-dir",
        c.keys_dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}\n{}", stdout(&out), stderr(&out));
    let shown = json(&out);
    assert_eq!(shown["ok"], true, "{shown}");
    assert_eq!(shown["chain"]["links"].as_array().unwrap().len(), 2, "{shown}");
    assert!(shown["chain"]["links"][1]["signature"]
        .as_str()
        .unwrap()
        .starts_with("verified (key ml-dsa-87:"));

    let out = c.policy(&[
        "load",
        "--digest",
        &digest,
        "--keys-dir",
        c.keys_dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}\n{}", stdout(&out), stderr(&out));
    let loaded = json(&out);
    assert_eq!(
        loaded["document"]["schema"], "caretaker/harness-policy",
        "{loaded}"
    );
    assert_eq!(loaded["policy_digest"], digest);
    assert_eq!(loaded["receipt_id"], receipt);
    assert_eq!(c.fx.applied_copies().len(), 1);
    assert_eq!(c.fx.receipts().len(), 2, "one receipt per command");
}

#[test]
fn an_unreviewed_change_is_refused_and_the_refusal_is_recorded() {
    let mut c = cli();
    c.fx.direct_push("feat(policy): edit by hand");
    let out = c.sign();
    assert_eq!(out.status.code(), Some(2), "{}\n{}", stdout(&out), stderr(&out));
    let receipt = json(&out);
    assert_eq!(receipt["outcome"], "refused", "{receipt}");
    assert_eq!(receipt["reason"], "unreviewed-change", "{receipt}");
    assert!(
        receipt["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["stage"] == "review" && s["status"] == "refused"),
        "{receipt}"
    );
    let evidence = std::fs::read_to_string(c.fx.evidence_file()).unwrap();
    let line = evidence.lines().next().unwrap();
    assert!(
        line.starts_with("{\"kind\":\"policy_apply\"")
            && line.contains("\"outcome\":\"refused\"")
            && line.contains("\"reason\":\"unreviewed-change\""),
        "{line}"
    );
    assert!(
        line.contains("\"signature\":\"") && !line.contains("\"signature\":\"\""),
        "the refusal is signed: {line}"
    );
    let out = c.apply();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out)["reason"], "unreviewed-change");
    assert!(c.fx.applied_copies().is_empty());
    assert!(c.fx.signed_copies().is_empty());
}

#[test]
fn an_unsigned_record_is_refused_at_apply() {
    let mut c = cli();
    c.fx.pr_merge(1);
    c.reviewed(1);
    let out = c.apply();
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert_eq!(json(&out)["reason"], "unsigned-record");
    assert!(c.fx.applied_copies().is_empty());
    // Signed under a key the keys directory does not hold.
    let other_seed = c.fx.root().join("other.seed");
    std::fs::write(&other_seed, format!("{}\n", seed("02"))).unwrap();
    std::fs::set_permissions(&other_seed, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = c.policy(&[
        "sign",
        "--principal",
        "service:policy-evaluator",
        "--signing-key-file",
        other_seed.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", stdout(&out));
    let out = c.apply();
    assert_eq!(json(&out)["reason"], "unknown-signing-key", "{}", stdout(&out));
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_tampered_copy_is_named_by_byte_at_read_back() {
    let mut c = cli();
    c.fx.pr_merge(1);
    c.reviewed(1);
    assert!(c.sign().status.success());
    let applied = json(&c.apply());
    assert_eq!(applied["outcome"], "applied", "{applied}");
    let receipt = applied["receipt_id"].as_str().unwrap().to_owned();
    let digest = applied["policy_digest"].as_str().unwrap().to_owned();
    let hex = well_formed_digest(&digest).unwrap().hex().unwrap().to_owned();
    let copy =
        c.fx.root()
            .join(".caretaker/policy/applied")
            .join(format!("{hex}.toml"));
    let bytes = std::fs::read(&copy).unwrap();
    let at = bytes.iter().position(|b| *b == b'1').unwrap();
    let mut altered = bytes.clone();
    altered[at] = b'7';
    std::fs::write(&copy, &altered).unwrap();

    let out = c.policy(&[
        "show",
        "--receipt",
        &receipt,
        "--keys-dir",
        c.keys_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    let shown = json(&out);
    assert_eq!(shown["ok"], false, "{shown}");
    assert_eq!(shown["tamper"]["offset"], at as u64, "{shown}");
    assert_eq!(shown["tamper"]["expected"], 49);
    assert_eq!(shown["tamper"]["actual"], 55);

    let out = c.policy(&[
        "load",
        "--digest",
        &digest,
        "--keys-dir",
        c.keys_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("tampered-artefact") && stderr(&out).contains(&format!("at byte {at}")),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_digest_never_applied_and_a_missing_key_file_are_refused_by_name() {
    let mut c = cli();
    let d = format!("sha256:{}", "00".repeat(32));
    let out = c.policy(&["load", "--digest", &d, "--keys-dir", c.keys_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("not-applied"), "{}", stderr(&out));
    let out = c.policy(&[
        "load",
        "--digest",
        "sha256:zz",
        "--keys-dir",
        c.keys_dir.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a malformed digest is an argument error"
    );
    c.fx.pr_merge(1);
    c.reviewed(1);
    let out = c.policy(&[
        "apply",
        "--principal",
        "service:policy-evaluator",
        "--keys-dir",
        c.keys_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("signing-key-file"), "{}", stderr(&out));
    assert!(c.fx.receipts().is_empty(), "nothing ran, nothing was recorded");
    let out = c.policy(&[
        "apply",
        "--principal",
        "nobody",
        "--signing-key-file",
        c.seed_file.to_str().unwrap(),
        "--keys-dir",
        c.keys_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(c.fx.receipts().is_empty());
}

#[test]
fn policy_keygen_writes_an_owner_only_private_key_and_prints_only_the_public_half() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let private = keys.join("policy.seed");
    let public = keys.join("policy.pub");
    let out = ctl(
        &[
            "policy",
            "keygen",
            "--private-key-file",
            private.to_str().unwrap(),
            "--public-key-file",
            public.to_str().unwrap(),
        ],
        dir.path(),
    );
    assert!(out.status.success(), "{}", stderr(&out));

    let seed = std::fs::read_to_string(&private).unwrap();
    let seed = seed.trim();
    assert_eq!(seed.len(), 64, "a 32-byte ML-DSA-87 seed in hex");
    assert!(seed.bytes().all(|b| b.is_ascii_hexdigit()));
    let mode = std::fs::metadata(&private).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o400, "the private key is owner-read only");

    let printed = stdout(&out);
    assert!(
        !printed.contains(seed),
        "the private seed must never reach stdout:\n{printed}"
    );
    assert!(printed.contains("BEGIN ML-DSA-87 PUBLIC KEY"), "{printed}");
    assert!(printed.contains("END ML-DSA-87 PUBLIC KEY"), "{printed}");
    assert_eq!(
        printed.trim(),
        std::fs::read_to_string(&public).unwrap().trim(),
        "what is printed is what the anchor reads"
    );
    assert!(
        stderr(&out).contains("key id: ml-dsa-87:"),
        "the key id names the algorithm: {}",
        stderr(&out)
    );

    // A key is never overwritten.
    let again = ctl(
        &[
            "policy",
            "keygen",
            "--private-key-file",
            private.to_str().unwrap(),
            "--public-key-file",
            public.to_str().unwrap(),
        ],
        dir.path(),
    );
    assert!(!again.status.success(), "an existing key must not be replaced");

    // And never written inside a repository.
    std::fs::create_dir_all(dir.path().join("repo/.git")).unwrap();
    let in_repo = dir.path().join("repo/policy.seed");
    let refused = ctl(
        &[
            "policy",
            "keygen",
            "--private-key-file",
            in_repo.to_str().unwrap(),
        ],
        dir.path(),
    );
    assert!(!refused.status.success());
    assert!(!in_repo.exists(), "a refused key leaves no file behind");
    assert!(
        stderr(&refused).contains("git working tree"),
        "{}",
        stderr(&refused)
    );
}
