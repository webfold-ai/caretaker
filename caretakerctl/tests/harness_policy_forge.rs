//! G1 of the independent review (PR comment 7812687173), driven through the real binary with a stand-in `gh`
//! on `PATH` and no network: the review proof comes from the forge. A commit whose subject merely ends in
//! `(#N)`, a local `--no-ff` merge, a merged pull request nobody but its author approved, an unmerged pull
//! request and a merge whose tree is not the pull request's head are each refused, the refusal recorded; a
//! merged pull request approved by someone other than its author is signed and applied with the basis
//! (the pull request, its merge commit, the reviewer, the review) inside the SIGNED record. An unreachable
//! API, or a token without the scope, refuses too: fail closed.
//!
//! Red-then-green: 0 of 6 against the binary at `5b7033a` (it signed the forged subject, the local merge and
//! the unreviewed pull request, and never asked the forge), 6 of 6 after.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output};

#[path = "../../caretaker-harness-policy/tests/common/fixture.rs"]
mod fixture;

use fixture::{Fixture, StandInGh};

const ACTOR: &str = "service:policy-evaluator";

/// The fixture (with a GitHub origin), the stand-in `gh`, a 0600 seed and a keys directory.
struct Cli {
    fx: Fixture,
    gh: StandInGh,
    seed_file: PathBuf,
    keys_dir: PathBuf,
}

/// 64 hex characters: 31 `ab` pairs and a distinguishing `01`.
fn seed(pair: &str) -> String {
    format!("{}{pair}", "ab".repeat(31))
}

fn cli() -> Cli {
    let fx = Fixture::new();
    fx.add_github_origin();
    let gh = StandInGh::install(fx.root());
    let seed_file = fx.root().join("policy-signing.seed");
    std::fs::write(&seed_file, format!("{}\n", seed("01"))).unwrap();
    set_mode(&seed_file, 0o600);
    let keys_dir = fx.root().join("keys");
    let out = Process::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .args([
            "evidence",
            "pubkey",
            "--signing-key-file",
            seed_file.to_str().unwrap(),
            "--keys-dir",
            keys_dir.to_str().unwrap(),
        ])
        .current_dir(fx.root())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Cli {
        fx,
        gh,
        seed_file,
        keys_dir,
    }
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Cli {
    fn policy(&self, args: &[&str]) -> Output {
        let mut full = vec!["policy"];
        full.extend_from_slice(args);
        full.extend_from_slice(&["--repo", self.fx.root().to_str().unwrap()]);
        let mut cmd = Process::new(env!("CARGO_BIN_EXE_caretakerctl"));
        cmd.args(&full).current_dir(self.fx.root());
        for (k, v) in self.gh.env() {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    fn sign(&self) -> Output {
        self.policy(&[
            "sign",
            "--principal",
            ACTOR,
            "--signing-key-file",
            self.seed_file.to_str().unwrap(),
        ])
    }

    fn apply(&self) -> Output {
        self.policy(&[
            "apply",
            "--principal",
            ACTOR,
            "--signing-key-file",
            self.seed_file.to_str().unwrap(),
            "--keys-dir",
            self.keys_dir.to_str().unwrap(),
        ])
    }

    /// The forge's answer for a reviewed change: pull request `n` merged at HEAD, its head holding the
    /// artefact's blob, approved by `reviewer-one` (review 11).
    fn reviewed(&self, n: u32) {
        self.gh.merged_pull(self.fx.root(), n, "someone");
        self.gh.artefact_file(self.fx.root(), None);
        self.gh.reviews(r#"[{"id":11,"state":"APPROVED","user":{"login":"reviewer-one"},"commit_id":"x"},{"id":12,"state":"CHANGES_REQUESTED","user":{"login":"reviewer-two"},"commit_id":"x"}]"#);
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn json(out: &Output) -> serde_json::Value {
    let text = stdout(out);
    let at = text
        .find("\n{")
        .map(|i| i + 1)
        .or_else(|| text.starts_with('{').then_some(0));
    assert!(at.is_some(), "no JSON object in stdout:\n{text}");
    serde_json::from_str(&text[at.unwrap()..]).unwrap()
}

fn evidence(fx: &Fixture) -> Vec<serde_json::Value> {
    std::fs::read_to_string(fx.evidence_file())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn a_forged_subject_is_refused_at_sign_and_at_apply_and_the_refusal_is_recorded() {
    let mut c = cli();
    c.fx.direct_push("feat(policy): tighten a floor (#999)");
    let out = c.sign();
    assert_eq!(
        out.status.code(),
        Some(2),
        "signed a forged subject:\n{}",
        stdout(&out)
    );
    assert_eq!(json(&out)["reason"], "unreviewed-change");
    let last = evidence(&c.fx).last().cloned().unwrap();
    assert_eq!(
        (last["outcome"].as_str(), last["reason"].as_str()),
        (Some("refused"), Some("unreviewed-change"))
    );
    assert_eq!(
        (last["review_basis"].as_str(), last["pr_number"].as_str()),
        (Some("none"), Some("-")),
        "{last}"
    );
    let out = c.apply();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out)["reason"], "unreviewed-change");
    assert!(c.fx.applied_copies().is_empty() && c.fx.signed_copies().is_empty());
}

#[test]
fn a_local_no_ff_merge_is_refused() {
    let mut c = cli();
    c.fx.pr_merge(999);
    let out = c.sign();
    assert_eq!(
        out.status.code(),
        Some(2),
        "signed a local merge:\n{}",
        stdout(&out)
    );
    assert_eq!(json(&out)["reason"], "unreviewed-change");
    assert_eq!(c.apply().status.code(), Some(2));
    assert!(c.fx.applied_copies().is_empty());
}

#[test]
fn a_merged_pull_request_approved_by_someone_else_is_signed_and_applied_with_its_basis() {
    let mut c = cli();
    c.fx.pr_merge(7);
    c.reviewed(7);
    let out = c.sign();
    assert!(
        out.status.success(),
        "{}\n{}",
        stdout(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(json(&out)["outcome"], "signed");
    let head = c.fx.head();
    let last = evidence(&c.fx).last().cloned().unwrap();
    assert_eq!(last["review_basis"], "pull-request-approval", "{last}");
    assert_eq!(
        (last["pr_number"].as_str(), last["pr_merge_commit"].as_str()),
        (Some("7"), Some(head.as_str()))
    );
    assert_eq!(
        (last["pr_reviewer"].as_str(), last["pr_review_id"].as_str()),
        (Some("reviewer-one"), Some("11"))
    );
    assert!(
        last["signature"].as_str().is_some_and(|s| !s.is_empty()),
        "the basis is inside the SIGNED record: {last}"
    );
    let out = c.apply();
    assert!(out.status.success(), "{}", stdout(&out));
    assert_eq!(json(&out)["outcome"], "applied");
    assert_eq!(c.fx.applied_copies().len(), 1);
}

#[test]
fn a_merged_pull_request_nobody_but_its_author_approved_is_refused() {
    let mut c = cli();
    c.fx.pr_merge(8);
    c.reviewed(8);
    c.gh.reviews(r#"[{"id":21,"state":"APPROVED","user":{"login":"someone"},"commit_id":"x"}]"#);
    let out = c.sign();
    assert_eq!(
        out.status.code(),
        Some(2),
        "signed the author's own approval:\n{}",
        stdout(&out)
    );
    assert_eq!(json(&out)["reason"], "unreviewed-change");
    c.gh.reviews("[]");
    assert_eq!(c.sign().status.code(), Some(2));
    assert_eq!(c.apply().status.code(), Some(2));
    assert!(c.fx.applied_copies().is_empty());
}

#[test]
fn an_unreachable_api_is_refused_and_the_refusal_is_recorded() {
    let mut c = cli();
    c.fx.pr_merge(9);
    c.reviewed(9);
    c.gh.down();
    let out = c.sign();
    assert_eq!(
        out.status.code(),
        Some(2),
        "signed while the forge could not be asked:\n{}",
        stdout(&out)
    );
    assert_eq!(json(&out)["reason"], "review-unverifiable");
    let last = evidence(&c.fx).last().cloned().unwrap();
    assert_eq!(last["review_basis"], "unverifiable", "{last}");
    assert!(last["detail"].as_str().unwrap().contains("401"), "{last}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("review-unverifiable"));
    let out = c.apply();
    assert_eq!(json(&out)["reason"], "review-unverifiable");
    assert!(c.fx.applied_copies().is_empty() && c.fx.signed_copies().is_empty());
}

#[test]
fn an_unmerged_pull_request_and_a_merge_that_is_not_its_head_are_refused() {
    let mut c = cli();
    c.fx.pr_merge(10);
    c.gh.open_pull(10, "someone");
    c.gh.artefact_file(c.fx.root(), None);
    c.gh.reviews(r#"[{"id":41,"state":"APPROVED","user":{"login":"reviewer-one"},"commit_id":"x"}]"#);
    let out = c.sign();
    assert_eq!(
        json(&out)["reason"],
        "unreviewed-change",
        "signed an unmerged pull request: {out:?}"
    );
    c.reviewed(10);
    c.gh.artefact_file(c.fx.root(), Some(&"0".repeat(40)));
    let out = c.sign();
    assert_eq!(
        json(&out)["reason"],
        "unreviewed-change",
        "signed a merge whose tree is not the head: {out:?}"
    );
    assert_eq!(c.apply().status.code(), Some(2));
    assert!(c.fx.applied_copies().is_empty());
}
