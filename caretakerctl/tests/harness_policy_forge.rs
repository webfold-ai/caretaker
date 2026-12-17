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
//!
//! G3 of round 2 (PR comment 7817325308), the last three tests: GitHub pages a list, 30 items by default,
//! and this pull request's own file list is 45 files with the artefact at the 32nd, so a proof that read one
//! page refused its own merge ("did not change the artefact"). Every list is now read to its last page, and a
//! next page that cannot be read is `review-unverifiable`: a list is either whole or an error, and a first
//! page alone is never taken for it. Red-then-green: 0 of 3 against the binary at `bd404e6`, 3 of 3 after.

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

/// `count` files of a pull request that are not the artefact, each with a blob of its own.
fn other_files(count: usize, first: usize) -> String {
    let items: Vec<String> = (first..first + count)
        .map(|i| format!(r#"{{"filename":"src/file_{i}.rs","sha":"{:040x}"}}"#, i))
        .collect();
    format!("[{}]", items.join(","))
}

/// The artefact's entry, as the stand-in writes it for a pull request whose head holds it.
fn artefact_entry(c: &Cli) -> String {
    c.gh.artefact_file(c.fx.root(), None);
    let whole = std::fs::read_to_string(c.gh.answers.join("files.json")).unwrap();
    whole
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned()
}

/// `count` reviews that approve nothing.
fn commented_reviews(count: usize) -> String {
    let items: Vec<String> = (0..count)
        .map(|i| {
            format!(r#"{{"id":{i},"state":"COMMENTED","user":{{"login":"commenter-{i}"}},"commit_id":"x"}}"#)
        })
        .collect();
    format!("[{}]", items.join(","))
}

const APPROVAL: &str = r#"{"id":11,"state":"APPROVED","user":{"login":"reviewer-one"},"commit_id":"x"}"#;

#[test]
fn a_pull_request_with_more_files_than_one_page_is_read_to_its_last_page() {
    let mut c = cli();
    c.fx.pr_merge(12);
    c.gh.merged_pull(c.fx.root(), 12, "someone");
    let artefact = artefact_entry(&c);
    let rest = other_files(14, 30);
    let rest = rest.trim_start_matches('[').trim_end_matches(']');
    // Thirty other files, then the artefact and the rest: the artefact is the 31st file, past GitHub's
    // default page. The approval is the 31st review too.
    c.gh.pages("files", &[&other_files(30, 0), &format!("[{artefact},{rest}]")]);
    c.gh.pages("reviews", &[&commented_reviews(30), &format!("[{APPROVAL}]")]);
    let out = c.sign();
    assert!(
        out.status.success(),
        "refused a pull request whose artefact and approval are past the first page:\n{}",
        stdout(&out)
    );
    assert_eq!(json(&out)["outcome"], "signed");
    let last = evidence(&c.fx).last().cloned().unwrap();
    assert_eq!(
        (
            last["review_basis"].as_str(),
            last["pr_number"].as_str(),
            last["pr_reviewer"].as_str()
        ),
        (Some("pull-request-approval"), Some("12"), Some("reviewer-one")),
        "{last}"
    );
    // Every ask the proof made was paged: the three lists, each with --paginate and a 100-item page.
    let calls = c.gh.calls();
    assert_eq!(calls.len(), 3, "{calls:#?}");
    for (call, list) in calls.iter().zip(["/pulls?", "/files?", "/reviews?"]) {
        assert!(
            call.starts_with("api --paginate ") && call.ends_with(&format!("{list}per_page=100")),
            "{call}"
        );
    }
    let out = c.apply();
    assert!(out.status.success(), "{}", stdout(&out));
    assert_eq!(json(&out)["outcome"], "applied");
    assert_eq!(c.fx.applied_copies().len(), 1);
}

#[test]
fn a_first_page_alone_is_never_trusted_when_the_next_page_cannot_be_read() {
    // Negative control: the first page holds the artefact with the right blob, so a proof that took a
    // truncated first page for the list would sign. The second page cannot be read: the list is not whole,
    // so the forge could not be asked, and the refusal says so.
    let mut c = cli();
    c.fx.pr_merge(13);
    c.gh.merged_pull(c.fx.root(), 13, "someone");
    let artefact = artefact_entry(&c);
    c.gh.pages("files", &[&format!("[{artefact}]"), &other_files(14, 30)]);
    c.gh.next_unreachable("files");
    c.gh.reviews(&format!("[{APPROVAL}]"));
    let out = c.sign();
    assert_eq!(
        out.status.code(),
        Some(2),
        "signed on a first page whose next page could not be read:\n{}",
        stdout(&out)
    );
    assert_eq!(json(&out)["reason"], "review-unverifiable");
    let last = evidence(&c.fx).last().cloned().unwrap();
    assert_eq!(
        (
            last["outcome"].as_str(),
            last["reason"].as_str(),
            last["review_basis"].as_str()
        ),
        (Some("refused"), Some("review-unverifiable"), Some("unverifiable")),
        "{last}"
    );
    assert!(last["detail"].as_str().unwrap().contains("502"), "{last}");
    assert!(c.fx.signed_copies().is_empty() && c.fx.applied_copies().is_empty());
    let out = c.apply();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out)["reason"], "review-unverifiable");
    assert!(c.fx.applied_copies().is_empty());
}

#[test]
fn an_unreachable_next_page_is_unverifiable_not_unreviewed() {
    // The artefact is on the second page and that page cannot be read. The refusal is "could not be asked",
    // never "did not change the artefact": the proof does not know that, and must not say it.
    let mut c = cli();
    c.fx.pr_merge(14);
    c.gh.merged_pull(c.fx.root(), 14, "someone");
    let artefact = artefact_entry(&c);
    c.gh.pages("files", &[&other_files(30, 0), &format!("[{artefact}]")]);
    c.gh.next_unreachable("files");
    c.gh.reviews(&format!("[{APPROVAL}]"));
    let out = c.sign();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json(&out)["reason"], "review-unverifiable", "{}", stdout(&out));
    let last = evidence(&c.fx).last().cloned().unwrap();
    assert_eq!(last["review_basis"], "unverifiable", "{last}");
    assert!(c.fx.signed_copies().is_empty() && c.fx.applied_copies().is_empty());
}
