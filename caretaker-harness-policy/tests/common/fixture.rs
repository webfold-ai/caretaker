//! A fixture repository for the policy change path: a git repository that carries the committed artefact,
//! a stable signing key, a second key nobody trusts, and the merges that stand in for a forge's.
//!
//! Shared by the crate's unit tests (CI's `--lib` run) and its integration test, the way
//! `caretaker-bump/tests/common/` is: one body, called from both places.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use caretaker_domain::harness_policy::PolicyActor;
use caretaker_domain::identifier::GitSha;
use caretaker_evidence::verify::{PublicKey, Verifier};
use caretaker_evidence::Signer;
use caretaker_harness_policy::PolicyPaths;

/// The committed artefact.
pub const ARTEFACT: &str = include_str!("../../../policy/harness-policy.toml");

pub const POLICY: &str = "policy/harness-policy.toml";

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub paths: PolicyPaths,
    pub signer: Signer,
    /// A second key no record is signed with and no verifier trusts.
    pub other: Signer,
    pub trusted: Verifier,
    pub actor: PolicyActor,
    changes: u32,
}

impl Fixture {
    /// A repository on `main` whose first commit added the artefact (a direct commit: unreviewed).
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = PolicyPaths::new(dir.path());
        std::fs::create_dir_all(dir.path().join("policy")).unwrap();
        std::fs::write(paths.policy_file(), ARTEFACT).unwrap();
        let signer = Signer::from_seed_hex(&format!("{}01", "ab".repeat(31))).unwrap();
        let other = Signer::from_seed_hex(&format!("{}02", "ab".repeat(31))).unwrap();
        let trusted = Verifier::new(vec![PublicKey {
            key_id: signer.signing_key_id().to_owned(),
            raw: *signer.public_key(),
        }]);
        let fx = Self {
            dir,
            paths,
            signer,
            other,
            trusted,
            actor: "service:policy-evaluator".parse().unwrap(),
            changes: 0,
        };
        fx.git(&["init", "-q", "-b", "main"]);
        fx.git(&["add", "."]);
        fx.git(&[
            "commit",
            "-q",
            "-m",
            "chore(policy): add the harness policy artefact",
        ]);
        fx
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn git(&self, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn head(&self) -> GitSha {
        GitSha::new(self.git(&["rev-parse", "HEAD"]).trim())
    }

    pub fn artefact(&self) -> String {
        std::fs::read_to_string(self.paths.policy_file()).unwrap()
    }

    pub fn write_artefact(&self, text: &str) {
        std::fs::write(self.paths.policy_file(), text).unwrap();
    }

    /// The artefact with its `measured` date moved: a change that keeps the document valid.
    pub fn changed(&self, bump: u32) -> String {
        let day = 17 + bump;
        ARTEFACT.replacen(
            "measured = \"2026-12-17\"",
            &format!("measured = \"2026-12-{day:02}\""),
            1,
        )
    }

    fn next_change(&mut self) -> String {
        self.changes += 1;
        let text = self.changed(self.changes);
        self.write_artefact(&text);
        text
    }

    /// A commit straight on the current branch: a direct push, reviewed by nobody.
    pub fn direct_push(&mut self, subject: &str) -> GitSha {
        self.next_change();
        self.git(&["commit", "-q", "-am", subject]);
        self.head()
    }

    /// A pull request merged with a merge commit: a branch, a commit, `git merge --no-ff`.
    pub fn pr_merge(&mut self, number: u32) -> GitSha {
        let branch = format!("change-{number}");
        self.git(&["checkout", "-q", "-b", &branch]);
        self.next_change();
        self.git(&["add", POLICY]);
        self.git(&["commit", "-q", "-m", "feat(policy): move the measured date"]);
        self.git(&["checkout", "-q", "main"]);
        self.git(&[
            "merge",
            "--no-ff",
            "-q",
            "-m",
            &format!("Merge pull request #{number} from someone/{branch}"),
            &branch,
        ]);
        self.head()
    }

    /// A pull request merged by squash: one commit whose subject ends in the number.
    pub fn squash_merge(&mut self, number: u32) -> GitSha {
        self.direct_push(&format!("feat(policy): move the measured date (#{number})"))
    }

    pub fn evidence_file(&self) -> PathBuf {
        self.paths.evidence_file()
    }

    pub fn applied_copies(&self) -> Vec<String> {
        list(&self.paths.applied_dir())
    }

    pub fn signed_copies(&self) -> Vec<String> {
        list(&self.paths.signed_dir())
    }

    pub fn receipts(&self) -> Vec<String> {
        list(&self.paths.receipts_dir())
    }
}

fn list(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort_unstable();
    names
}
