//! The review proof: what `git` says about the last commit that touched the artefact.
//!
//! A change is reviewed when that commit is a forge's merge of a pull request or a merge request:
//!
//! * a **merge commit** (two or more parents);
//! * a subject that **ends in a pull-request number**, `(#N)`: what GitHub, Gitea and Bitbucket write for a
//!   squash merge or a rebase merge;
//! * a body that carries a **merge-request reference**, `See merge request <project>!N`: what GitLab writes.
//!
//! Anything else is a direct push. A hand-written subject can claim any of the three, which is the stated
//! limit of an offline check: the forge's branch protection is the server-side control.

use std::path::Path;

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::{artefact_digest, ReviewBasis, ReviewProof};
use caretaker_domain::identifier::GitSha;
use tracing::instrument;

use crate::{git, EngineError};

/// The proof for `path` in `repo`: the commit, its parent count, its subject and the basis the judgement
/// rests on. A path no commit touches (untracked) is a proof with no commit and no basis.
///
/// `--first-parent`: the change as it landed on the base branch. Without it `git log -- <path>` simplifies
/// history and skips a `--no-ff` merge commit that is tree-identical to its merged side, reading a merged pull
/// request as its branch commit (measured: a merge commit came back as one parent, basis none).
#[instrument(err, skip_all, fields(repo = %repo.display(), path))]
pub fn review_proof(repo: &Path, path: &str) -> Result<ReviewProof, EngineError> {
    let out = git::run(
        repo,
        &[
            "log",
            "-1",
            "--first-parent",
            "--format=%H%x00%P%x00%s%x00%b",
            "--",
            path,
        ],
    )?;
    let mut parts = out.split('\0');
    let sha = parts.next().unwrap_or_default().trim();
    if sha.is_empty() {
        return Ok(ReviewProof {
            commit: None,
            parents: 0,
            subject: String::new(),
            basis: ReviewBasis::None,
        });
    }
    let parents = parts.next().unwrap_or_default().split_whitespace().count();
    let subject = parts.next().unwrap_or_default().trim().to_owned();
    let body = parts.next().unwrap_or_default().trim().to_owned();
    let basis = if parents >= 2 {
        ReviewBasis::MergeCommit
    } else if ends_with_pull_request_number(&subject) {
        ReviewBasis::PullRequestReference
    } else if has_merge_request_reference(&body) {
        ReviewBasis::MergeRequestReference
    } else {
        ReviewBasis::None
    };
    Ok(ReviewProof {
        commit: Some(GitSha::new(sha)),
        parents,
        subject,
        basis,
    })
}

/// Does the subject end in `(#N)`? `feat(policy): add a pool (#12)` does; `fix #12` and `(#12) revert` do not.
fn ends_with_pull_request_number(subject: &str) -> bool {
    let Some(inner) = subject.trim_end().strip_suffix(')') else {
        return false;
    };
    let Some(at) = inner.rfind("(#") else { return false };
    let digits = &inner[at + 2..];
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Does the body carry a merge-request reference: "merge request" and `!<digits>`?
fn has_merge_request_reference(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("merge request")
        && lower
            .bytes()
            .zip(lower.bytes().skip(1))
            .any(|(a, b)| a == b'!' && b.is_ascii_digit())
}

/// Is the working-tree file the bytes the reviewed commit holds? `git diff <commit> -- <path>` is quiet when
/// they are the same, staged or not.
#[instrument(err, skip_all, fields(repo = %repo.display(), path))]
pub fn committed_bytes_match(repo: &Path, proof: &ReviewProof, path: &str) -> Result<bool, EngineError> {
    let Some(commit) = proof.commit.as_ref() else {
        return Ok(false);
    };
    git::status(repo, &["diff", "--quiet", commit.as_str(), "--", path])
}

/// The digest of the reviewed change: `git diff <commit>^1 <commit> -- <path>`, the first-parent diff of a
/// merge commit or the whole change of a squash commit. `None` when the diff is empty (a commit that did not
/// change the file after all).
#[instrument(err, skip_all, fields(repo = %repo.display(), path))]
pub fn diff_digest(repo: &Path, proof: &ReviewProof, path: &str) -> Result<Option<Digest>, EngineError> {
    let Some(commit) = proof.commit.as_ref() else {
        return Ok(None);
    };
    let base = git::run(repo, &["rev-parse", &format!("{}^1", commit.as_str())])?;
    let base = base.trim();
    let patch = git::run(repo, &["diff", base, commit.as_str(), "--", path])?;
    Ok((!patch.is_empty()).then(|| artefact_digest(patch.as_bytes())))
}

/// The origin URL of `repo`, when it has one. An evidence record names the repository by it; never a credential.
#[instrument(err, skip_all, fields(repo = %repo.display()))]
pub fn origin(repo: &Path) -> Result<Option<String>, EngineError> {
    let url = match git::run(repo, &["remote", "get-url", "origin"]) {
        Ok(out) => out,
        // A repository with no remote named origin has none: not a failure, an absence.
        Err(EngineError::Git { ref message, .. }) if message.contains("No such remote") => return Ok(None),
        Err(e) => return Err(e),
    };
    let url = url.trim();
    Ok((!url.is_empty()).then(|| url.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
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
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q", "-b", "main"]);
        std::fs::write(dir.path().join("p.toml"), "a = 1\n").unwrap();
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-q", "-m", "add the policy"]);
        dir
    }

    fn commit_direct(dir: &Path, subject: &str) {
        // A counter, not the clock: two commits inside one nanosecond would leave nothing to commit.
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(2);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::fs::write(dir.join("p.toml"), format!("a = {n}\n")).unwrap();
        git(dir, &["commit", "-q", "-am", subject]);
    }

    fn pr_merge(dir: &Path, subject: &str) {
        git(dir, &["checkout", "-q", "-b", "change"]);
        commit_direct(dir, "feat(policy): change a value");
        git(dir, &["checkout", "-q", "main"]);
        git(dir, &["merge", "--no-ff", "-q", "-m", subject, "change"]);
    }

    #[test]
    fn a_direct_push_has_no_basis() {
        let dir = repo();
        commit_direct(dir.path(), "feat(policy): edit by hand");
        let proof = review_proof(dir.path(), "p.toml").unwrap();
        assert_eq!(proof.basis, ReviewBasis::None);
        assert_eq!(proof.parents, 1);
        assert!(!proof.reviewed());
        assert!(committed_bytes_match(dir.path(), &proof, "p.toml").unwrap());
        assert!(diff_digest(dir.path(), &proof, "p.toml").unwrap().is_some());
        // A later merge that does not touch the file does not become its proof.
        git(dir.path(), &["checkout", "-q", "-b", "elsewhere"]);
        std::fs::write(dir.path().join("other.txt"), "x").unwrap();
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-q", "-m", "feat: elsewhere"]);
        git(dir.path(), &["checkout", "-q", "main"]);
        git(
            dir.path(),
            &[
                "merge",
                "--no-ff",
                "-q",
                "-m",
                "Merge pull request #8 from someone/elsewhere",
                "elsewhere",
            ],
        );
        assert_eq!(
            review_proof(dir.path(), "p.toml").unwrap().basis,
            ReviewBasis::None
        );
        assert_eq!(
            review_proof(dir.path(), "other.txt").unwrap().basis,
            ReviewBasis::MergeCommit
        );
    }

    #[test]
    fn a_merge_commit_a_squash_subject_and_a_merge_request_body_are_reviewed() {
        let dir = repo();
        pr_merge(dir.path(), "Merge pull request #7 from someone/change");
        let proof = review_proof(dir.path(), "p.toml").unwrap();
        assert_eq!(proof.basis, ReviewBasis::MergeCommit);
        assert_eq!(proof.parents, 2);
        assert!(proof.reviewed());

        commit_direct(dir.path(), "feat(policy): a squash merge (#12)");
        let proof = review_proof(dir.path(), "p.toml").unwrap();
        assert_eq!(proof.basis, ReviewBasis::PullRequestReference);
        assert_eq!(proof.parents, 1);

        commit_direct(dir.path(), "feat(policy): a gitlab squash");
        // GitLab puts the reference in the body, not the subject.
        git(
            dir.path(),
            &[
                "commit",
                "-q",
                "--amend",
                "-m",
                "feat(policy): a gitlab squash",
                "-m",
                "See merge request webfold/caretaker!31",
            ],
        );
        let proof = review_proof(dir.path(), "p.toml").unwrap();
        assert_eq!(proof.basis, ReviewBasis::MergeRequestReference);
    }

    #[test]
    fn an_issue_reference_is_not_a_review_and_an_untracked_file_has_no_commit() {
        let dir = repo();
        commit_direct(dir.path(), "fix(policy): close #12 by hand");
        let proof = review_proof(dir.path(), "p.toml").unwrap();
        assert_eq!(proof.basis, ReviewBasis::None, "an issue number is not a merge");
        commit_direct(dir.path(), "chore: (#12) reverted");
        assert_eq!(
            review_proof(dir.path(), "p.toml").unwrap().basis,
            ReviewBasis::None
        );
        let untracked = review_proof(dir.path(), "never-committed.toml").unwrap();
        assert!(untracked.commit.is_none());
        assert!(!untracked.reviewed());
        assert!(!committed_bytes_match(dir.path(), &untracked, "never-committed.toml").unwrap());
        assert!(diff_digest(dir.path(), &untracked, "never-committed.toml")
            .unwrap()
            .is_none());
    }

    #[test]
    fn an_uncommitted_edit_is_not_the_reviewed_bytes_and_a_diff_digest_covers_the_change() {
        let dir = repo();
        pr_merge(dir.path(), "Merge pull request #1 from someone/change");
        let proof = review_proof(dir.path(), "p.toml").unwrap();
        let d1 = diff_digest(dir.path(), &proof, "p.toml").unwrap().unwrap();
        std::fs::write(dir.path().join("p.toml"), "a = 999\n").unwrap();
        assert!(!committed_bytes_match(dir.path(), &proof, "p.toml").unwrap());
        // The diff digest is the reviewed commit's, whatever the working tree holds now.
        assert_eq!(diff_digest(dir.path(), &proof, "p.toml").unwrap().unwrap(), d1);
    }

    #[test]
    fn the_subject_shapes() {
        assert!(ends_with_pull_request_number("feat: x (#1)"));
        assert!(ends_with_pull_request_number("feat: x (#1234)  "));
        assert!(!ends_with_pull_request_number("feat: x (#1a)"));
        assert!(!ends_with_pull_request_number("feat: x (#"));
        assert!(!ends_with_pull_request_number("feat: x (#1) more"));
        assert!(!ends_with_pull_request_number("feat (#1) x"));
        assert!(has_merge_request_reference("See merge request a/b!12"));
        assert!(!has_merge_request_reference("See merge request a/b"));
        assert!(!has_merge_request_reference("it broke! 12"));
    }

    #[test]
    fn a_directory_that_is_no_repository_is_its_own_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            review_proof(dir.path(), "p.toml"),
            Err(EngineError::NotARepository(_))
        ));
        let dir = repo();
        assert_eq!(origin(dir.path()).unwrap(), None);
        git(
            dir.path(),
            &["remote", "add", "origin", "https://example.invalid/o/r.git"],
        );
        assert_eq!(
            origin(dir.path()).unwrap().as_deref(),
            Some("https://example.invalid/o/r.git")
        );
    }
}
