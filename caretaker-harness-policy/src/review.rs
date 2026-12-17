//! The review proof: which commit put the artefact on the base branch (git), and whether the forge shows
//! that commit as a merged, approved pull request (never the commit's text, which a direct push can carry).
//!
//! `git` answers two things: the last commit on the base branch that touched the artefact
//! (`--first-parent`: without it `git log -- <path>` simplifies history and reads a `--no-ff` merge as its
//! branch commit), and the blob that commit holds for the artefact. The forge answers the rest (see
//! [`crate::forge`]): a merged pull request with that commit as its merge commit, whose head holds the same
//! blob for the artefact, approved by a login other than its author.

use std::path::Path;

use caretaker_domain::digest::Digest;
use caretaker_domain::harness_policy::{artefact_digest, PullRequestBasis, ReviewBasis, ReviewProof};
use caretaker_domain::identifier::GitSha;
use tracing::instrument;

use crate::{forge::PullRequests, git, EngineError};

/// The proof with its basis left at `none` and the sentence saying why.
fn unreviewed(mut proof: ReviewProof, detail: String) -> ReviewProof {
    proof.detail = detail;
    proof
}

/// The proof for `path` in `repo`, asked of `forge`: the commit, and the forge's answer. A path no commit
/// touches (untracked) is a proof with no commit and no basis.
#[instrument(err, skip_all, fields(repo = %repo.display(), path))]
pub fn review_proof(repo: &Path, path: &str, forge: &dyn PullRequests) -> Result<ReviewProof, EngineError> {
    // `--first-parent`: the change as it landed on the base branch (measured: a merge commit came back as
    // one parent without it).
    let out = git::run(
        repo,
        &[
            "log",
            "-1",
            "--first-parent",
            "--format=%H%x00%P%x00%s",
            "--",
            path,
        ],
    )?;
    let mut parts = out.split('\0');
    let sha = parts.next().unwrap_or_default().trim().to_owned();
    if sha.is_empty() {
        return Ok(ReviewProof {
            commit: None,
            parents: 0,
            subject: String::new(),
            basis: ReviewBasis::None,
            detail: "no commit touches the artefact".to_owned(),
            pull_request: None,
        });
    }
    let parents = parts.next().unwrap_or_default().split_whitespace().count();
    let subject = parts.next().unwrap_or_default().trim().to_owned();
    let mut proof = ReviewProof {
        commit: Some(GitSha::new(sha.clone())),
        parents,
        subject,
        basis: ReviewBasis::None,
        detail: String::new(),
        pull_request: None,
    };

    let pulls = match forge.pulls_for_commit(&sha) {
        Ok(pulls) => pulls,
        Err(e) => {
            proof.basis = ReviewBasis::Unverifiable;
            proof.detail = e.to_string();
            return Ok(proof);
        }
    };
    let Some(pr) = pulls
        .iter()
        .find(|p| p.merged_at.is_some() && p.merge_commit.as_deref() == Some(sha.as_str()))
    else {
        let listed = if pulls.is_empty() {
            "lists no pull request for it".to_owned()
        } else {
            "lists no MERGED pull request that names it as the merge commit".to_owned()
        };
        return Ok(unreviewed(
            proof,
            format!("the forge {listed}: a direct push, or a merge made outside a pull request"),
        ));
    };
    let author = pr.author.clone().unwrap_or_default();
    let local_blob = git::run(repo, &["rev-parse", &format!("{sha}:{path}")])?;
    let local_blob = local_blob.trim().to_owned();

    let files = match forge.files(pr.number) {
        Ok(files) => files,
        Err(e) => {
            proof.basis = ReviewBasis::Unverifiable;
            proof.detail = e.to_string();
            return Ok(proof);
        }
    };
    match files.iter().find(|f| f.filename == path) {
        None => {
            return Ok(unreviewed(
                proof,
                format!("pull request #{} did not change the artefact", pr.number),
            ))
        }
        Some(file) if file.sha.as_deref() != Some(local_blob.as_str()) => {
            return Ok(unreviewed(proof, format!(
                "the merged tree is not the head of pull request #{}: its head holds blob {} for the artefact, the commit holds {}",
                pr.number,
                file.sha.as_deref().unwrap_or("-"),
                local_blob
            )));
        }
        Some(_) => {}
    }

    let reviews = match forge.reviews(pr.number) {
        Ok(reviews) => reviews,
        Err(e) => {
            proof.basis = ReviewBasis::Unverifiable;
            proof.detail = e.to_string();
            return Ok(proof);
        }
    };
    match reviews
        .iter()
        .find(|r| r.state == "APPROVED" && r.user.as_deref().is_some_and(|u| !u.is_empty() && u != author))
    {
        None => {
            return Ok(unreviewed(
                proof,
                format!(
            "pull request #{} is merged but carries no approval from anyone other than its author ({author})",
            pr.number
        ),
            ))
        }
        Some(review) => {
            proof.basis = ReviewBasis::PullRequestApproval;
            proof.detail = format!(
                "pull request #{} by {author}, merge commit {}…, approved by {} (review {})",
                pr.number,
                &sha[..sha.len().min(7)],
                review.user.as_deref().unwrap_or("-"),
                review.id
            );
            proof.pull_request = Some(PullRequestBasis {
                number: pr.number,
                merge_commit: GitSha::new(sha),
                author,
                head_blob: local_blob,
                reviewer: review.user.clone().unwrap_or_default(),
                review_id: review.id,
            });
        }
    }
    Ok(proof)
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

/// The origin URL of `repo`, when it has one. An evidence record names the repository by it; never a
/// credential. A repository with no remote is not an error here and is not logged as one.
#[instrument(skip_all, fields(repo = %repo.display()))]
pub fn origin(repo: &Path) -> Result<Option<String>, EngineError> {
    let shown = repo.display().to_string();
    let out = std::process::Command::new("git")
        .args(["remote", "get-url", "origin"])
        .current_dir(repo)
        .output()
        .map_err(|error| EngineError::Io { path: shown, error })?;
    if !out.status.success() {
        return Ok(None);
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok((!url.is_empty()).then_some(url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forge::{Closed, FileRef, ForgeError, PullRequestRef, ReviewRef};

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
        git(dir.path(), &["commit", "-q", "-m", "chore: add the policy"]);
        dir
    }

    fn commit_direct(dir: &Path, subject: &str) -> String {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(2);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::fs::write(dir.join("p.toml"), format!("a = {n}\n")).unwrap();
        git(dir, &["commit", "-q", "-am", subject]);
        git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
    }

    fn local_no_ff_merge(dir: &Path, subject: &str) -> String {
        git(dir, &["checkout", "-q", "-b", "change"]);
        commit_direct(dir, "feat(policy): change a value");
        git(dir, &["checkout", "-q", "main"]);
        git(dir, &["merge", "--no-ff", "-q", "-m", subject, "change"]);
        git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
    }

    fn head(dir: &Path) -> String {
        git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
    }

    /// What the forge knows: pull requests are associated with a commit when that commit is their merge commit.
    #[derive(Debug, Clone, Default)]
    struct FakeForge {
        pulls: Vec<PullRequestRef>,
        reviews: Vec<ReviewRef>,
        files: Vec<FileRef>,
        error: Option<ForgeError>,
    }

    impl PullRequests for FakeForge {
        fn pulls_for_commit(&self, sha: &str) -> Result<Vec<PullRequestRef>, ForgeError> {
            match &self.error {
                Some(e) => Err(e.clone()),
                None => Ok(self
                    .pulls
                    .iter()
                    .filter(|p| p.merge_commit.as_deref() == Some(sha))
                    .cloned()
                    .collect()),
            }
        }

        fn reviews(&self, _number: u64) -> Result<Vec<ReviewRef>, ForgeError> {
            match &self.error {
                Some(e) => Err(e.clone()),
                None => Ok(self.reviews.clone()),
            }
        }

        fn files(&self, _number: u64) -> Result<Vec<FileRef>, ForgeError> {
            match &self.error {
                Some(e) => Err(e.clone()),
                None => Ok(self.files.clone()),
            }
        }
    }

    fn merged(n: u64, merge_commit: &str, author: &str) -> PullRequestRef {
        PullRequestRef {
            number: n,
            author: Some(author.to_owned()),
            head_sha: Some(merge_commit.to_owned()),
            merge_commit: Some(merge_commit.to_owned()),
            merged_at: Some("2026-12-17T15:00:00Z".to_owned()),
        }
    }

    fn approved(id: u64, by: &str) -> ReviewRef {
        ReviewRef {
            id,
            state: "APPROVED".to_owned(),
            user: Some(by.to_owned()),
        }
    }

    fn file(dir: &Path) -> FileRef {
        FileRef {
            filename: "p.toml".to_owned(),
            sha: Some(git(dir, &["rev-parse", "HEAD:p.toml"]).trim().to_owned()),
        }
    }

    #[test]
    fn a_direct_push_with_a_forged_subject_is_not_a_review() {
        let dir = repo();
        commit_direct(dir.path(), "feat(policy): tighten a floor (#999)");
        let proof = review_proof(dir.path(), "p.toml", &FakeForge::default()).unwrap();
        assert_eq!(proof.basis, ReviewBasis::None);
        assert!(!proof.reviewed());
        assert!(proof.detail.contains("lists no pull request"), "{}", proof.detail);
        assert!(proof.pull_request.is_none());
    }

    #[test]
    fn a_local_no_ff_merge_is_not_a_review() {
        let dir = repo();
        local_no_ff_merge(dir.path(), "Merge pull request #7 from someone/change");
        let proof = review_proof(dir.path(), "p.toml", &FakeForge::default()).unwrap();
        assert_eq!(
            proof.parents, 2,
            "git's record says merge commit; the forge was asked and said no"
        );
        assert_eq!(proof.basis, ReviewBasis::None);
        assert!(proof.detail.contains("lists no pull request"), "{}", proof.detail);
    }

    #[test]
    fn a_merged_pull_request_approved_by_someone_else_is_the_basis_with_its_details() {
        let dir = repo();
        let sha = local_no_ff_merge(dir.path(), "Merge pull request #7 from someone/change");
        let forge = FakeForge {
            pulls: vec![merged(7, &sha, "someone")],
            files: vec![file(dir.path())],
            reviews: vec![
                ReviewRef {
                    id: 10,
                    state: "CHANGES_REQUESTED".to_owned(),
                    user: Some("reviewer-two".to_owned()),
                },
                approved(11, "reviewer-one"),
            ],
            error: None,
        };
        let proof = review_proof(dir.path(), "p.toml", &forge).unwrap();
        assert!(proof.reviewed(), "{}", proof.detail);
        let basis = proof.pull_request.as_ref().unwrap();
        assert_eq!(basis.number, 7);
        assert_eq!(basis.merge_commit.as_str(), sha);
        assert_eq!(basis.author, "someone");
        assert_eq!(basis.reviewer, "reviewer-one");
        assert_eq!(basis.review_id, 11);
        assert_eq!(
            basis.head_blob,
            git(dir.path(), &["rev-parse", "HEAD:p.toml"]).trim()
        );
        assert!(
            proof.detail.contains("approved by reviewer-one (review 11)"),
            "{}",
            proof.detail
        );
        assert!(committed_bytes_match(dir.path(), &proof, "p.toml").unwrap());
        assert!(diff_digest(dir.path(), &proof, "p.toml").unwrap().is_some());
    }

    #[test]
    fn the_authors_own_approval_an_unmerged_request_and_a_stale_head_are_not_reviews() {
        let dir = repo();
        let sha = local_no_ff_merge(dir.path(), "Merge pull request #8 from someone/change");
        let base = FakeForge {
            pulls: vec![merged(8, &sha, "someone")],
            files: vec![file(dir.path())],
            reviews: vec![approved(21, "someone"), approved(22, "")],
            error: None,
        };
        let proof = review_proof(dir.path(), "p.toml", &base).unwrap();
        assert_eq!(proof.basis, ReviewBasis::None);
        assert!(
            proof
                .detail
                .contains("no approval from anyone other than its author (someone)"),
            "{}",
            proof.detail
        );

        let mut unmerged = base.clone();
        unmerged.pulls[0].merged_at = None;
        let proof = review_proof(dir.path(), "p.toml", &unmerged).unwrap();
        assert_eq!(
            proof.basis,
            ReviewBasis::None,
            "an unmerged pull request is not a review"
        );
        assert!(
            proof.detail.contains("no MERGED pull request"),
            "{}",
            proof.detail
        );

        let mut stale = base.clone();
        stale.reviews = vec![approved(23, "reviewer-one")];
        stale.files = vec![FileRef {
            filename: "p.toml".to_owned(),
            sha: Some("0".repeat(40)),
        }];
        let proof = review_proof(dir.path(), "p.toml", &stale).unwrap();
        assert_eq!(
            proof.basis,
            ReviewBasis::None,
            "a merge whose tree is not the head is not a review"
        );
        assert!(
            proof.detail.contains("is not the head of pull request #8"),
            "{}",
            proof.detail
        );

        let mut other_file = base;
        other_file.reviews = vec![approved(24, "reviewer-one")];
        other_file.files = vec![FileRef {
            filename: "other.toml".to_owned(),
            sha: None,
        }];
        let proof = review_proof(dir.path(), "p.toml", &other_file).unwrap();
        assert_eq!(proof.basis, ReviewBasis::None);
        assert!(
            proof.detail.contains("did not change the artefact"),
            "{}",
            proof.detail
        );
    }

    #[test]
    fn a_forge_that_cannot_be_asked_is_unverifiable_never_a_pass() {
        let dir = repo();
        let sha = local_no_ff_merge(dir.path(), "Merge pull request #9 from someone/change");
        for error in [
            ForgeError::NoOrigin,
            ForgeError::Unsupported("x".to_owned()),
            ForgeError::Unreachable("gh api: HTTP 401".to_owned()),
        ] {
            let forge = FakeForge {
                pulls: vec![merged(9, &sha, "someone")],
                reviews: vec![approved(1, "reviewer-one")],
                files: vec![file(dir.path())],
                error: Some(error.clone()),
            };
            let proof = review_proof(dir.path(), "p.toml", &forge).unwrap();
            assert_eq!(proof.basis, ReviewBasis::Unverifiable, "{error}");
            assert!(!proof.reviewed());
            assert!(
                proof.pull_request.is_none(),
                "no basis is recorded without the forge's answer"
            );
            assert_eq!(proof.detail, error.to_string());
        }
        let proof = review_proof(dir.path(), "p.toml", &Closed::new(ForgeError::NoOrigin)).unwrap();
        assert_eq!(proof.basis, ReviewBasis::Unverifiable);
    }

    #[test]
    fn the_forge_is_asked_about_the_first_parent_commit_and_an_untracked_file_has_none() {
        let dir = repo();
        let reviewed = local_no_ff_merge(dir.path(), "Merge pull request #1 from someone/change");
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
        let probe = FakeForge {
            pulls: vec![
                merged(1, &reviewed, "someone"),
                PullRequestRef {
                    number: 8,
                    author: None,
                    head_sha: None,
                    merge_commit: Some(head(dir.path())),
                    merged_at: None,
                },
            ],
            files: vec![file(dir.path())],
            reviews: vec![approved(3, "reviewer-one")],
            error: None,
        };
        // The fake answers by merge commit, so which commit it was asked about is visible in the basis.
        let proof = review_proof(dir.path(), "p.toml", &probe).unwrap();
        assert_eq!(proof.commit.as_ref().map(|c| c.as_str()), Some(reviewed.as_str()));
        assert!(proof.reviewed(), "{}", proof.detail);
        assert_eq!(proof.pull_request.unwrap().number, 1);
        let untracked = review_proof(dir.path(), "never-committed.toml", &probe).unwrap();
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
        let sha = local_no_ff_merge(dir.path(), "Merge pull request #1 from someone/change");
        let forge = FakeForge {
            pulls: vec![merged(1, &sha, "someone")],
            files: vec![file(dir.path())],
            reviews: vec![approved(3, "reviewer-one")],
            error: None,
        };
        let proof = review_proof(dir.path(), "p.toml", &forge).unwrap();
        let d1 = diff_digest(dir.path(), &proof, "p.toml").unwrap().unwrap();
        std::fs::write(dir.path().join("p.toml"), "a = 999\n").unwrap();
        assert!(!committed_bytes_match(dir.path(), &proof, "p.toml").unwrap());
        assert_eq!(diff_digest(dir.path(), &proof, "p.toml").unwrap().unwrap(), d1);
    }

    #[test]
    fn a_directory_that_is_no_repository_is_its_own_error_and_a_repository_without_a_remote_has_no_origin() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            review_proof(dir.path(), "p.toml", &FakeForge::default()),
            Err(EngineError::NotARepository(_))
        ));
        assert_eq!(origin(dir.path()).unwrap(), None);
        let dir = repo();
        assert_eq!(origin(dir.path()).unwrap(), None);
        git(
            dir.path(),
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/example-org/example-repo.git",
            ],
        );
        // `git remote get-url` applies the host's `insteadOf` rewrites, so the spelling may be the ssh form.
        let url = origin(dir.path()).unwrap().unwrap();
        let api = crate::forge::GhApi::from_origin(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(
            (api.owner(), api.repo()),
            ("example-org", "example-repo"),
            "{url}"
        );
    }
}
