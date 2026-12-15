//! `prepare_candidate` must never touch the checkout it was pointed at.
//!
//! Before the fix the candidate directory was `<repo_root>/.caretaker/candidates/<id>`. git run in a
//! subdirectory of a checkout resolves to that checkout, so the merge, squash, rebase and ff-only
//! commands ran in the caller's own working tree and committed into its checked-out branch. These
//! rows pin the replacement: an isolated linked worktree outside every checkout, a named refusal
//! when that cannot be shown, and a parent whose branch, status and files are byte-identical after.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use caretaker_domain::{
    identifier::{ChangeId, RepositoryId},
    queue::MergeMethod,
};
use caretaker_merge::candidate::{CandidateEngine, CandidateError, CandidateRequest, CandidateState};
use caretaker_merge::RepositoryQueue;
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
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
    String::from_utf8_lossy(&out.stdout).trim_end().to_owned()
}

fn put(dir: &Path, rel: &str, body: &str) {
    std::fs::write(dir.join(rel), body).unwrap();
}

struct Fixture {
    work: TempDir,
    target: String,
    head: String,
}

/// A checkout on `main` with a tracked subdirectory, an uncommitted edit and an untracked file, so
/// that "git status is unchanged" is not satisfied by an empty status. `diverged` moves `main` past
/// the branch point and gives the change a conflicting edit of the same file.
fn fixture(diverged: bool) -> Fixture {
    let work = tempfile::tempdir().unwrap();
    let p = work.path();
    git(p, &["init", "-q", "-b", "main"]);
    std::fs::create_dir(p.join("sub")).unwrap();
    put(p, "sub/s.txt", "s\n");
    put(p, "a.txt", "base\n");
    git(p, &["add", "."]);
    git(p, &["commit", "-q", "-m", "base"]);
    git(p, &["checkout", "-q", "-b", "change"]);
    if diverged {
        put(p, "a.txt", "change\n");
        git(p, &["commit", "-q", "-am", "change edits a.txt"]);
    } else {
        put(p, "b.txt", "b\n");
        git(p, &["add", "b.txt"]);
        git(p, &["commit", "-q", "-m", "change adds b.txt"]);
    }
    let head = git(p, &["rev-parse", "HEAD"]);
    git(p, &["checkout", "-q", "main"]);
    if diverged {
        put(p, "a.txt", "main\n");
        git(p, &["commit", "-q", "-am", "main edits a.txt"]);
    }
    let target = git(p, &["rev-parse", "HEAD"]);
    // Dirty the parent: a modified tracked file and an untracked one.
    put(p, "sub/s.txt", "s, edited and not committed\n");
    put(p, "untracked.txt", "u\n");
    Fixture { work, target, head }
}

/// Everything the parent checkout could lose: status bytes, HEAD, branch, refs, and every file
/// outside `.git`.
fn snapshot(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let path = e.path();
            if path.file_name().is_some_and(|n| n == ".git") {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let mut h = DefaultHasher::new();
                std::fs::read(&path).unwrap().hash(&mut h);
                out.insert(
                    path.strip_prefix(root).unwrap().display().to_string(),
                    format!("{:x}", h.finish()),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    // `git status` may refresh the index once; read it twice and keep the second.
    git(dir, &["status", "--porcelain=v2", "--branch", "-uall"]);
    out.insert(
        "<status>".into(),
        git(dir, &["status", "--porcelain=v2", "--branch", "-uall"]),
    );
    out.insert("<HEAD>".into(), git(dir, &["rev-parse", "HEAD"]));
    out.insert("<branch>".into(), git(dir, &["symbolic-ref", "HEAD"]));
    out.insert("<refs>".into(), git(dir, &["for-each-ref"]));
    out
}

fn engine(root: &Path) -> CandidateEngine {
    CandidateEngine::new(Arc::new(RepositoryQueue::default())).with_candidates_root(root.to_path_buf())
}

fn request(root: &Path, f: &Fixture, method: MergeMethod) -> CandidateRequest {
    CandidateRequest {
        repository_id: RepositoryId::generate(),
        repository_root: root.to_path_buf(),
        target_sha: f.target.clone(),
        change_id: ChangeId("chg_01ISOLATIONROW".to_owned()),
        change_head_sha: f.head.clone(),
        method,
        evaluation_profile: "rust-fast".to_owned(),
        policy_digest: "sha256:0".to_owned(),
    }
}

fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap()
}

fn is_empty_dir(p: &Path) -> bool {
    std::fs::read_dir(p).unwrap().next().is_none()
}

#[tokio::test]
async fn every_method_builds_in_a_worktree_outside_the_checkout_and_leaves_it_untouched() {
    let f = fixture(false);
    let cands = tempfile::tempdir().unwrap();
    let before = snapshot(f.work.path());
    for method in [
        MergeMethod::Merge,
        MergeMethod::Squash,
        MergeMethod::Rebase,
        MergeMethod::FastForward,
    ] {
        let out = engine(cands.path())
            .prepare_candidate(request(f.work.path(), &f, method))
            .await
            .unwrap_or_else(|e| panic!("{method:?}: {e}"));
        assert_eq!(
            out.candidate.state,
            CandidateState::Built,
            "{method:?}: {}",
            out.stderr
        );

        // Outside the checkout, and a worktree of its own.
        let wt = canon(&out.worktree);
        assert!(
            !wt.starts_with(canon(f.work.path())),
            "{method:?}: {wt:?} is inside the checkout"
        );
        assert!(
            wt.starts_with(canon(cands.path())),
            "{method:?}: {wt:?} is not under the candidates root"
        );
        assert_eq!(canon(Path::new(&git(&wt, &["rev-parse", "--show-toplevel"]))), wt);
        // It really holds the merged change: b.txt exists there, and its HEAD is the candidate.
        assert!(wt.join("b.txt").is_file(), "{method:?}: change not in candidate");
        assert_eq!(
            git(&wt, &["rev-parse", "HEAD"]),
            out.candidate.candidate_sha.clone().unwrap()
        );

        // The parent: same branch, same HEAD, byte-identical status and files.
        assert_eq!(
            snapshot(f.work.path()),
            before,
            "{method:?} changed the parent checkout"
        );
        assert_eq!(git(f.work.path(), &["rev-parse", "HEAD"]), f.target);
        assert!(
            !f.work.path().join("b.txt").exists(),
            "{method:?}: the change leaked into the parent tree"
        );
        assert!(
            !f.work.path().join(".caretaker").exists(),
            "{method:?}: wrote .caretaker into the parent"
        );
        // git knows it as a linked worktree of the parent.
        assert!(git(f.work.path(), &["worktree", "list", "--porcelain"]).contains(wt.to_str().unwrap()));
    }
}

#[tokio::test]
async fn a_conflicting_merge_fails_inside_the_candidate_not_the_checkout() {
    let f = fixture(true);
    let cands = tempfile::tempdir().unwrap();
    let before = snapshot(f.work.path());
    let out = engine(cands.path())
        .prepare_candidate(request(f.work.path(), &f, MergeMethod::Merge))
        .await
        .unwrap();
    assert_eq!(out.candidate.state, CandidateState::Failed);
    // The parent is not left mid-merge.
    assert_eq!(snapshot(f.work.path()), before);
    assert!(!f.work.path().join(".git/MERGE_HEAD").exists());
}

#[tokio::test]
async fn a_repo_root_inside_a_checkout_is_refused_with_the_parent_untouched() {
    let f = fixture(false);
    let cands = tempfile::tempdir().unwrap();
    let before = snapshot(f.work.path());
    let err = engine(cands.path())
        .prepare_candidate(request(&f.work.path().join("sub"), &f, MergeMethod::Merge))
        .await
        .unwrap_err();
    assert!(
        matches!(err, CandidateError::RepoRootNotToplevel { .. }),
        "{err:?}"
    );
    assert_eq!(snapshot(f.work.path()), before);
    assert!(is_empty_dir(cands.path()), "a refusal must create nothing");
}

#[tokio::test]
async fn a_directory_that_is_not_a_repository_is_refused() {
    let f = fixture(false);
    let cands = tempfile::tempdir().unwrap();
    let plain = tempfile::tempdir().unwrap();
    let err = engine(cands.path())
        .prepare_candidate(request(plain.path(), &f, MergeMethod::Merge))
        .await
        .unwrap_err();
    assert!(matches!(err, CandidateError::NotARepository(_)), "{err:?}");
    let missing = plain.path().join("nope");
    let err = engine(cands.path())
        .prepare_candidate(request(&missing, &f, MergeMethod::Merge))
        .await
        .unwrap_err();
    assert!(matches!(err, CandidateError::NotARepository(_)), "{err:?}");
}

#[tokio::test]
async fn a_candidates_root_inside_the_checkout_is_refused_and_not_created() {
    let f = fixture(false);
    let before = snapshot(f.work.path());
    let inside = f.work.path().join(".caretaker").join("candidates");
    let err = engine(&inside)
        .prepare_candidate(request(f.work.path(), &f, MergeMethod::Merge))
        .await
        .unwrap_err();
    assert!(
        matches!(err, CandidateError::CandidateDirInsideCheckout { .. }),
        "{err:?}"
    );
    assert!(
        !f.work.path().join(".caretaker").exists(),
        "the refusal created the directory it refused"
    );
    assert_eq!(snapshot(f.work.path()), before);
}

#[tokio::test]
async fn a_candidates_root_inside_some_other_checkout_is_refused() {
    let f = fixture(false);
    let other = fixture(false);
    let err = engine(&other.work.path().join("cands"))
        .prepare_candidate(request(f.work.path(), &f, MergeMethod::Merge))
        .await
        .unwrap_err();
    assert!(
        matches!(err, CandidateError::CandidateDirInsideCheckout { .. }),
        "{err:?}"
    );
    assert!(!other.work.path().join("cands").exists());
}

#[tokio::test]
async fn a_symlink_into_the_checkout_does_not_launder_the_candidates_root() {
    let f = fixture(false);
    let before = snapshot(f.work.path());
    let holder = tempfile::tempdir().unwrap();
    let link = holder.path().join("link");
    std::os::unix::fs::symlink(f.work.path(), &link).unwrap();
    let err = engine(&link.join("cands"))
        .prepare_candidate(request(f.work.path(), &f, MergeMethod::Merge))
        .await
        .unwrap_err();
    assert!(
        matches!(err, CandidateError::CandidateDirInsideCheckout { .. }),
        "{err:?}"
    );
    assert_eq!(snapshot(f.work.path()), before);
}

#[tokio::test]
async fn a_directory_already_at_the_candidate_path_that_is_not_our_worktree_is_refused_not_deleted() {
    let f = fixture(false);
    let cands = tempfile::tempdir().unwrap();
    let first = engine(cands.path())
        .prepare_candidate(request(f.work.path(), &f, MergeMethod::Merge))
        .await
        .unwrap();
    // Put somebody's directory where the candidate would go.
    git(
        f.work.path(),
        &["worktree", "remove", "--force", first.worktree.to_str().unwrap()],
    );
    std::fs::create_dir_all(&first.worktree).unwrap();
    put(&first.worktree, "precious.txt", "not ours\n");
    let err = engine(cands.path())
        .prepare_candidate(request(f.work.path(), &f, MergeMethod::Merge))
        .await
        .unwrap_err();
    assert!(matches!(err, CandidateError::IsolationNotProven(_)), "{err:?}");
    assert!(
        first.worktree.join("precious.txt").is_file(),
        "the refusal deleted a directory it does not own"
    );
}
