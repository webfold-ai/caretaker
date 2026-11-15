//! Test helpers: hermetic git repositories built with the `git` CLI, scratch space under the
//! repository's own `.caretaker/` (never `/tmp`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// A scratch directory under `<repo>/.caretaker/test-scratch`, removed on drop.
pub fn scratch() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(".caretaker")
        .join("test-scratch");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new().prefix("gate-").tempdir_in(root).unwrap()
}

/// `git <args>` in `dir`, hermetic (no global config, no signing, fixed identity). Panics on failure.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {}{}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Write `content` to `dir/rel`, creating parents.
pub fn write(dir: &Path, rel: &str, content: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Write, `git add -A`, commit; returns the new commit sha.
pub fn commit_file(dir: &Path, rel: &str, content: &str, message: &str) -> String {
    write(dir, rel, content);
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", message]);
    git(dir, &["rev-parse", "HEAD"])
}

/// A bare `origin.git` and a clone `work` of it with one commit on `main` (a `.gitignore` for build
/// output and gate scratch), pushed. Returns `(origin, work)`.
pub fn origin_and_work(root: &Path) -> (PathBuf, PathBuf) {
    let origin = root.join("origin.git");
    std::fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "-q", "--bare", "-b", "main"]);
    let work = root.join("work");
    git(root, &["clone", "-q", origin.to_str().unwrap(), "work"]);
    commit_file(&work, ".gitignore", "target/\n.caretaker/\nCargo.lock\n", "init");
    git(&work, &["push", "-q", "origin", "main"]);
    git(&work, &["remote", "set-head", "origin", "main"]);
    (origin, work)
}

/// Push a new commit to `origin` from a second clone, so `work` is behind without knowing it.
pub fn advance_origin(root: &Path, origin: &Path) -> String {
    let other = root.join("other");
    git(root, &["clone", "-q", origin.to_str().unwrap(), "other"]);
    let sha = commit_file(&other, "NEWS", "newer\n", "upstream moves");
    git(&other, &["push", "-q", "origin", "main"]);
    sha
}
