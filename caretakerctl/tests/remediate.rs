//! `caretakerctl bump | drift | plan | merge`: listed in `--help`, `--dry-run` mutates nothing, and a
//! broken call exits non-zero. Real processes (`CARGO_BIN_EXE_caretakerctl`), a real git fixture,
//! no network: `plan` reads its version sets from a file.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

#[path = "../../caretaker-bump/tests/common/mode_guard.rs"]
mod mode_guard;

const VERSIONS: &str = r#"{
  "serde": {
    "name": "serde",
    "versions": [
      {"version":"1.0.100","yanked":false,"release_date":null,"pre_release":false,"source_ref":null,"checksum":null},
      {"version":"1.0.200","yanked":false,"release_date":null,"pre_release":false,"source_ref":null,"checksum":null}
    ],
    "advisories": []
  }
}"#;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "tag.gpgsign=false",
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

fn put(dir: &Path, rel: &str, body: &str) {
    std::fs::write(dir.join(rel), body).unwrap();
}

/// A git checkout that is a clean repository for the drift audit, has a tag and a later `fix:`
/// commit for `bump`, and a lockfile for `plan`.
fn fixture() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    git(p, &["init", "-q", "-b", "main"]);
    put(p, "README.md", "# fx\n\nA fixture.\n");
    put(p, "LICENSE", "Apache-2.0\n");
    put(p, "SECURITY.md", "# Security policy\n");
    put(
        p,
        "Cargo.toml",
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    );
    put(
        p,
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    );
    put(p, "CHANGELOG.md", "# Changelog\n");
    git(p, &["add", "."]);
    git(p, &["commit", "-q", "-m", "feat: first"]);
    git(p, &["tag", "v0.1.0"]);
    put(p, "NOTES.txt", "later work\n");
    git(p, &["add", "."]);
    git(p, &["commit", "-q", "-m", "fix: later"]);
    d
}

/// Everything a subcommand could change: every file outside `.git` (path + content hash), plus
/// HEAD, the tags, and `git status`.
fn snapshot(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let path: PathBuf = e.path();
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
    out.insert("<HEAD>".into(), git(dir, &["rev-parse", "HEAD"]));
    out.insert("<tags>".into(), git(dir, &["tag", "-l"]));
    out.insert("<status>".into(), git(dir, &["status", "--porcelain"]));
    out
}

fn ctl(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .args(args)
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn help_lists_each_subcommand_and_each_has_dry_run() {
    let top = stdout(&ctl(&["--help"]));
    for sub in ["bump", "drift", "plan", "merge"] {
        assert!(
            top.lines().any(|l| l.trim_start().starts_with(sub)),
            "`{sub}` missing from --help:\n{top}"
        );
        let help = ctl(&[sub, "--help"]);
        assert!(help.status.success(), "{sub} --help failed");
        assert!(
            stdout(&help).contains("--dry-run"),
            "{sub} --help has no --dry-run:\n{}",
            stdout(&help)
        );
    }
}

#[test]
fn merge_help_says_it_never_merges() {
    let help = stdout(&ctl(&["merge", "--help"]));
    let flat = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.contains("NEVER MERGES"), "{help}");
}

#[test]
fn bump_dry_run_plans_and_mutates_nothing() {
    let d = fixture();
    let p = d.path().to_str().unwrap();
    let before = snapshot(d.path());
    let o = ctl(&["bump", "--dry-run", "--repo", p, "--package", "fx"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("current version: 0.1.0"), "{out}");
    assert!(out.contains("next version:    0.1.1"), "{out}");
    assert!(out.contains("dry-run: nothing written"), "{out}");
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn bump_dry_run_json_is_parseable() {
    let d = fixture();
    let o = ctl(&[
        "bump",
        "--dry-run",
        "--json",
        "--repo",
        d.path().to_str().unwrap(),
        "--package",
        "fx",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["bump"], "patch");
    assert_eq!(v["dry_run"], true);
}

#[test]
fn drift_dry_run_mutates_nothing_even_when_asked_to_write_a_baseline() {
    let d = fixture();
    let p = d.path().to_str().unwrap();
    let before = snapshot(d.path());
    let baseline = d.path().join("drift-baseline.json");
    let o = ctl(&[
        "drift",
        "--dry-run",
        "--write-baseline",
        "--baseline",
        baseline.to_str().unwrap(),
        "--root",
        p,
        "--repo",
        "fx",
        "--org",
        "webfold-ai",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("dry-run: would write"), "{}", stdout(&o));
    assert!(!baseline.exists(), "dry-run wrote the baseline");
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn drift_fails_on_a_new_error_and_a_baseline_makes_it_known() {
    let d = fixture();
    let p = d.path().to_str().unwrap();
    put(d.path(), "old.md", "this still says hashtrinity\n"); // drift-allow: DRIFT001
    let args = ["drift", "--root", p, "--repo", "fx", "--org", "webfold-ai"];
    let o = ctl(&args);
    assert!(
        !o.status.success(),
        "a retired name must fail the audit:\n{}",
        stdout(&o)
    );
    assert!(stdout(&o).contains("DRIFT001"), "{}", stdout(&o));

    let baseline = d.path().join("drift-baseline.json");
    let b = baseline.to_str().unwrap();
    let w = ctl(&[
        "drift",
        "--write-baseline",
        "--baseline",
        b,
        "--root",
        p,
        "--repo",
        "fx",
        "--org",
        "webfold-ai",
    ]);
    assert!(w.status.success(), "{}", stderr(&w));
    let known = ctl(&[
        "drift",
        "--baseline",
        b,
        "--root",
        p,
        "--repo",
        "fx",
        "--org",
        "webfold-ai",
    ]);
    assert!(
        known.status.success(),
        "baselined debt must not fail:\n{}{}",
        stdout(&known),
        stderr(&known)
    );
}

#[test]
fn plan_dry_run_prints_a_plan_with_real_versions_and_writes_nothing() {
    let d = fixture();
    let p = d.path().to_str().unwrap();
    put(d.path(), "versions.json", VERSIONS);
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-q", "-m", "test: versions"]);
    let before = snapshot(d.path());
    let out_file = d.path().join("plan.json");
    let o = ctl(&[
        "plan",
        "--dry-run",
        "--workdir",
        p,
        "--versions-file",
        d.path().join("versions.json").to_str().unwrap(),
        "--out",
        out_file.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let plan: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let u = &plan["groups"][0]["updates"][0];
    assert_eq!(u["dependency"], "serde");
    assert_eq!(
        u["current_version"], "1.0.100",
        "must come from Cargo.lock, not a placeholder"
    );
    assert_eq!(u["target_version"], "1.0.200");
    assert!(!out_file.exists(), "dry-run wrote --out");
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn plan_writes_out_only_without_dry_run() {
    let d = fixture();
    put(d.path(), "versions.json", VERSIONS);
    let out_file = d.path().join("plan.json");
    let o = ctl(&[
        "plan",
        "--workdir",
        d.path().to_str().unwrap(),
        "--versions-file",
        d.path().join("versions.json").to_str().unwrap(),
        "--out",
        out_file.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(out_file.exists());
}

const CHG: &str = "chg_01TESTCHANGE";
const REPO: &str = "repo_01TESTREPO";

#[test]
fn merge_dry_run_assesses_without_building_or_writing() {
    let d = fixture();
    let before = snapshot(d.path());
    let o = ctl(&[
        "merge",
        "--dry-run",
        "--change-id",
        CHG,
        "--repository-id",
        REPO,
        "--principal",
        "agent-proposer",
        "--repo-root",
        d.path().to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let merge = v["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["action"] == "merge")
        .unwrap();
    assert_eq!(
        merge["allowed"], false,
        "an agent proposer must never be allowed to merge: {v}"
    );
    assert!(
        !d.path().join(".caretaker").exists(),
        "dry-run built a candidate worktree"
    );
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn broken_calls_exit_non_zero() {
    let d = fixture();
    let p = d.path().to_str().unwrap();
    let missing = d.path().join("nope");
    let missing = missing.to_str().unwrap();
    let cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "bump on a directory that is not a repository",
            vec!["bump", "--dry-run", "--repo", missing, "--package", "fx"],
        ),
        ("bump without --package", vec!["bump", "--dry-run", "--repo", p]),
        ("drift without --repo/--org", vec!["drift", "--root", p]),
        (
            "drift on a corrupt baseline",
            vec![
                "drift",
                "--root",
                p,
                "--repo",
                "fx",
                "--org",
                "o",
                "--baseline",
                "Cargo.toml",
            ],
        ),
        (
            "plan with a missing versions file",
            vec!["plan", "--workdir", p, "--versions-file", missing],
        ),
        (
            "plan on a directory with no Cargo.toml",
            vec!["plan", "--workdir", missing, "--versions-file", missing],
        ),
        (
            "merge with a malformed change id",
            vec![
                "merge",
                "--dry-run",
                "--change-id",
                "nope",
                "--repository-id",
                REPO,
            ],
        ),
        (
            "merge building a candidate without shas",
            vec!["merge", "--change-id", CHG, "--repository-id", REPO],
        ),
    ];
    for (what, args) in cases {
        let o = ctl(&args);
        assert!(
            !o.status.success(),
            "{what}: expected non-zero, got success\n{}",
            stdout(&o)
        );
    }
}

#[test]
fn drift_json_stdout_is_only_the_json() {
    let d = fixture();
    let o = ctl(&[
        "drift",
        "--json",
        "--root",
        d.path().to_str().unwrap(),
        "--repo",
        "fx",
        "--org",
        "webfold-ai",
    ]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert!(v.is_array());
}

/// The two JSON documents `merge` prints (assessment, then candidate outcome).
fn second_json(out: &str) -> serde_json::Value {
    serde_json::Deserializer::from_str(out)
        .into_iter::<serde_json::Value>()
        .nth(1)
        .expect("a candidate outcome after the assessment")
        .unwrap()
}

#[test]
fn merge_refuses_a_repo_root_inside_a_checkout_and_the_parent_is_untouched() {
    let d = fixture();
    let p = d.path();
    std::fs::create_dir(p.join("sub")).unwrap();
    let head = git(p, &["rev-parse", "HEAD"]).trim().to_owned();
    let cands = tempfile::tempdir().unwrap();
    let before = snapshot(p);
    let o = ctl(&[
        "merge",
        "--change-id",
        CHG,
        "--repository-id",
        REPO,
        "--repo-root",
        p.join("sub").to_str().unwrap(),
        "--candidates-dir",
        cands.path().to_str().unwrap(),
        "--target-sha",
        &head,
        "--head-sha",
        &head,
    ]);
    assert!(!o.status.success(), "must refuse:\n{}", stdout(&o));
    assert!(
        stderr(&o).contains("inside the checkout"),
        "named refusal expected:\n{}",
        stderr(&o)
    );
    assert_eq!(snapshot(p), before);
    assert!(!p.join(".caretaker").exists());
    assert!(
        std::fs::read_dir(cands.path()).unwrap().next().is_none(),
        "a refusal must create nothing"
    );
}

#[test]
fn merge_builds_its_candidate_outside_the_checkout_and_leaves_the_parent_byte_identical() {
    let d = fixture();
    let p = d.path();
    let target = git(p, &["rev-parse", "v0.1.0"]).trim().to_owned();
    let head = git(p, &["rev-parse", "HEAD"]).trim().to_owned();
    let cands = tempfile::tempdir().unwrap();
    let before = snapshot(p);
    let o = ctl(&[
        "merge",
        "--change-id",
        CHG,
        "--repository-id",
        REPO,
        "--method",
        "squash",
        "--repo-root",
        p.to_str().unwrap(),
        "--candidates-dir",
        cands.path().to_str().unwrap(),
        "--target-sha",
        &target,
        "--head-sha",
        &head,
    ]);
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));
    let outcome = second_json(&stdout(&o));
    assert_eq!(outcome["candidate"]["state"], "built");
    let wt = std::fs::canonicalize(outcome["worktree"].as_str().unwrap()).unwrap();
    assert!(
        !wt.starts_with(std::fs::canonicalize(p).unwrap()),
        "{wt:?} is inside the checkout"
    );
    assert!(wt.join("NOTES.txt").is_file(), "the change is in the candidate");
    assert_eq!(snapshot(p), before, "the parent checkout changed");
}

// ---------------------------------------------------------------------------------------------
// Real `bump` over a dirty tree, failure rollback, `--force`, `--tier0`.
// ---------------------------------------------------------------------------------------------

/// A buildable crate (so the real `cargo update` step has something to resolve) with a tag, a later
/// `fix:` commit, and a committer identity so `bump` can commit. No dependencies: nothing to fetch.
fn bump_fixture() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    git(p, &["init", "-q", "-b", "main"]);
    git(p, &["config", "user.name", "t"]);
    git(p, &["config", "user.email", "t@example.invalid"]);
    git(p, &["config", "commit.gpgsign", "false"]);
    std::fs::create_dir(p.join("src")).unwrap();
    put(p, "src/lib.rs", "");
    put(
        p,
        "Cargo.toml",
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    put(p, "Cargo.lock", "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"fx\"\nversion = \"0.1.0\"\n");
    put(p, "CHANGELOG.md", "# Changelog\n");
    git(p, &["add", "."]);
    git(p, &["commit", "-q", "-m", "feat: first"]);
    git(p, &["tag", "v0.1.0"]);
    put(p, "src/lib.rs", "// later\n");
    git(p, &["add", "."]);
    git(p, &["commit", "-q", "-m", "fix: later"]);
    d
}

fn read(dir: &Path, rel: &str) -> Vec<u8> {
    std::fs::read(dir.join(rel)).unwrap()
}

/// Run `bump` for real (unsigned unless a test says otherwise), with an empty GNUPGHOME so a signed
/// tag cannot succeed by accident on a machine that has a key.
fn bump_real(dir: &Path, extra: &[&str], gnupg: &Path) -> Output {
    let mut args = vec!["bump", "--repo", dir.to_str().unwrap(), "--package", "fx"];
    args.extend_from_slice(extra);
    Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .args(&args)
        .env("GNUPGHOME", gnupg)
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

fn files_in_head(dir: &Path) -> Vec<String> {
    git(dir, &["show", "--name-only", "--pretty=format:", "HEAD"])
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_real_bump_commits_only_what_it_changed_and_leaves_stray_files_alone() {
    let d = bump_fixture();
    let p = d.path();
    let gnupg = tempfile::tempdir().unwrap();
    // A stray untracked file, an untracked directory, and an unrelated change someone staged.
    put(p, "stray.txt", "not part of any release\n");
    std::fs::create_dir(p.join("scratch")).unwrap();
    put(p, "scratch/notes.md", "scratch\n");
    put(p, "staged.txt", "staged by someone else\n");
    git(p, &["add", "staged.txt"]);
    let (stray, notes, staged) = (
        read(p, "stray.txt"),
        read(p, "scratch/notes.md"),
        read(p, "staged.txt"),
    );

    let o = bump_real(p, &["--no-sign"], gnupg.path());
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));

    // The release commit holds the bump's files and nothing else.
    let files = files_in_head(p);
    assert!(files.contains(&"Cargo.toml".to_owned()), "{files:?}");
    for f in &files {
        assert!(
            ["Cargo.toml", "Cargo.lock", "CHANGELOG.md", "evidence.jsonl"].contains(&f.as_str()),
            "unrelated file committed: {f} in {files:?}"
        );
    }
    // The bump's own evidence is deliberately in the release commit, and the receipt says so.
    assert!(
        files.contains(&"evidence.jsonl".to_owned()),
        "the bump's evidence is not in its commit: {files:?}"
    );
    let out = stdout(&o);
    assert!(
        out.contains("evidence: ")
            && out.contains("evidence.jsonl")
            && out.contains("committed in the release commit"),
        "{out}"
    );
    assert!(
        !git(p, &["status", "--porcelain", "-uall"]).contains("evidence.jsonl"),
        "evidence.jsonl is left untracked"
    );
    assert!(
        git(p, &["rev-parse", "v0.1.1"]).len() >= 40,
        "the bump was not tagged"
    );

    // Strays: still untracked, not staged, not removed, byte-identical.
    let status = git(p, &["status", "--porcelain", "-uall"]);
    assert!(
        status.contains("?? stray.txt"),
        "stray.txt is no longer plain untracked:\n{status}"
    );
    assert!(
        status.contains("?? scratch/notes.md"),
        "scratch/ is no longer plain untracked:\n{status}"
    );
    assert_eq!(read(p, "stray.txt"), stray);
    assert_eq!(read(p, "scratch/notes.md"), notes);
    // Someone else's staged change stays staged and stays out of the release commit.
    assert!(
        status.contains("A  staged.txt"),
        "the staged file was committed or unstaged:\n{status}"
    );
    assert_eq!(read(p, "staged.txt"), staged);
}

/// Everything a failed bump must leave as it found it.
fn state(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>, String, String, String) {
    (
        read(dir, "Cargo.toml"),
        read(dir, "Cargo.lock"),
        read(dir, "CHANGELOG.md"),
        git(dir, &["rev-parse", "HEAD"]),
        git(dir, &["tag", "-l"]),
        git(dir, &["status", "--porcelain", "-uall"]),
    )
}

fn hash(b: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

#[test]
fn a_bump_that_fails_at_the_tag_restores_everything_and_names_the_step() {
    let d = bump_fixture();
    let p = d.path();
    let gnupg = tempfile::tempdir().unwrap();
    put(p, "stray.txt", "stray\n");
    let before = state(p);
    let toml_hash = hash(&before.0);

    // Signed (the default) with no key available: the commit is made, then `git tag -s` fails.
    let o = bump_real(p, &[], gnupg.path());
    assert!(
        !o.status.success(),
        "a bump whose tag cannot be signed must fail:\n{}",
        stdout(&o)
    );
    let err = stderr(&o);
    assert!(
        err.contains("bump failed at step `tag`"),
        "the failure must name its step:\n{err}"
    );
    assert!(
        err.contains("restored") && err.contains("byte-identically"),
        "{err}"
    );

    let after = state(p);
    assert_eq!(hash(&after.0), toml_hash, "Cargo.toml is not byte-identical");
    assert_eq!(after.0, before.0);
    assert_eq!(after.1, before.1, "Cargo.lock is not byte-identical");
    assert_eq!(after.2, before.2, "CHANGELOG.md is not byte-identical");
    assert_eq!(after.3, before.3, "the failed bump left its commit on the branch");
    assert_eq!(after.4, before.4, "the failed bump left a tag");
    assert_eq!(after.5, before.5, "git status changed");
    assert!(
        !p.join("evidence.jsonl").exists(),
        "the failed bump left its evidence file"
    );
}

#[test]
fn a_bump_that_fails_before_the_commit_restores_the_manifest_too() {
    let d = bump_fixture();
    let p = d.path();
    let gnupg = tempfile::tempdir().unwrap();
    // A lockfile cargo cannot parse: the manifest has already been rewritten when this step fails.
    put(p, "Cargo.lock", "this is not a lockfile\n");
    git(p, &["commit", "-q", "-am", "chore: break the lock"]);
    let before = state(p);

    let o = bump_real(p, &["--no-sign"], gnupg.path());
    assert!(!o.status.success(), "{}", stdout(&o));
    let err = stderr(&o);
    assert!(err.contains("bump failed at step `refresh Cargo.lock`"), "{err}");
    assert_eq!(state(p), before, "a failed bump changed the checkout");
}

#[test]
fn force_without_a_reason_is_refused_and_a_blank_reason_is_refused_too() {
    let d = bump_fixture();
    let p = d.path().to_str().unwrap();
    let before = snapshot(d.path());
    for (what, extra) in [
        ("--force alone", vec!["--force", "major"]),
        (
            "--force with a blank reason",
            vec!["--force", "major", "--reason", "   "],
        ),
        ("--reason without --force", vec!["--reason", "because"]),
    ] {
        let mut args = vec!["bump", "--dry-run", "--repo", p, "--package", "fx"];
        args.extend(extra);
        let o = ctl(&args);
        assert!(
            !o.status.success(),
            "{what}: expected a refusal, got:\n{}",
            stdout(&o)
        );
        assert!(
            stderr(&o).contains("reason"),
            "{what}: the refusal must say why:\n{}",
            stderr(&o)
        );
    }
    assert_eq!(snapshot(d.path()), before);
}

#[test]
fn force_with_a_reason_overrides_the_commits_and_records_why() {
    let d = bump_fixture();
    let p = d.path();
    let o = ctl(&[
        "bump",
        "--dry-run",
        "--json",
        "--repo",
        p.to_str().unwrap(),
        "--package",
        "fx",
        "--force",
        "major",
        "--reason",
        "API break the commits do not show",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(
        v["next"],
        serde_json::json!({"major": 1, "minor": 0, "patch": 0}),
        "a forced major from 0.1.0 is 1.0.0: {v}"
    );
    assert!(
        v["note"]
            .as_str()
            .unwrap()
            .contains("API break the commits do not show"),
        "{v}"
    );

    // And for real: the reason is in the commit body.
    let gnupg = tempfile::tempdir().unwrap();
    let o = bump_real(
        p,
        &["--no-sign", "--force", "minor", "--reason", "because we said so"],
        gnupg.path(),
    );
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));
    assert!(git(p, &["log", "-1", "--format=%B"]).contains("forced minor bump: because we said so"));
}

const PRINCIPALS: [&str; 5] = [
    "forge-status-writer",
    "merge-queue-controller",
    "policy-evaluator",
    "security-response-controller",
    "agent-proposer",
];

/// action -> allowed, for one principal.
fn verdicts(principal: &str, tier0: bool) -> BTreeMap<String, bool> {
    let mut args = vec![
        "merge",
        "--dry-run",
        "--change-id",
        CHG,
        "--repository-id",
        REPO,
        "--principal",
        principal,
    ];
    if tier0 {
        args.push("--tier0");
    }
    let o = ctl(&args);
    assert!(o.status.success(), "{principal} tier0={tier0}: {}", stderr(&o));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    v["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["action"].as_str().unwrap().to_owned(),
                x["allowed"].as_bool().unwrap(),
            )
        })
        .collect()
}

#[test]
fn tier0_only_ever_removes_permissions_and_no_principal_can_merge_under_it() {
    let mut merge_without_tier0 = 0;
    for principal in PRINCIPALS {
        let plain = verdicts(principal, false);
        let tier0 = verdicts(principal, true);
        assert_eq!(plain.keys().collect::<Vec<_>>(), tier0.keys().collect::<Vec<_>>());
        for (action, allowed_t0) in &tier0 {
            // Never a higher tier: nothing allowed under --tier0 that is not allowed without it.
            assert!(
                !allowed_t0 || plain[action],
                "{principal}: --tier0 allows `{action}` that the plain run denies"
            );
        }
        assert!(!tier0["merge"], "{principal} can merge under --tier0");
        if plain["merge"] {
            merge_without_tier0 += 1;
        }
    }
    // The flag is not vacuous: at least one principal could merge without it, and lost that with it.
    assert!(
        merge_without_tier0 >= 1,
        "no principal may merge even without --tier0; this row proves nothing"
    );
}

#[test]
fn log_lines_never_reach_stdout_so_json_output_stays_parseable() {
    // `--tier0` makes the authorizer log a warning; that must not land in the JSON on stdout.
    let o = ctl(&[
        "merge",
        "--dry-run",
        "--tier0",
        "--change-id",
        CHG,
        "--repository-id",
        REPO,
        "--principal",
        "merge-queue-controller",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    serde_json::from_str::<serde_json::Value>(&stdout(&o))
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}):\n{}", stdout(&o)));
}

#[test]
fn merge_help_says_its_authorizer_is_a_stub() {
    let help = stdout(&ctl(&["merge", "--help"]));
    let flat = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("CedarStubAuthorizer") && flat.contains("not Cedar"),
        "{help}"
    );
}
#[test]
fn evidence_git_ignores_is_written_not_committed_and_named_in_the_receipt() {
    let d = bump_fixture();
    let p = d.path();
    let keys = tempfile::tempdir().unwrap();
    // The key this row configures, and its id, so the receipt can be held to naming exactly that key
    // (the library row `evidence_written_but_ignored_by_git_names_the_signer_that_signed_it` also
    // covers the throwaway-key case).
    let seed = write_seed(keys.path(), "seed", SEED_A);
    let key_id = key_id_of(&seed, keys.path());
    put(p, ".gitignore", "evidence.jsonl\n");
    git(p, &["add", ".gitignore"]);
    git(p, &["commit", "-q", "-m", "chore: ignore evidence"]);
    let gnupg = tempfile::tempdir().unwrap();
    let o = bump_real(
        p,
        &["--no-sign", "--signing-key-file", seed.to_str().unwrap()],
        gnupg.path(),
    );
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));
    assert!(!files_in_head(p).contains(&"evidence.jsonl".to_owned()));
    assert!(
        p.join("evidence.jsonl").is_file(),
        "ignored evidence should still be on disk"
    );
    let out = stdout(&o);
    assert!(out.contains("written but NOT committed: git ignores it"), "{out}");
    // It was written and signed, so the receipt must name THE key that signed it: not merely some key.
    assert!(
        out.contains(&format!("signed by {key_id} (key from")),
        "the receipt must name the configured key {key_id}:\n{out}"
    );
    assert!(
        !out.contains("CANNOT"),
        "a configured key is verifiable; the receipt must not say otherwise:\n{out}"
    );
    assert!(stderr(&o).contains("warning: evidence:"), "{}", stderr(&o));
    assert_eq!(
        git(p, &["status", "--porcelain", "-uall"]),
        "",
        "an ignored file must not show as untracked"
    );
}

/// The signing key id for a seed file, as `caretakerctl evidence pubkey` reports it.
fn key_id_of(seed: &Path, scratch: &Path) -> String {
    let o = ctl(&[
        "evidence",
        "pubkey",
        "--signing-key-file",
        seed.to_str().unwrap(),
        "--keys-dir",
        scratch.join("pubkeys").to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    stdout(&o)
        .split("for key ")
        .nth(1)
        .expect("`evidence pubkey` names the key")
        .trim()
        .to_owned()
}
// ---------------------------------------------------------------------------------------------
// Who signed the evidence, and can anyone check it?
// ---------------------------------------------------------------------------------------------

const SEED_A: &str = "0000000000000000000000000000000000000000000000000000000000000007";
const SEED_B: &str = "0000000000000000000000000000000000000000000000000000000000000008";

fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn write_seed(dir: &Path, name: &str, seed: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, format!("{seed}\n")).unwrap();
    set_mode(&p, 0o600);
    p
}

#[test]
fn evidence_signed_by_a_configured_key_verifies_end_to_end() {
    let d = bump_fixture();
    let p = d.path();
    let keys = tempfile::tempdir().unwrap();
    let gnupg = tempfile::tempdir().unwrap();
    let seed = write_seed(keys.path(), "seed", SEED_A);

    let o = bump_real(
        p,
        &["--no-sign", "--signing-key-file", seed.to_str().unwrap()],
        gnupg.path(),
    );
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains("signed by ml-dsa-87:"),
        "the receipt must name the key:\n{out}"
    );
    assert!(
        !out.contains("CANNOT"),
        "a stable key must not claim it is unverifiable:\n{out}"
    );
    assert!(
        !stderr(&o).contains("warning: evidence"),
        "verifiable evidence needs no warning:\n{}",
        stderr(&o)
    );

    // The chain actually checks: publish the public half, verify the committed log against it.
    let trust = keys.path().join("trusted");
    let o = ctl(&[
        "evidence",
        "pubkey",
        "--signing-key-file",
        seed.to_str().unwrap(),
        "--keys-dir",
        trust.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let key_id = out
        .split("signed by ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    assert!(
        trust.join(format!("{key_id}.pem")).is_file(),
        "pubkey must write <key id>.pem for the key the receipt named"
    );
    let log = p.join("evidence.jsonl");
    let v = ctl(&[
        "evidence",
        "verify",
        log.to_str().unwrap(),
        "--keys-dir",
        trust.to_str().unwrap(),
    ]);
    assert!(
        v.status.success(),
        "evidence signed by a configured key must verify:\n{}\n{}",
        stdout(&v),
        stderr(&v)
    );
}

#[test]
fn evidence_from_a_throwaway_key_says_so_and_does_not_verify_against_anything() {
    let d = bump_fixture();
    let p = d.path();
    let keys = tempfile::tempdir().unwrap();
    let gnupg = tempfile::tempdir().unwrap();

    let o = bump_real(p, &["--no-sign"], gnupg.path());
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains("CANNOT be verified"),
        "the receipt must say the evidence is unverifiable:\n{out}"
    );
    assert!(out.contains("not kept"), "{out}");
    // Committed evidence signed by a throwaway key still gets a warning on stderr: it looks like an
    // audit trail and is not one.
    assert!(
        stderr(&o).contains("warning: evidence:") && stderr(&o).contains("CANNOT be verified"),
        "{}",
        stderr(&o)
    );
    assert!(
        out.contains("CARETAKERS_BUMP_SIGNING_KEY_FILE"),
        "it must say how to fix it:\n{out}"
    );

    // And it really does not verify, against a key an operator might have registered.
    let seed = write_seed(keys.path(), "seed", SEED_B);
    let trust = keys.path().join("trusted");
    assert!(ctl(&[
        "evidence",
        "pubkey",
        "--signing-key-file",
        seed.to_str().unwrap(),
        "--keys-dir",
        trust.to_str().unwrap()
    ])
    .status
    .success());
    let v = ctl(&[
        "evidence",
        "verify",
        p.join("evidence.jsonl").to_str().unwrap(),
        "--keys-dir",
        trust.to_str().unwrap(),
    ]);
    assert!(
        !v.status.success(),
        "throwaway-key evidence must not verify:\n{}",
        stdout(&v)
    );
}

#[test]
fn a_signing_key_file_that_cannot_be_used_stops_the_bump_instead_of_falling_back() {
    let d = bump_fixture();
    let p = d.path();
    let keys = tempfile::tempdir().unwrap();
    let gnupg = tempfile::tempdir().unwrap();
    let bad = keys.path().join("bad");
    std::fs::write(&bad, "this is not a seed").unwrap();
    set_mode(&bad, 0o600);
    let before = state(p);
    for key in [
        bad.to_str().unwrap().to_owned(),
        keys.path().join("missing").to_str().unwrap().to_owned(),
    ] {
        let o = bump_real(p, &["--no-sign", "--signing-key-file", &key], gnupg.path());
        assert!(!o.status.success(), "{key}: must refuse, got:\n{}", stdout(&o));
        let err = stderr(&o);
        assert!(err.contains("bump failed at step `signer`"), "{err}");
        assert!(
            !err.contains("this is not a seed"),
            "the error must not echo the key file: {err}"
        );
        assert_eq!(state(p), before, "a refused bump changed the checkout");
    }
}

// ---------------------------------------------------------------------------------------------
// Rollback honesty: what was actually changed, and the two documented limits.
// ---------------------------------------------------------------------------------------------

fn set_read_only(p: &Path) {
    let mut perm = std::fs::metadata(p).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(p, perm).unwrap();
}

#[test]
fn a_read_only_manifest_failing_the_write_reports_that_nothing_changed_not_a_failed_rollback() {
    let d = bump_fixture();
    let p = d.path();
    if !mode_guard::require_enforced_modes(
        p,
        "a_read_only_manifest_failing_the_write_reports_that_nothing_changed_not_a_failed_rollback",
    ) {
        return;
    }
    let gnupg = tempfile::tempdir().unwrap();
    set_read_only(&p.join("Cargo.toml"));
    let before = state(p);

    let o = bump_real(p, &["--no-sign"], gnupg.path());
    assert!(!o.status.success(), "{}", stdout(&o));
    let err = stderr(&o);
    assert!(err.contains("bump failed at step `write Cargo.toml`"), "{err}");
    assert!(
        err.contains("no file had changed"),
        "the error must say nothing changed:\n{err}"
    );
    assert!(
        !err.contains("ROLLBACK FAILED"),
        "nothing changed, so there was no rollback to fail:\n{err}"
    );
    assert_eq!(state(p), before);
}

#[test]
fn a_read_only_changelog_restores_what_the_bump_had_already_written_and_not_the_changelog() {
    let d = bump_fixture();
    let p = d.path();
    if !mode_guard::require_enforced_modes(
        p,
        "a_read_only_changelog_restores_what_the_bump_had_already_written_and_not_the_changelog",
    ) {
        return;
    }
    let gnupg = tempfile::tempdir().unwrap();
    set_read_only(&p.join("CHANGELOG.md"));
    let before = state(p);

    let o = bump_real(p, &["--no-sign"], gnupg.path());
    assert!(!o.status.success(), "{}", stdout(&o));
    let err = stderr(&o);
    assert!(err.contains("bump failed at step `write CHANGELOG.md`"), "{err}");
    assert!(!err.contains("ROLLBACK FAILED"), "{err}");
    let restored = &err[err
        .find("restored")
        .expect("the manifest had been rewritten, so something was restored")..];
    assert!(restored.contains("Cargo.toml"), "{err}");
    assert!(
        !restored.contains("CHANGELOG"),
        "the changelog never changed and must not be listed as restored:\n{err}"
    );
    assert_eq!(state(p), before);
}

/// DOCUMENTED LIMIT (a): rollback un-stages the user's own staged edits to the files it manages.
/// Their content is intact; only the index state goes back to "modified, not staged".
#[test]
fn rollback_unstages_the_users_own_staged_edit_but_keeps_its_content() {
    let d = bump_fixture();
    let p = d.path();
    let gnupg = tempfile::tempdir().unwrap();
    put(p, "CHANGELOG.md", "# Changelog\n\nstaged edit\n");
    git(p, &["add", "CHANGELOG.md"]);
    put(
        p,
        "CHANGELOG.md",
        "# Changelog\n\nstaged edit\n\nunstaged edit on top\n",
    );
    let content = read(p, "CHANGELOG.md");
    assert!(git(p, &["status", "--porcelain"]).contains("MM CHANGELOG.md"));
    let (head, tags) = (git(p, &["rev-parse", "HEAD"]), git(p, &["tag", "-l"]));

    // Signed with no key: the commit is made, then the tag fails, and everything is rolled back.
    let o = bump_real(p, &[], gnupg.path());
    assert!(!o.status.success(), "{}", stdout(&o));
    assert!(stderr(&o).contains("bump failed at step `tag`"), "{}", stderr(&o));

    assert_eq!(
        read(p, "CHANGELOG.md"),
        content,
        "the user's edit must survive the rollback"
    );
    assert_eq!(
        (git(p, &["rev-parse", "HEAD"]), git(p, &["tag", "-l"])),
        (head, tags)
    );
    let status = git(p, &["status", "--porcelain"]);
    assert!(
        status.contains(" M CHANGELOG.md") && !status.contains("MM CHANGELOG.md"),
        "expected ' M' after rollback:\n{status}"
    );
}

/// DOCUMENTED LIMIT (b): an `evidence.jsonl` that is a directory fails the whole bump before any write.
#[test]
fn an_evidence_path_that_is_a_directory_fails_the_bump_before_any_write() {
    let d = bump_fixture();
    let p = d.path();
    let gnupg = tempfile::tempdir().unwrap();
    std::fs::create_dir(p.join("evidence.jsonl")).unwrap();
    std::fs::write(p.join("evidence.jsonl").join("keep"), "x").unwrap();
    let before = state(p);

    let o = bump_real(p, &["--no-sign"], gnupg.path());
    assert!(!o.status.success(), "{}", stdout(&o));
    assert!(
        stderr(&o).contains("evidence.jsonl"),
        "the error must name the path:\n{}",
        stderr(&o)
    );
    assert_eq!(state(p), before);
    assert!(p.join("evidence.jsonl").join("keep").is_file());
}

// ---------------------------------------------------------------------------------------------
// The signing seed must be owner-only.
// ---------------------------------------------------------------------------------------------

#[test]
fn a_world_readable_seed_is_refused_by_name_with_its_mode_before_anything_is_written_or_signed() {
    let d = bump_fixture();
    let p = d.path();
    let keys = tempfile::tempdir().unwrap();
    let gnupg = tempfile::tempdir().unwrap();
    let seed = write_seed(keys.path(), "seed", SEED_A);
    let before = state(p);
    for (mode, shown) in [(0o644, "0644"), (0o640, "0640"), (0o604, "0604")] {
        set_mode(&seed, mode);
        let o = bump_real(
            p,
            &["--no-sign", "--signing-key-file", seed.to_str().unwrap()],
            gnupg.path(),
        );
        assert!(!o.status.success(), "{shown}: must be refused:\n{}", stdout(&o));
        let err = stderr(&o);
        assert!(err.contains("bump failed at step `signer`"), "{shown}: {err}");
        assert!(
            err.contains(shown) && err.contains("group or other"),
            "{shown}: the error must name the mode:\n{err}"
        );
        // Nothing was written, committed, tagged or signed.
        assert_eq!(state(p), before, "{shown}: a refused bump changed the checkout");
        assert!(
            !p.join("evidence.jsonl").exists(),
            "{shown}: evidence was written under a refused key"
        );
        assert!(
            !stdout(&o).contains("signed by"),
            "{shown}: nothing was signed:\n{}",
            stdout(&o)
        );
    }
}

#[test]
fn an_owner_only_seed_is_accepted_at_0400() {
    let d = bump_fixture();
    let p = d.path();
    let keys = tempfile::tempdir().unwrap();
    let gnupg = tempfile::tempdir().unwrap();
    let seed = write_seed(keys.path(), "seed", SEED_A);
    set_mode(&seed, 0o400);
    let o = bump_real(
        p,
        &["--no-sign", "--signing-key-file", seed.to_str().unwrap()],
        gnupg.path(),
    );
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("signed by ml-dsa-87:"), "{}", stdout(&o));
}

#[test]
fn evidence_pubkey_applies_the_same_seed_mode_rule() {
    let keys = tempfile::tempdir().unwrap();
    let seed = write_seed(keys.path(), "seed", SEED_A);
    set_mode(&seed, 0o644);
    let o = ctl(&["evidence", "pubkey", "--signing-key-file", seed.to_str().unwrap()]);
    assert!(!o.status.success(), "{}", stdout(&o));
    assert!(stderr(&o).contains("0644"), "{}", stderr(&o));
    set_mode(&seed, 0o600);
    assert!(
        ctl(&["evidence", "pubkey", "--signing-key-file", seed.to_str().unwrap()])
            .status
            .success()
    );
}

#[test]
fn an_unwritable_tracked_evidence_file_gives_a_not_written_receipt_with_no_signer_anywhere() {
    let d = bump_fixture();
    let p = d.path();
    if !mode_guard::require_enforced_modes(
        p,
        "an_unwritable_tracked_evidence_file_gives_a_not_written_receipt_with_no_signer_anywhere",
    ) {
        return;
    }
    let keys = tempfile::tempdir().unwrap();
    let gnupg = tempfile::tempdir().unwrap();
    // A real configured key, so a receipt that named a signer anyway would have one to name.
    let seed = write_seed(keys.path(), "seed", SEED_A);
    let key_id = key_id_of(&seed, keys.path());
    put(p, "evidence.jsonl", "{\"earlier\":\"release\"}\n");
    git(p, &["add", "evidence.jsonl"]);
    git(p, &["commit", "-q", "-m", "chore: track evidence"]);
    set_read_only(&p.join("evidence.jsonl"));
    let before = read(p, "evidence.jsonl");

    let o = bump_real(
        p,
        &["--no-sign", "--signing-key-file", seed.to_str().unwrap()],
        gnupg.path(),
    );
    assert!(
        o.status.success(),
        "the bump itself completes:\n{}\n{}",
        stdout(&o),
        stderr(&o)
    );
    let all = format!("{}\n{}", stdout(&o), stderr(&o));
    assert!(all.contains("evidence: NOT WRITTEN"), "{all}");
    for forbidden in ["signed by", "verify with", "ml-dsa-87", key_id.as_str()] {
        assert!(
            !all.contains(forbidden),
            "a not-written receipt must not mention `{forbidden}`:\n{all}"
        );
    }
    assert_eq!(read(p, "evidence.jsonl"), before);
}
