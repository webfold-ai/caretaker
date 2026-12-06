//! `caretakerctl bump | drift | plan | merge`: listed in `--help`, `--dry-run` mutates nothing, and a
//! broken call exits non-zero. Real processes (`CARGO_BIN_EXE_caretakerctl`), a real git fixture,
//! no network: `plan` reads its version sets from a file.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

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
        "merge", "--change-id", CHG, "--repository-id", REPO,
        "--repo-root", p.join("sub").to_str().unwrap(),
        "--candidates-dir", cands.path().to_str().unwrap(),
        "--target-sha", &head, "--head-sha", &head,
    ]);
    assert!(!o.status.success(), "must refuse:\n{}", stdout(&o));
    assert!(stderr(&o).contains("inside the checkout"), "named refusal expected:\n{}", stderr(&o));
    assert_eq!(snapshot(p), before);
    assert!(!p.join(".caretaker").exists());
    assert!(std::fs::read_dir(cands.path()).unwrap().next().is_none(), "a refusal must create nothing");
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
        "merge", "--change-id", CHG, "--repository-id", REPO, "--method", "squash",
        "--repo-root", p.to_str().unwrap(), "--candidates-dir", cands.path().to_str().unwrap(),
        "--target-sha", &target, "--head-sha", &head,
    ]);
    assert!(o.status.success(), "{}\n{}", stdout(&o), stderr(&o));
    let outcome = second_json(&stdout(&o));
    assert_eq!(outcome["candidate"]["state"], "built");
    let wt = std::fs::canonicalize(outcome["worktree"].as_str().unwrap()).unwrap();
    assert!(!wt.starts_with(std::fs::canonicalize(p).unwrap()), "{wt:?} is inside the checkout");
    assert!(wt.join("NOTES.txt").is_file(), "the change is in the candidate");
    assert_eq!(snapshot(p), before, "the parent checkout changed");
}
