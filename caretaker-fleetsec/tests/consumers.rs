//! Consumer wiring tests. Engaging uses the stand-in store only (never the real switch); every cache
//! directory lives inside the build tree, never `/tmp` or the home directory.

mod common;
use caretaker_fleetsec::consumer::{self, classify_gh, GhClass, OnError, Source};
use caretaker_fleetsec::killswitch::{self, Capability, Decision, OwnerAuthority};
use caretaker_fleetsec::RespStore;
use common::fake_iotadb;
use std::path::PathBuf;

fn dir(name: &str) -> PathBuf {
    let d =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fleetsec-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn args(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

#[test]
fn released_switch_allows_and_unreachable_store_follows_the_consumer_policy() {
    let d = dir("policy");
    let live = RespStore::new(fake_iotadb());
    let v = consumer::check(&live, Capability::BoxRun, &d, OnError::Allow);
    assert_eq!(
        (v.decision, v.source, v.warning),
        (Decision::Allow, Source::Live, None)
    );

    let dead = RespStore::new("127.0.0.1:1");
    // box-run: fail open, loudly
    let open = consumer::check(&dead, Capability::BoxRun, &d, OnError::Allow);
    assert_eq!(open.decision, Decision::Allow);
    assert_eq!(open.source, Source::ErrorPolicy);
    assert!(open.warning.unwrap().contains("NOT checked"));
    // push / gh: fail closed
    let closed = consumer::check(&dead, Capability::GitPush, &d, OnError::Deny);
    assert!(matches!(closed.decision, Decision::Deny(_)));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn an_outage_never_releases_a_switch_that_was_last_seen_engaged() {
    let d = dir("cache");
    let live = RespStore::new(fake_iotadb());
    // engage on the STAND-IN store only (a test double, not the fleet switch)
    let auth = OwnerAuthority::from_confirmation("test", killswitch::OWNER_PHRASE).unwrap();
    killswitch::engage(&live, &auth, "test drill on stand-in").unwrap();
    let v = consumer::check(&live, Capability::GitPush, &d, OnError::Allow);
    assert!(matches!(v.decision, Decision::Deny(_)));
    assert_eq!(v.source, Source::Live);

    // the store goes away: even a fail-open consumer denies, because the last known state was engaged
    let dead = RespStore::new("127.0.0.1:1");
    let v = consumer::check(&dead, Capability::BoxRun, &d, OnError::Allow);
    assert!(matches!(v.decision, Decision::Deny(_)));
    assert_eq!(v.source, Source::CacheEngaged);

    // release on the stand-in, re-read: the cache follows
    killswitch::release(&live, &auth, "end of test").unwrap();
    assert_eq!(
        consumer::check(&live, Capability::GitPush, &d, OnError::Deny).decision,
        Decision::Allow
    );
    let v = consumer::check(&dead, Capability::BoxRun, &d, OnError::Allow);
    assert_eq!(v.decision, Decision::Allow);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn gh_classifier_passes_reads_and_stops_everything_unknown() {
    for ok in [
        "pr view 5",
        "pr list",
        "run watch 1",
        "repo view",
        "auth status",
        "api repos/o/r/pulls",
        "api -X GET repos/o/r",
        "--version",
        "pr checks 3",
    ] {
        assert_eq!(classify_gh(&args(ok)), GhClass::ReadOnly, "{ok}");
    }
    for bad in [
        "pr create --title x",
        "pr merge 5",
        "repo delete o/r",
        "release create v1",
        "api -X POST repos/o/r/issues",
        "api repos/o/r/issues -f title=x",
        "api repos/o/r/issues -ftitle=x",
        "api --method=DELETE repos/o/r",
        "api graphql -f query=x",
        "workflow run ci.yml",
        "somenewverb",
        "",
    ] {
        assert_eq!(classify_gh(&args(bad)), GhClass::Mutating, "{bad}");
    }
}

#[test]
fn generated_scripts_contain_no_policy_only_calls() {
    let hook = consumer::pre_push_hook("fleetsec");
    assert!(hook.contains("gate git-push --on-error deny"));
    assert!(hook.contains("pre-push"));
    let shim = consumer::gh_shim("fleetsec");
    assert!(shim.contains("gh-guard --"));
    for s in [hook, shim] {
        assert!(s.starts_with("#!/bin/sh"));
        assert!(
            !s.contains("engage"),
            "a generated script must never trip the switch"
        );
    }
}

fn fleetsec(iotadb: &str, state: &std::path::Path) -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_fleetsec"));
    c.env("FLEETSEC_IOTADB", iotadb).env("FLEETSEC_STATE_DIR", state);
    c
}

#[test]
fn installed_hook_and_gh_shim_work_end_to_end_without_touching_git_config() {
    let d = dir("e2e");
    let state = d.join("state");
    let hooks = d.join("hooks");
    let bin = env!("CARGO_BIN_EXE_fleetsec");

    // install writes both files and refuses to overwrite
    let out = fleetsec("unused:1", &state)
        .args(["hooks", "install", "--dir"])
        .arg(&hooks)
        .args(["--bin", bin])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("NOT enabled"));
    let again = fleetsec("unused:1", &state)
        .args(["hooks", "install", "--dir"])
        .arg(&hooks)
        .args(["--bin", bin])
        .output()
        .unwrap();
    assert!(!again.status.success());

    // a fake "real gh" that proves the shim reached it
    let real = d.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let fake_gh = real.join("gh");
    std::fs::write(&fake_gh, "#!/bin/sh\necho REAL-GH-RAN \"$@\"\n").unwrap();
    std::fs::set_permissions(&fake_gh, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let path = format!("{}:{}:/usr/bin:/bin", hooks.join("bin").display(), real.display());

    let live = fake_iotadb();
    let run = |db: &str, script: &std::path::Path, a: &[&str]| {
        std::process::Command::new(script)
            .args(a)
            .current_dir(&d)
            .env("PATH", &path)
            .env("FLEETSEC_IOTADB", db)
            .env("FLEETSEC_STATE_DIR", &state)
            .output()
            .unwrap()
    };
    let gh = hooks.join("bin/gh");
    let hook = hooks.join("pre-push");

    // live store, switch not engaged: push allowed, gh mutation reaches the real gh
    assert!(run(&live, &hook, &["origin", "url"]).status.success());
    let o = run(&live, &gh, &["pr", "create"]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("REAL-GH-RAN pr create"));

    // dead store, nothing cached engaged: read-only gh still passes, mutations and pushes fail closed
    let dead = "127.0.0.1:1";
    assert!(String::from_utf8_lossy(&run(dead, &gh, &["pr", "view", "5"]).stdout).contains("REAL-GH-RAN"));
    let o = run(dead, &gh, &["pr", "merge", "5"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("REAL-GH-RAN"));
    assert_eq!(run(dead, &hook, &["origin", "url"]).status.code(), Some(1));

    // box-run's call: fail open on error, with the warning on stderr
    let o = fleetsec(dead, &state)
        .args(["gate", "box-run", "--on-error", "allow"])
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("NOT checked"));
    std::fs::remove_dir_all(d).unwrap();
}

#[cfg(unix)]
#[test]
fn every_hook_sees_the_same_tuples_and_verifier_failure_stops_the_chain() {
    use std::{
        fs,
        io::Write,
        os::unix::fs::PermissionsExt,
        process::{Command, Stdio},
    };
    let d = dir("tuples").canonicalize().unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&d)
        .status()
        .unwrap()
        .success());
    fs::create_dir(d.join(".githooks")).unwrap();
    let write = |name: &str, body: &str| {
        let path = d.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    write("verify", "cat > verified");
    write(".git/hooks/pre-push", "cat > common");
    write(".githooks/pre-push", "cat > local");
    fs::write(
        d.join("hook"),
        consumer::pre_push_hook("/bin/true").replace("/usr/local/bin/fleet-commit-guard", "./verify"),
    )
    .unwrap();
    let tuples = b"HEAD id refs/heads/one old\nHEAD id refs/heads/two old\n";
    let run = || {
        let mut p = Command::new("/bin/sh")
            .args(["hook", "origin", "url"])
            .current_dir(&d)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(tuples).unwrap();
        p.wait().unwrap().success()
    };
    assert!(run());
    for name in ["verified", "common", "local"] {
        assert_eq!(fs::read(d.join(name)).unwrap(), tuples);
        fs::remove_file(d.join(name)).unwrap();
    }
    write("verify", "exit 1");
    assert!(!run());
    assert!(!d.join("common").exists() && !d.join("local").exists());
    fs::remove_dir_all(d).unwrap();
}
