//! The roadrunner backend is opt-in (`CARETAKER_RUNNER=roadrunner`): off by default, and a
//! misconfigured opt-in fails the run instead of quietly verifying locally.

use std::path::Path;
use std::process::{Command, Output};

fn repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["commit", "-q", "--allow-empty", "-m", "init"]);
    dir
}

fn verify(dir: &Path, env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_caretakerctl"));
    c.args(["verify", "--profile", "toolchain", "--workdir"]).arg(dir);
    for k in [
        "CARETAKER_RUNNER",
        "CARETAKER_RUNNER_IOTADB_ADDR",
        "CARETAKER_RUNNER_SIGNING_KEY_FILE",
        "CARETAKER_RUNNER_IMAGE",
        "CARETAKER_RUNNER_REPO_URL",
        "CARETAKER_RUNNER_QUEUE",
    ] {
        c.env_remove(k);
    }
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().unwrap()
}

#[test]
fn off_by_default_the_run_stays_local() {
    let dir = repo();
    let out = verify(dir.path(), &[]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!text.contains("roadrunner"), "{text}");
}

#[test]
fn a_misconfigured_opt_in_fails_and_names_the_missing_variable() {
    let dir = repo();
    let out = verify(dir.path(), &[("CARETAKER_RUNNER", "roadrunner")]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("CARETAKER_RUNNER_IOTADB_ADDR"), "{err}");
}

#[test]
fn an_unknown_switch_value_fails() {
    let dir = repo();
    let out = verify(dir.path(), &[("CARETAKER_RUNNER", "yes")]);
    assert!(!out.status.success());
}
