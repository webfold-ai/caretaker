//! Shared by every row that needs a file the process cannot write (a read-only manifest, changelog
//! or evidence file). Included by path into `caretaker-bump`'s unit tests, its integration tests and
//! `caretakerctl`'s, so there is one guard, not three.
//!
//! Those rows cannot be built when file modes are not enforced, which is the case for uid 0 (a root
//! container, a root CI job). Returning early from such a row makes it PASS without testing anything,
//! and a suite that looks green because it did not run is worse than one that says so. So:
//!
//! * the guard **skips visibly**: it writes `SKIPPED <test>: file modes not enforced for uid 0:
//!   mode-dependent rows skipped` straight to the real stderr, which libtest does not capture, so the
//!   line shows in a plain `cargo test` even though the row passed;
//! * with `CARETAKER_REQUIRE_MODE_ROWS=1` a skip is a **failure** instead, for a CI job that must
//!   actually run them (it fails loudly under root rather than reporting a hollow green).

#![allow(dead_code)]

use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Test-only: set to anything but empty or `0` to make the guard behave as if modes are NOT enforced,
/// whoever runs it. Used by the child-process row to exercise the skip and fail paths as a normal user.
pub const FORCE_ENV: &str = "CARETAKER_TEST_FORCE_MODES_UNENFORCED";

/// Set to anything but empty or `0` to turn a skip into a failure.
pub const REQUIRE_ENV: &str = "CARETAKER_REQUIRE_MODE_ROWS";

/// What a mode-dependent row should do.
#[derive(Debug, PartialEq, Eq)]
pub enum ModeGuard {
    /// Modes are enforced: run the row.
    Run,
    /// Modes are not enforced: skip, and say why.
    Skip(String),
    /// Modes are not enforced and the run demanded these rows: fail.
    Fail(String),
}

/// The decision, with no I/O so it can be tested for a uid this process does not have.
pub fn mode_guard(enforced: bool, uid: Option<u32>, require: bool) -> ModeGuard {
    if enforced {
        return ModeGuard::Run;
    }
    let who = uid.map_or_else(|| "unknown".to_owned(), |u| u.to_string());
    let msg = format!("file modes not enforced for uid {who}: mode-dependent rows skipped");
    if require {
        ModeGuard::Fail(format!("{msg}; {REQUIRE_ENV} is set, so skipping is a failure"))
    } else {
        ModeGuard::Skip(msg)
    }
}

/// The effective uid of this process, read from the owner of `/proc/self` (no dependency needed).
pub fn current_uid() -> Option<u32> {
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Can this process be stopped from writing a file by its mode? (False for uid 0.)
pub fn modes_are_enforced(dir: &Path) -> bool {
    let probe = dir.join(".mode-probe");
    std::fs::write(&probe, "x").unwrap();
    let mut perm = std::fs::metadata(&probe).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&probe, perm).unwrap();
    let enforced = std::fs::write(&probe, "y").is_err();
    let _ = std::fs::remove_file(&probe);
    enforced
}

/// The line a skip prints.
pub fn skip_line(test: &str, why: &str) -> String {
    format!("SKIPPED {test}: {why}")
}

/// Call at the top of a mode-dependent row: `if !require_enforced_modes(dir, "name") { return; }`.
/// Returns `true` to run the row. Otherwise prints a visible skip and returns `false`, or panics if the
/// run requires these rows.
pub fn require_enforced_modes(dir: &Path, test: &str) -> bool {
    let require = std::env::var_os(REQUIRE_ENV).is_some_and(|v| !v.is_empty() && v != "0");
    let forced = std::env::var_os(FORCE_ENV).is_some_and(|v| !v.is_empty() && v != "0");
    let enforced = !forced && modes_are_enforced(dir);
    match mode_guard(enforced, current_uid(), require) {
        ModeGuard::Run => true,
        ModeGuard::Skip(why) => {
            // Direct to the real stderr: `eprintln!` would be captured and hidden for a passing row.
            let _ = writeln!(std::io::stderr(), "{}", skip_line(test, &why));
            false
        }
        ModeGuard::Fail(why) => panic!("{test}: {why}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Row bodies for the guard itself, shared like `receipt_rows.rs`: called from the integration test
// AND from `#[cfg(test)]` wrappers in the lib, so `cargo test --workspace --lib` (what CI runs)
// executes them.
// ---------------------------------------------------------------------------------------------

pub fn row_when_modes_are_not_enforced_the_guard_skips_visibly_and_says_why() {
    // The case a root container hits, simulated: this run may not be root, so ask the decision directly.
    let ModeGuard::Skip(why) = mode_guard(false, Some(0), false) else {
        panic!("a run where modes are not enforced must skip, not run and not stay silent");
    };
    assert_eq!(
        why,
        "file modes not enforced for uid 0: mode-dependent rows skipped"
    );
    let line = skip_line("some_row", &why);
    assert_eq!(
        line,
        "SKIPPED some_row: file modes not enforced for uid 0: mode-dependent rows skipped"
    );
    // Enforced modes: run the row.
    assert_eq!(mode_guard(true, Some(1000), false), ModeGuard::Run);
    assert_eq!(mode_guard(true, Some(1000), true), ModeGuard::Run);
}

pub fn row_when_a_run_requires_the_mode_rows_a_skip_is_a_failure_not_a_green() {
    let ModeGuard::Fail(why) = mode_guard(false, Some(0), true) else {
        panic!("with {REQUIRE_ENV} set, not being able to run the mode rows must fail");
    };
    assert!(
        why.contains("file modes not enforced for uid 0") && why.contains(REQUIRE_ENV),
        "{why}"
    );
    // An unknown uid is reported as unknown, not as 0.
    let ModeGuard::Skip(why) = mode_guard(false, None, false) else {
        panic!()
    };
    assert!(why.contains("uid unknown"), "{why}");
}

/// The probe must agree with reality: modes are enforced exactly when the process is not uid 0. If
/// this ever disagreed, the guard would skip rows it could run, or run rows it cannot build.
pub fn row_the_mode_probe_agrees_with_the_effective_uid() {
    let d = tempfile::tempdir().unwrap();
    let enforced = modes_are_enforced(d.path());
    match current_uid() {
        Some(uid) => assert_eq!(enforced, uid != 0, "uid {uid}: probe says enforced={enforced}"),
        None => eprintln!("cannot read the effective uid here; probe says enforced={enforced}"),
    }
}

// ---------------------------------------------------------------------------------------------
// The guard's SIDE EFFECTS, as a child process.
//
// The rows above test the guard's *decision* as a pure function. What actually protects a root CI
// run is two side effects of `require_enforced_modes`: it writes the SKIPPED line to the real
// stderr, and it panics when the run requires the rows. Neither is visible to a pure test, and each
// can be deleted while the suite stays green (remove the `writeln!`; or replace the env read with
// `false`). So this row runs a mode-dependent row in a CHILD copy of this very test binary, with the
// decision forced to "not enforced" (`FORCE_ENV`), and checks what the child really did.
// ---------------------------------------------------------------------------------------------

/// Run `child_row` (a full libtest name, e.g. `apply::shared_rows::…` or a bare integration name) in a
/// child copy of this test binary. `--exact` and one thread, so exactly that row runs.
fn run_child(child_row: &str, force: bool, require: Option<&str>) -> std::process::Output {
    let mut c = std::process::Command::new(std::env::current_exe().unwrap());
    c.args([child_row, "--exact", "--test-threads=1"]);
    c.env_remove(REQUIRE_ENV).env_remove(FORCE_ENV);
    if force {
        c.env(FORCE_ENV, "1");
    }
    if let Some(v) = require {
        c.env(REQUIRE_ENV, v);
    }
    c.output().unwrap()
}

pub fn row_the_guard_really_prints_skipped_and_really_fails_when_required(child_row: &str) {
    let bare = child_row.rsplit("::").next().unwrap();
    let text = |o: &std::process::Output| {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    };

    // 1. Forced unenforced, not required: the row passes AND says it skipped, on the real stderr.
    let o = run_child(child_row, true, None);
    let all = text(&o);
    assert!(o.status.success(), "a forced skip must not fail the run:\n{all}");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("1 passed"),
        "the child must have run exactly that row:\n{all}"
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(&format!("SKIPPED {bare}: file modes not enforced for uid"))
            && err.contains("mode-dependent rows skipped"),
        "a skipped row must print its SKIPPED line to stderr (a hollow green is silent):\n{all}"
    );

    // 2. Forced unenforced AND required: the same row must FAIL, naming why, not pass hollow.
    let o = run_child(child_row, true, Some("1"));
    let all = text(&o);
    assert!(
        !o.status.success(),
        "with {REQUIRE_ENV}=1 a skip must fail the run:\n{all}"
    );
    assert!(
        all.contains(&format!("{REQUIRE_ENV} is set, so skipping is a failure"))
            && all.contains("file modes not enforced"),
        "the failure must say why:\n{all}"
    );

    // 3. `0` and empty mean "not required": still a skip, still visible.
    for v in ["0", ""] {
        let o = run_child(child_row, true, Some(v));
        assert!(
            o.status.success(),
            "{REQUIRE_ENV}={v:?} must not require the rows:\n{}",
            text(&o)
        );
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(&format!("SKIPPED {bare}")),
            "{}",
            text(&o)
        );
    }

    // 4. Negative control: not forced, and not root, the row RUNS and prints no skip. (As uid 0 it would
    //    legitimately skip, so this is only checkable for a non-root user.)
    if current_uid() != Some(0) {
        let o = run_child(child_row, false, None);
        let all = text(&o);
        assert!(o.status.success(), "{all}");
        assert!(String::from_utf8_lossy(&o.stdout).contains("1 passed"), "{all}");
        assert!(
            !String::from_utf8_lossy(&o.stderr).contains("SKIPPED"),
            "a row that ran must not claim a skip:\n{all}"
        );
    }
}
