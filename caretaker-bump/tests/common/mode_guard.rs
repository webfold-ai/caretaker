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
    match mode_guard(modes_are_enforced(dir), current_uid(), require) {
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
    assert_eq!(why, "file modes not enforced for uid 0: mode-dependent rows skipped");
    let line = skip_line("some_row", &why);
    assert_eq!(line, "SKIPPED some_row: file modes not enforced for uid 0: mode-dependent rows skipped");
    // Enforced modes: run the row.
    assert_eq!(mode_guard(true, Some(1000), false), ModeGuard::Run);
    assert_eq!(mode_guard(true, Some(1000), true), ModeGuard::Run);
}

pub fn row_when_a_run_requires_the_mode_rows_a_skip_is_a_failure_not_a_green() {
    let ModeGuard::Fail(why) = mode_guard(false, Some(0), true) else {
        panic!("with {REQUIRE_ENV} set, not being able to run the mode rows must fail");
    };
    assert!(why.contains("file modes not enforced for uid 0") && why.contains(REQUIRE_ENV), "{why}");
    // An unknown uid is reported as unknown, not as 0.
    let ModeGuard::Skip(why) = mode_guard(false, None, false) else { panic!() };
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
