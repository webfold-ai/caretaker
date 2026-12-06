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
