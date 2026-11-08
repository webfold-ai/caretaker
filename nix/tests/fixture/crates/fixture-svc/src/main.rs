//! Fixture binary: prints its greeting to stdout via `std::io` and exits.
#![forbid(unsafe_code)]

use std::io::Write;

fn main() -> std::process::ExitCode {
    let line = fixture_svc::greeting(1);
    match writeln!(std::io::stdout(), "{line}") {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}
