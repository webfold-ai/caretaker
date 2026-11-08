//! Prints the embedded build time. Not reproducible by construction.
#![forbid(unsafe_code)]

use std::io::Write;

fn main() -> std::process::ExitCode {
    match writeln!(std::io::stdout(), "built at {}", env!("CANARY_BUILD_TIME")) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}
