//! A service skeleton: prints its greeting and exits. Replace it.
use std::io::Write as _;

/// The greeting.
#[must_use]
pub fn greeting(name: &str) -> String {
    format!("hello, {name}")
}

fn main() -> std::process::ExitCode {
    let name = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "world".to_string());
    match writeln!(std::io::stdout(), "{}", greeting(&name)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::greeting;

    #[test]
    fn greets() {
        assert_eq!(greeting("tas"), "hello, tas");
    }
}
