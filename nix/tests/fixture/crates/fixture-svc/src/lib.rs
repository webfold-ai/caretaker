//! Fixture library for the tas-nix-build pipeline tests.
#![forbid(unsafe_code)]

/// Render a greeting with a counter. Pure and deterministic.
#[must_use]
pub fn greeting(n: u64) -> String {
    let mut buf = itoa::Buffer::new();
    format!("fixture-svc ready, build slot {}", buf.format(n))
}

#[cfg(test)]
mod tests {
    use super::greeting;

    #[test]
    fn greeting_embeds_the_counter() {
        assert_eq!(greeting(7), "fixture-svc ready, build slot 7");
    }

    #[test]
    fn greeting_is_deterministic() {
        assert_eq!(greeting(0), greeting(0));
    }
}
