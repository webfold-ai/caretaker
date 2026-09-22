//! Docker identifier validation. Adapted directly from cirun-agent's
//! `is_safe_docker_identifier`/flag-injection defense (`src/executor/docker.rs` — see
//! `THIRD-PARTY-NOTICES.md`): a positional `docker` CLI argument (an image reference here; a
//! container name/image there) that starts with `-` is parsed as a flag, not a value — a job
//! whose `image` field is attacker-influenced (a rendered template, an imported pipeline config)
//! could otherwise smuggle `--privileged`/`-v /:/host`/etc past the intended argument position.

/// `true` if `s` is safe to place as a bare positional argument to the `docker` CLI: no leading
/// `-` (which `docker` would parse as a flag), only characters a real OCI image reference or
/// docker identifier actually uses.
#[must_use]
pub fn is_safe_docker_identifier(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    if s.starts_with('-') {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'@'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_image_references() {
        for s in [
            "alpine:3.20",
            "ghcr.io/example/image:latest",
            "image@sha256:abcdef0123",
            "docker.io/library/rust:1.85-slim",
        ] {
            assert!(is_safe_docker_identifier(s), "rejected: {s}");
        }
    }

    #[test]
    fn rejects_flag_shapes() {
        for s in ["--privileged", "-v=/:/host", "--security-opt=apparmor=unconfined", "-"] {
            assert!(!is_safe_docker_identifier(s), "accepted leading-dash: {s}");
        }
    }

    #[test]
    fn rejects_shell_metacharacters_and_whitespace() {
        for s in ["alpine;rm -rf /", "alpine image", "alpine`whoami`", "alpine|sh"] {
            assert!(!is_safe_docker_identifier(s), "accepted: {s:?}");
        }
    }

    #[test]
    fn rejects_empty_and_overlong_strings() {
        assert!(!is_safe_docker_identifier(""));
        assert!(!is_safe_docker_identifier(&"a".repeat(256)));
        assert!(is_safe_docker_identifier(&"a".repeat(255)));
    }
}
