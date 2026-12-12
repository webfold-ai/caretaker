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

/// Conservative distribution-reference subset with an immutable SHA-256 digest.
/// Tags may accompany the digest, but never substitute for it. Unsupported name
/// spellings fail closed; build output tags use `is_safe_docker_identifier` instead.
#[must_use]
pub fn is_digest_pinned_image(s: &str) -> bool {
    if !is_safe_docker_identifier(s) {
        return false;
    }
    let Some((name, digest)) = s.split_once("@sha256:") else {
        return false;
    };
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let mut parts: Vec<_> = name.split('/').collect();
    let Some(last) = parts.pop() else {
        return false;
    };
    let (last, tag) = last
        .split_once(':')
        .map_or((last, None), |(n, t)| (n, Some(t)));
    if let Some(tag) = tag {
        if tag.is_empty()
            || tag.len() > 128
            || tag.starts_with(['.', '-'])
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return false;
        }
    }
    if !parts.is_empty() && (parts[0].contains(['.', ':']) || parts[0] == "localhost") {
        let registry = parts.remove(0);
        let (host, port) = registry
            .split_once(':')
            .map_or((registry, None), |(h, p)| (h, Some(p)));
        if port.is_some_and(|p| p.parse::<u16>().map_or(true, |n| n == 0))
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return false;
        }
    }
    parts.push(last);
    parts.iter().all(|part| {
        let mut previous_separator = true;
        for b in part.bytes() {
            if b.is_ascii_lowercase() || b.is_ascii_digit() {
                previous_separator = false;
            } else if matches!(b, b'.' | b'_' | b'-') && !previous_separator {
                previous_separator = true;
            } else {
                return false;
            }
        }
        !previous_separator
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_references_require_a_valid_name_and_full_lowercase_sha256() {
        let digest = "a1".repeat(32);
        for name in [
            "alpine",
            "alpine:3.20",
            "ghcr.io/team/image",
            "localhost:5000/team/image:v1",
        ] {
            assert!(
                is_digest_pinned_image(&format!("{name}@sha256:{digest}")),
                "{name}"
            );
        }
        for bad in [
            "",
            "alpine",
            "alpine:3.20",
            "--privileged",
            "@sha256:",
            "alpine@sha256:abc",
            "alpine@sha512:abc",
        ] {
            assert!(!is_digest_pinned_image(bad), "{bad}");
        }
        for name in [
            "",
            "-image",
            "/image",
            "team//image",
            "image/",
            "IMAGE",
            "image:",
            "host:0/image",
            "host:abc/image",
            "host:65536/image",
            "host:/image",
            "a@b",
            "image:bad:tag",
        ] {
            assert!(
                !is_digest_pinned_image(&format!("{name}@sha256:{digest}")),
                "{name}"
            );
        }
        for digest in [
            "a".repeat(63),
            "a".repeat(65),
            "G".repeat(64),
            "A".repeat(64),
        ] {
            assert!(!is_digest_pinned_image(&format!("image@sha256:{digest}")));
        }
    }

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
        for s in [
            "--privileged",
            "-v=/:/host",
            "--security-opt=apparmor=unconfined",
            "-",
        ] {
            assert!(!is_safe_docker_identifier(s), "accepted leading-dash: {s}");
        }
    }

    #[test]
    fn rejects_shell_metacharacters_and_whitespace() {
        for s in [
            "alpine;rm -rf /",
            "alpine image",
            "alpine`whoami`",
            "alpine|sh",
        ] {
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
