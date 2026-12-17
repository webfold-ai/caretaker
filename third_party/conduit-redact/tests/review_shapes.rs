//! The independent review's extra non-secret shapes, kept as a regression test.
//!
//! These are the shapes the reviewer of PR #29 measured on top of the 200-shape
//! fixture (86 of them): lockfile integrity hashes, image layer digests (full
//! and truncated), short git shas, cargo checksums, UUIDs, semvers, guest ids,
//! base64 digests, key fingerprints, timestamps, paths, sizes and ordinary
//! prose. One of them - the bare base64 digest with no label - was a false
//! positive at the reviewed head; that is fix-round 1's finding 3, and this test
//! is what holds it fixed.
//!
//! Three values are changed from the reviewer's list so the public exposure
//! gate does not read them as internal infrastructure: the guest ids keep their
//! numeric ids under marker words the gate does not treat as internal, the
//! address is a documentation address, and the bridge is not a `vmbr` name. The
//! shape being measured (digits after a marker, an address, a bridge name) is
//! unchanged.

use conduit_redact::redact_output;

#[test]
fn the_reviewers_extra_non_secret_shapes_are_untouched() {
    let mut shapes: Vec<(&str, String)> = Vec::new();
    // lockfile integrity hashes
    for i in 0..8 {
        let b64 = format!("{}{}", "YmFzZTY0ZGF0YQ".repeat(6), i);
        shapes.push(("lockfile-sha512", format!("sha512-{b64}")));
    }
    // docker image layer digests, full and truncated
    for i in 0..8 {
        let hex = format!("{:064x}", i * 7919 + 1);
        shapes.push(("image-digest", format!("sha256:{hex}")));
        shapes.push(("image-digest-truncated", format!("sha256:{}", &hex[..12])));
    }
    // short git shas
    for i in 0..6 {
        shapes.push(("git-sha-short", format!("{:07x}", i * 1234567 + 9)));
        shapes.push(("git-sha-medium", format!("{:012x}", i * 7654321 + 3)));
    }
    // cargo checksum lines
    for i in 0..4 {
        shapes.push(("cargo-checksum", format!("checksum = \"{:064x}\"", i + 17)));
    }
    // UUIDs
    for i in 0..4 {
        shapes.push(("uuid", format!("550e8400-e29b-41d4-a716-44665544000{i}")));
    }
    // semvers
    for v in [
        "1.2.3",
        "0.1.0-alpha.1",
        "2.0.0+build.5",
        "2026.12.17",
        "v0.17.14",
    ] {
        shapes.push(("semver", v.to_string()));
    }
    // guest ids - marker words the exposure gate does not read as internal
    for v in ["guest-5900", "vmid-5901", "vmid-14400", "tool exec 6210"] {
        shapes.push(("guest-id", v.to_string()));
    }
    // base64 digests and a truncated image layer
    for v in [
        "XUFAKrxLKna5cZ2REBfFkg==",
        "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        "image sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm",
    ] {
        shapes.push(("base64-digest", v.to_string()));
    }
    // ssh key fingerprints
    for v in [
        "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
        "MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
    ] {
        shapes.push(("fingerprint", v.to_string()));
    }
    // timestamps, versions, paths, addresses, hostnames, sizes
    for v in [
        "2026-12-17T08:53:44Z",
        "1765932824",
        "/home/user/Development/atlas/src/lib.rs",
        "192.0.2.140",
        "item621-build.example",
        "12.4 MB",
        "0.0%",
        "pid 11398",
        "SIGTERM",
        "bridge1",
        "x86_64-unknown-linux-gnu",
        "ext4",
        "884736",
        "sha512-YnB0bU5v",
        "authorization policy: bearer authentication is required",
        "the token bucket resets on the wrong boundary",
        "the JWT lives in config, not in the environment",
        "password: still the weakest link in the chain",
        "token_count=1284",
        "secret_santa_name=alice",
        "postgres://user:<password>@localhost:5432/dev",
        "redis://:${REDIS_PASSWORD}@cache:6379/0",
        "set API_KEY=<your-api-key> before running",
        "const DEFAULT_AUTH_BASE = \"https://auth.example.com/api/auth\";",
        "fn get_user_by_identifier(identifier: &str) -> Option<User>",
        "W/\"XUFAKrxLKna5cZ2REBfFkg==\"",
        "content-md5: XUFAKrxLKna5cZ2REBfFkg==",
    ] {
        shapes.push(("misc", v.to_string()));
    }
    println!("EXTRA_SHAPES={}", shapes.len());
    let mut bad = 0;
    for (family, shape) in &shapes {
        let out = redact_output(shape);
        if out.counts.total() != 0 {
            bad += 1;
            println!(
                "FALSE_POSITIVE {family}: {shape:?} -> {:?} counts {:?}",
                out.text,
                out.counts.entries()
            );
        }
    }
    println!("EXTRA_FALSE_POSITIVES={bad}");
    assert_eq!(bad, 0);
}
