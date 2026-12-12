//! What we ship authenticates with our own stack: no build recipe or sample config in this repository selects the upstream Cloudflare
//! Access backend, and the two documents that describe authentication name it only as upstream carry-over. The `cloudflare-auth-backend`
//! feature remains in the tree and is selectable only by someone who asks for it by name.
//! (Deployment material lives in the deployment repository, not here.)

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn files_under(rel: &str, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(root().join(rel)).unwrap() {
        let entry = entry.unwrap();
        let name = format!("{rel}/{}", entry.file_name().to_string_lossy());
        if entry.file_type().unwrap().is_dir() {
            files_under(&name, out);
        } else {
            out.push(name);
        }
    }
}

/// Every build recipe and sample config in this repository (not the lock files).
fn shipped() -> Vec<String> {
    let mut all = vec![
        "docker/Dockerfile".to_owned(),
        "docker/config.yaml".to_owned(),
        "nix/package.nix".to_owned(),
    ];
    files_under("configs", &mut all);
    all
}

#[test]
fn no_shipped_recipe_or_config_selects_the_cloudflare_backend() {
    let forbidden = [
        "cloudflare-auth-backend",
        "cf-backend",
        "cloudflareaccess",
        "auth_team_base_url",
        "auth_publish_access_ids",
        "CF_Authorization",
    ];
    for file in shipped() {
        let text = read(&file);
        for word in forbidden {
            assert!(!text.contains(word), "{file} mentions {word}");
        }
    }
}

#[test]
fn the_packages_we_build_select_our_backend() {
    assert!(read("nix/package.nix").contains("ory-auth-backend"));
    assert!(read("docker/Dockerfile").contains("ory-auth-backend"));
}

#[test]
fn cloudflare_is_never_a_default_feature() {
    let manifest = read("crates/freighter/Cargo.toml");
    let defaults: Vec<&str> = manifest
        .lines()
        .filter(|l| l.trim_start().starts_with("default"))
        .collect();
    assert!(
        defaults.iter().all(|l| !l.contains("cloudflare")),
        "{defaults:?}"
    );
    assert!(
        manifest.contains("Upstream carry-over"),
        "the feature must be marked as carry-over"
    );
}

#[test]
fn the_plan_and_policy_name_cloudflare_only_as_upstream_carry_over() {
    for doc in ["docs/REGISTRY-PLAN.md", "docs/OCI-POLICY.md"] {
        for line in read(doc).lines().filter(|l| {
            l.to_lowercase()
                .replace("cloudflare/freighter", "")
                .contains("cloudflare")
        }) {
            let lower = line.to_lowercase();
            assert!(
                lower.contains("upstream") && lower.contains("unused"),
                "{doc}: {line}"
            );
        }
    }
}
