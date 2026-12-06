//! What we ship authenticates with our own stack: no build recipe, deploy script, sample config or document we ship selects or
//! describes the upstream Cloudflare Access backend as a path to use. The `cloudflare-auth-backend` feature remains in the tree as
//! upstream carry-over and is selectable only by someone who asks for it by name.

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

/// Every build recipe, deploy script and sample config we ship (not evidence receipts, not the lock files).
fn shipped() -> Vec<String> {
    let mut all = vec!["docker/Dockerfile".to_owned(), "docker/config.yaml".to_owned(), "nix/package.nix".to_owned()];
    for dir in ["nix", "configs"] {
        files_under(dir, &mut all);
    }
    all.retain(|f| !f.ends_with("flake.lock"));
    all
}

#[test]
fn no_shipped_recipe_or_config_selects_the_cloudflare_backend() {
    let forbidden = ["cloudflare-auth-backend", "cf-backend", "cloudflareaccess", "auth_team_base_url", "auth_publish_access_ids", "CF_Authorization"];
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
    // the deploy flake's module package is package.nix; its only override is the self-minted proof variant
    assert!(read("nix/deploy/flake.nix").contains("freighter-proof"));
}

#[test]
fn cloudflare_is_never_a_default_feature() {
    let manifest = read("crates/freighter/Cargo.toml");
    let defaults: Vec<&str> = manifest.lines().filter(|l| l.trim_start().starts_with("default")).collect();
    assert!(defaults.iter().all(|l| !l.contains("cloudflare")), "{defaults:?}");
    assert!(manifest.contains("Upstream carry-over"), "the feature must be marked as carry-over");
}

#[test]
fn the_plan_and_policy_name_cloudflare_only_as_upstream_carry_over() {
    for doc in ["docs/REGISTRY-PLAN.md", "docs/OCI-POLICY.md"] {
        for line in read(doc).lines().filter(|l| l.to_lowercase().replace("cloudflare/freighter", "").contains("cloudflare")) {
            let lower = line.to_lowercase();
            assert!(lower.contains("upstream") && lower.contains("unused"), "{doc}: {line}");
        }
    }
}
