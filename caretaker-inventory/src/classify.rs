//! Manifest-driven classification rules.

use caretaker_cargo::manifest::CargoManifest;

use super::RepositoryKind;

/// Infer a `RepositoryKind` from a parsed manifest. The rules are
/// deliberately conservative — anything we *cannot* say we treat as
/// `Other` and let humans reclassify.
pub fn kind_from_manifest(manifest: &CargoManifest) -> RepositoryKind {
    let is_workspace_member_list_nonempty = !manifest.workspace_members.is_empty();
    let has_main_binary = manifest.features.keys().any(|k| k == "default" || k == "cli");
    let exposes_http = manifest.dependencies.keys().any(|k| {
        matches!(
            k.as_str(),
            "axum" | "hyper" | "warp" | "actix-web" | "rocket" | "tonic"
        )
    });
    let exposes_cli = exposes_cli_runtime(manifest);

    if is_workspace_member_list_nonempty {
        return RepositoryKind::RustWorkspace;
    }
    if exposes_cli || has_main_binary {
        return RepositoryKind::RustCli;
    }
    if exposes_http {
        return RepositoryKind::RustService;
    }
    if manifest.dependencies.contains_key("serde")
        || manifest.dependencies.contains_key("tokio")
        || manifest.build_dependencies.contains_key("cc")
    {
        return RepositoryKind::RustLibrary;
    }
    if manifest.workspace_dependencies.contains_key("serde")
        || manifest.workspace_dependencies.contains_key("tokio")
    {
        return RepositoryKind::RustWorkspace;
    }
    RepositoryKind::Other
}

fn exposes_cli_runtime(manifest: &CargoManifest) -> bool {
    let direct_has = manifest
        .dependencies
        .keys()
        .any(|k| matches!(k.as_str(), "clap" | "structopt" | "argh" | "pico-args"));
    let ws_has = manifest
        .workspace_dependencies
        .keys()
        .any(|k| matches!(k.as_str(), "clap" | "structopt" | "argh" | "pico-args"));
    direct_has || ws_has
}

/// Score a repo's Rust-ness. A pure-Rust Cargo + Lockfile + toolchain +
/// 100% Rust files scores 1.0. Mixed-code Rust services score above 0.5.
pub fn rust_score(manifest: &CargoManifest, rust_file_share: f32) -> f32 {
    let mut s = 0.0_f32;
    if manifest.package.is_some() {
        s += 0.2;
    }
    if !manifest.dependencies.is_empty() || !manifest.workspace_dependencies.is_empty() {
        s += 0.4;
    }
    if !manifest.workspace_members.is_empty() {
        s += 0.2;
    }
    s += 0.2 * rust_file_share;
    s.clamp(0.0, 1.0)
}
