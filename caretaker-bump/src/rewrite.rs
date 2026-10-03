//! `Cargo.toml` + `Cargo.lock` + `CHANGELOG.md` rewriting for a
//! semver bump. Uses `toml_edit` to preserve formatting in the
//! workspace's `Cargo.toml`.

use std::path::Path;

use toml_edit::{value, DocumentMut};

use crate::version::SemVer;

/// Bump the version line in `Cargo.toml`. We accept both
/// `[workspace.package] version = "…"` and a single `[package]
/// version = "…"` (single-crate repos). Returns the new contents.
pub fn rewrite_cargo_toml(src: &str, next: SemVer) -> Result<String, RewriteError> {
    let mut doc: DocumentMut = src
        .parse()
        .map_err(|e: toml_edit::TomlError| RewriteError::Parse(e.to_string()))?;
    let next_str = next.to_string();

    // Find the right section to bump. Prefer `[workspace.package]` if
    // it has a `version`, otherwise `[package]`.
    let mut bumped = false;

    if let Some(ws_pkg) = doc.get_mut("workspace").and_then(|t| t.get_mut("package")) {
        if ws_pkg.get("version").is_some() {
            ws_pkg["version"] = value(next_str.clone());
            bumped = true;
        }
    }
    if !bumped {
        if let Some(pkg) = doc.get_mut("package") {
            if pkg.get("version").is_some() {
                pkg["version"] = value(next_str);
                bumped = true;
            }
        }
    }
    if !bumped {
        return Err(RewriteError::NoVersionField);
    }
    Ok(doc.to_string())
}

/// Refresh `Cargo.lock` so the new version appears. Two paths:
///   1. Prefer `cargo update -p <name> --precise <version>` — keeps
///      the rest of the lockfile byte-identical where possible.
///   2. Fall back to `cargo check` which rewrites the lockfile in
///      full. Slower and noisier.
pub fn refresh_cargo_lock(
    manifest: impl AsRef<Path>,
    package_name: &str,
    next: SemVer,
) -> Result<(), RewriteError> {
    let manifest = manifest.as_ref();
    let status = std::process::Command::new("cargo")
        .arg("update")
        .arg("-p")
        .arg(package_name)
        .arg("--precise")
        .arg(next.to_string())
        .arg("--manifest-path")
        .arg(manifest)
        .arg("--offline")
        .status()
        .map_err(|e| RewriteError::Cargo { error: e.to_string() })?;
    if !status.success() {
        // Fallback without --offline so cargo can fetch the new version
        // from the registry if the cache doesn't have it yet.
        let status = std::process::Command::new("cargo")
            .arg("update")
            .arg("-p")
            .arg(package_name)
            .arg("--precise")
            .arg(next.to_string())
            .arg("--manifest-path")
            .arg(manifest)
            .status()
            .map_err(|e| RewriteError::Cargo { error: e.to_string() })?;
        if !status.success() {
            return Err(RewriteError::Cargo {
                error: format!("cargo update failed for {package_name} {next}"),
            });
        }
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    #[error("could not parse Cargo.toml: {0}")]
    Parse(String),
    #[error("no `version = \"…\"` found in [workspace.package] or [package]")]
    NoVersionField,
    #[error("cargo update failed: {error}")]
    Cargo { error: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_workspace_package_version() {
        let src = "[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        let out = rewrite_cargo_toml(src, SemVer::parse("0.2.0").unwrap()).unwrap();
        assert!(out.contains("version = \"0.2.0\""));
        assert!(out.contains("edition = \"2021\""));
        // toml_edit preserves whitespace around the key.
    }

    #[test]
    fn falls_back_to_package_version() {
        let src = "[package]\nname = \"x\"\nversion = \"1.0.0\"\n";
        let out = rewrite_cargo_toml(src, SemVer::parse("1.1.0").unwrap()).unwrap();
        assert!(out.contains("version = \"1.1.0\""));
    }

    #[test]
    fn rewrite_no_version_field_errors() {
        let src = "[package]\nname = \"x\"\n";
        let err = rewrite_cargo_toml(src, SemVer::parse("1.0.0").unwrap()).unwrap_err();
        assert!(matches!(err, RewriteError::NoVersionField));
    }
}
