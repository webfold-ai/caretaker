//! Embedded templates: canonical sources and their repo destinations.

/// Embedded template sources, paired with their repo-relative destination.
pub(crate) const TEMPLATE_FILES: &[(&str, &str)] = &[
    ("workflows/ci.yml", ".github/workflows/ci.yml"),
    ("workflows/codeql.yml", ".github/workflows/codeql.yml"),
    ("workflows/supply-chain.yml", ".github/workflows/supply-chain.yml"),
    ("workflows/fuzz.yml", ".github/workflows/fuzz.yml"),
    ("workflows/release.yml", ".github/workflows/release.yml"),
    ("dependabot.yml", ".github/dependabot.yml"),
    ("CODEOWNERS", ".github/CODEOWNERS"),
    ("fuzz/Cargo.toml", "fuzz/Cargo.toml"),
    ("fuzz/.gitignore", "fuzz/.gitignore"),
    (
        "fuzz/fuzz_targets/fuzz_import.rs",
        "fuzz/fuzz_targets/fuzz_import.rs",
    ),
    ("fuzz/fuzz_targets/fuzz_http.rs", "fuzz/fuzz_targets/fuzz_http.rs"),
];

pub(crate) fn template_source(path: &str) -> &'static str {
    match path {
        "workflows/ci.yml" => include_str!("../templates/workflows/ci.yml"),
        "workflows/codeql.yml" => include_str!("../templates/workflows/codeql.yml"),
        "workflows/supply-chain.yml" => include_str!("../templates/workflows/supply-chain.yml"),
        "workflows/fuzz.yml" => include_str!("../templates/workflows/fuzz.yml"),
        "workflows/release.yml" => include_str!("../templates/workflows/release.yml.tmpl"),
        "dependabot.yml" => include_str!("../templates/dependabot.yml"),
        "CODEOWNERS" => include_str!("../templates/CODEOWNERS.tmpl"),
        "fuzz/Cargo.toml" => include_str!("../templates/fuzz/Cargo.toml.tmpl"),
        "fuzz/.gitignore" => include_str!("../templates/fuzz/.gitignore"),
        "fuzz/fuzz_targets/fuzz_import.rs" => {
            include_str!("../templates/fuzz/fuzz_targets/fuzz_import.rs.tmpl")
        }
        "fuzz/fuzz_targets/fuzz_http.rs" => {
            include_str!("../templates/fuzz/fuzz_targets/fuzz_http.rs.tmpl")
        }
        _ => "",
    }
}
