//! The versioned template a repository is held to.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::BindingsError;

/// The template shipped with caretaker (`etc/bindings-template.toml`).
pub const DEFAULT_TEMPLATE: &str = include_str!("../../etc/bindings-template.toml");

/// One output language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    Python,
    Typescript,
    Go,
    JsonSchema,
}

impl Target {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Typescript => "typescript",
            Self::Go => "go",
            Self::JsonSchema => "json-schema",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FacetSettings {
    pub targets: Vec<Target>,
    pub wirefold_facet_git: String,
    pub wirefold_facet_rev: String,
    pub facet_version: String,
    /// `major.minor` of the oldest Rust the Facet path supports.
    pub min_rust: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SchemarsSettings {
    pub targets: Vec<Target>,
    pub schemars_version: String,
    pub serde_json_version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CiSettings {
    pub checkout_action: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Template {
    pub version: u32,
    pub output_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub workflow_path: PathBuf,
    pub serde_only: Severity,
    pub facet: FacetSettings,
    pub schemars: SchemarsSettings,
    pub ci: CiSettings,
}

impl Template {
    /// The template shipped with this build.
    #[tracing::instrument(err)]
    pub fn builtin() -> Result<Self, BindingsError> {
        Self::parse(DEFAULT_TEMPLATE, Path::new("etc/bindings-template.toml"))
    }

    /// Load a template from disk, for a fleet that overrides the shipped one.
    #[tracing::instrument(err)]
    pub fn load(path: &Path) -> Result<Self, BindingsError> {
        let text = std::fs::read_to_string(path).map_err(|e| BindingsError::io(path, e))?;
        Self::parse(&text, path)
    }

    fn parse(text: &str, origin: &Path) -> Result<Self, BindingsError> {
        let t: Self = toml::from_str(text).map_err(|e| BindingsError::parse(origin, e))?;
        if t.version == 0 {
            return Err(BindingsError::Template("version must be at least 1".into()));
        }
        if t.facet.targets.is_empty() || t.schemars.targets.is_empty() {
            return Err(BindingsError::Template(
                "every class needs at least one target".into(),
            ));
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_template_parses() {
        let t = Template::builtin().expect("shipped template parses");
        assert_eq!(t.version, 2);
        assert!(t.facet.targets.contains(&Target::Python));
        assert_eq!(t.schemars.targets, vec![Target::JsonSchema]);
    }

    #[test]
    fn a_template_without_targets_is_refused() {
        let text = DEFAULT_TEMPLATE.replace("targets = [\"json-schema\"]", "targets = []");
        assert!(Template::parse(&text, Path::new("t")).is_err());
    }
}
