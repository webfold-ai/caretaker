//! `bindings/bindings.toml`: the human-owned list of what a repository exposes.
//!
//! Caretaker adds types to it and never removes one. A type a human does not want bound goes in
//! `exclude`, which is how the standard distinguishes "forgotten" from "deliberately left out".

use std::path::{Component, PathBuf};

use serde::{Deserialize, Serialize};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, Value};

use crate::class::GeneratorKind;
use crate::error::BindingsError;
use crate::scan::{PackageName, TypePath};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    #[serde(default, rename = "generator")]
    pub generators: Vec<GeneratorEntry>,
    /// Packages deliberately left out, each with the reason.
    #[serde(default, rename = "ignore")]
    pub ignores: Vec<IgnoreEntry>,
}

/// A package a human has decided not to bind (an internal binary, say). The reason is required so
/// the decision can be reviewed later.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgnoreEntry {
    pub package: PackageName,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratorEntry {
    pub package: PackageName,
    pub kind: GeneratorKind,
    /// Cargo features the generator needs (the ones that gate the schema derive), passed as
    /// `--features` when it runs.
    #[serde(default)]
    pub features: Vec<String>,
    /// Run the generator with `cargo --locked`. Turn off for a repository that does not commit its
    /// `Cargo.lock` (a library's, usually), where `--locked` would fail in CI.
    #[serde(default = "locked_default")]
    pub locked: bool,
    /// Where to write a target, relative to the repository root, instead of under the template's
    /// output directory. Facet generators only: an SDK keeps its Python types inside its package.
    #[serde(default)]
    pub outputs: Outputs,
    #[serde(default)]
    pub roots: Vec<TypePath>,
    #[serde(default)]
    pub exclude: Vec<TypePath>,
}

fn locked_default() -> bool {
    true
}

/// Per-target output paths for a Facet generator.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Outputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typescript: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go: Option<PathBuf>,
    #[serde(default, rename = "json-schema", skip_serializing_if = "Option::is_none")]
    pub json_schema: Option<PathBuf>,
}

impl Outputs {
    fn all(&self) -> impl Iterator<Item = &PathBuf> {
        [&self.python, &self.typescript, &self.go, &self.json_schema]
            .into_iter()
            .flatten()
    }
}

fn is_safe_path(path: &str) -> bool {
    !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'@' | b'+' | b'-'))
}

impl GeneratorEntry {
    pub fn lists(&self, path: &TypePath) -> bool {
        self.roots.iter().chain(&self.exclude).any(|r| r == path)
    }
}

impl Manifest {
    #[tracing::instrument(err, skip(text))]
    pub fn parse(text: &str, origin: &std::path::Path) -> Result<Self, BindingsError> {
        let m: Self = toml::from_str(text).map_err(|e| BindingsError::parse(origin, e))?;
        if m.version != 1 {
            return Err(BindingsError::parse(
                origin,
                format!("unsupported manifest version {}", m.version),
            ));
        }
        if let Some(bad) = m.ignores.iter().find(|i| i.reason.trim().is_empty()) {
            return Err(BindingsError::parse(
                origin,
                format!("[[ignore]] for {} needs a reason", bad.package),
            ));
        }
        for g in &m.generators {
            if let Some(bad) = g
                .outputs
                .all()
                .find(|p| p.components().any(|c| !matches!(c, Component::Normal(_))))
            {
                return Err(BindingsError::parse(
                    origin,
                    format!("output {} must be a relative path without `..`", bad.display()),
                ));
            }
            // The path is written into a workflow's `paths:` list and a shell step, so it is
            // limited to characters that need no quoting in either.
            if let Some(bad) = g.outputs.all().find(|p| !p.to_str().is_some_and(is_safe_path)) {
                return Err(BindingsError::parse(
                    origin,
                    format!(
                        "output {} may only contain letters, digits and `. _ / @ + -`",
                        bad.display()
                    ),
                ));
            }
        }
        // A package cannot be both bound and left out: planning would keep generating for it
        // while the check reported it as ignored.
        if let Some(g) = m.generators.iter().find(|g| m.ignored(&g.package).is_some()) {
            return Err(BindingsError::parse(
                origin,
                format!(
                    "{} is both a [[generator]] and an [[ignore]]; remove one",
                    g.package
                ),
            ));
        }
        Ok(m)
    }

    pub fn ignored(&self, package: &PackageName) -> Option<&IgnoreEntry> {
        self.ignores.iter().find(|i| &i.package == package)
    }

    pub fn generator(&self, package: &PackageName) -> Option<&GeneratorEntry> {
        self.generators.iter().find(|g| &g.package == package)
    }
}

/// Types to add for one package.
#[derive(Debug, Clone)]
pub struct Proposal {
    pub package: PackageName,
    pub kind: GeneratorKind,
    pub features: Vec<String>,
    pub roots: Vec<TypePath>,
}

const HEADER: &str = "# What this repository binds to other languages. Owned by humans.\n#\n# `caretaker-bindings plan --apply` appends types that derive a schema and are missing here;\n# it never removes one. To leave a type out on purpose, list it under `exclude`.\n# Generated files are in `bindings/`; do not edit them.\n\n";

/// Merge `proposals` into `existing` (or start a new manifest), preserving everything already there.
#[tracing::instrument(err, skip(existing, proposals))]
pub fn merge(existing: Option<&str>, proposals: &[Proposal]) -> Result<String, BindingsError> {
    let mut doc: DocumentMut = match existing {
        Some(text) => text
            .parse()
            .map_err(|e: toml_edit::TomlError| BindingsError::Plan(format!("manifest: {e}")))?,
        None => format!("{HEADER}version = 1\n")
            .parse()
            .map_err(|e: toml_edit::TomlError| BindingsError::Plan(e.to_string()))?,
    };
    if !doc.contains_key("generator") {
        doc["generator"] = Item::ArrayOfTables(ArrayOfTables::new());
    }
    let tables = doc["generator"]
        .as_array_of_tables_mut()
        .ok_or_else(|| BindingsError::Plan("`generator` must be an array of tables".into()))?;

    for p in proposals {
        let pos = tables
            .iter()
            .position(|t| t.get("package").and_then(Item::as_str) == Some(p.package.as_str()));
        let table = match pos {
            Some(i) => match tables.get_mut(i) {
                Some(t) => t,
                None => continue,
            },
            None => {
                let mut t = Table::new();
                t["package"] = toml_edit::value(p.package.as_str());
                t["kind"] = toml_edit::value(match p.kind {
                    GeneratorKind::Facet => "facet",
                    GeneratorKind::Schemars => "schemars",
                });
                if !p.features.is_empty() {
                    t["features"] =
                        Item::Value(Value::Array(p.features.iter().map(String::as_str).collect()));
                }
                t["roots"] = Item::Value(Value::Array(Array::new()));
                t["exclude"] = Item::Value(Value::Array(Array::new()));
                tables.push(t);
                let last = tables.len() - 1;
                match tables.get_mut(last) {
                    Some(t) => t,
                    None => continue,
                }
            }
        };
        let listed: Vec<String> = ["roots", "exclude"]
            .iter()
            .filter_map(|k| table.get(k).and_then(Item::as_array))
            .flat_map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)))
            .collect();
        if !table.contains_key("roots") {
            table["roots"] = Item::Value(Value::Array(Array::new()));
        }
        let roots = table["roots"]
            .as_array_mut()
            .ok_or_else(|| BindingsError::Plan("`roots` must be an array".into()))?;
        for r in &p.roots {
            if !listed.iter().any(|l| l == r.as_str()) {
                roots.push(r.as_str());
            }
        }
        // One item per line, so a diff shows exactly which types were added.
        for v in roots.iter_mut() {
            v.decor_mut().set_prefix("\n    ");
        }
        roots.set_trailing("\n");
        roots.set_trailing_comma(true);
    }
    Ok(doc.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prop(roots: &[&str]) -> Proposal {
        Proposal {
            package: PackageName::new("demo"),
            kind: GeneratorKind::Schemars,
            features: Vec::new(),
            roots: roots.iter().map(|r| TypePath::new(*r)).collect(),
        }
    }

    #[test]
    fn a_new_manifest_lists_the_proposed_roots_and_parses_back() {
        let text = merge(None, &[prop(&["crate::a::A", "crate::B"])]).expect("merge");
        let m = Manifest::parse(&text, std::path::Path::new("m")).expect("parse");
        assert_eq!(m.generators.len(), 1);
        assert_eq!(
            m.generators[0].roots,
            vec![TypePath::new("crate::a::A"), TypePath::new("crate::B")]
        );
        assert!(text.starts_with("# What this repository binds"));
    }

    #[test]
    fn merging_appends_and_never_removes_or_duplicates() {
        let first = merge(None, &[prop(&["crate::A"])]).expect("merge");
        let edited = first.replace("exclude = []", "exclude = [\"crate::Skip\"]");
        let second = merge(Some(&edited), &[prop(&["crate::A", "crate::Skip", "crate::C"])]).expect("merge");
        let m = Manifest::parse(&second, std::path::Path::new("m")).expect("parse");
        assert_eq!(
            m.generators[0].roots,
            vec![TypePath::new("crate::A"), TypePath::new("crate::C")]
        );
        assert_eq!(m.generators[0].exclude, vec![TypePath::new("crate::Skip")]);
    }

    #[test]
    fn human_comments_survive_a_merge() {
        let text = "# keep me\nversion = 1\n\n[[generator]]\npackage = \"demo\"\nkind = \"schemars\"\nroots = [\"crate::A\"]\nexclude = []\n";
        let out = merge(Some(text), &[prop(&["crate::A", "crate::B"])]).expect("merge");
        assert!(out.contains("# keep me"));
        assert!(out.contains("crate::B"));
    }

    #[test]
    fn an_ignore_without_a_reason_is_refused() {
        let text = "version = 1\n\n[[ignore]]\npackage = \"x\"\nreason = \"  \"\n";
        assert!(Manifest::parse(text, std::path::Path::new("m")).is_err());
        let ok = "version = 1\n\n[[ignore]]\npackage = \"x\"\nreason = \"internal binary\"\n";
        let m = Manifest::parse(ok, std::path::Path::new("m")).expect("parse");
        assert!(m.ignored(&PackageName::new("x")).is_some());
    }

    #[test]
    fn a_package_cannot_be_both_generator_and_ignored() {
        let text = "version = 1\n\n[[generator]]\npackage = \"x\"\nkind = \"facet\"\nroots = []\nexclude = []\n\n[[ignore]]\npackage = \"x\"\nreason = \"r\"\n";
        let err = Manifest::parse(text, std::path::Path::new("m")).expect_err("conflict");
        assert!(err.to_string().contains("both a [[generator]] and an [[ignore]]"));
    }

    #[test]
    fn features_and_output_overrides_round_trip_and_are_validated() {
        let text = "version = 1\n\n[[generator]]\npackage = \"x\"\nkind = \"facet\"\nfeatures = [\"facet\"]\nroots = [\"crate::A\"]\n\n[generator.outputs]\npython = \"python/x/types.py\"\njson-schema = \"schema/x.json\"\n";
        let m = Manifest::parse(text, std::path::Path::new("m")).expect("parse");
        assert_eq!(m.generators[0].features, vec!["facet"]);
        assert_eq!(
            m.generators[0].outputs.python.as_deref(),
            Some(std::path::Path::new("python/x/types.py"))
        );
        assert!(m.generators[0].outputs.go.is_none());
        let bad = text.replace("python/x/types.py", "../escape.py");
        assert!(Manifest::parse(&bad, std::path::Path::new("m")).is_err());
        let abs = text.replace("python/x/types.py", "/etc/passwd");
        assert!(Manifest::parse(&abs, std::path::Path::new("m")).is_err());
        for shell in ["a b.py", "a;rm.py", "$(x).py", "a'b.py", "a\\\"b.py", "a*.py"] {
            let unsafe_path = text.replace("python/x/types.py", &shell.replace('\\', "\\\\"));
            assert!(
                Manifest::parse(&unsafe_path, std::path::Path::new("m")).is_err(),
                "{shell} accepted"
            );
        }
    }

    #[test]
    fn an_unsupported_version_is_refused() {
        assert!(Manifest::parse("version = 2\n", std::path::Path::new("m")).is_err());
    }
}
