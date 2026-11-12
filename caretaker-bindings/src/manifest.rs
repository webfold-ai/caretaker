//! `bindings/bindings.toml`: the human-owned list of what a repository exposes.
//!
//! Caretaker adds types to it and never removes one. A type a human does not want bound goes in
//! `exclude`, which is how the standard distinguishes "forgotten" from "deliberately left out".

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
    #[serde(default)]
    pub roots: Vec<TypePath>,
    #[serde(default)]
    pub exclude: Vec<TypePath>,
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
    fn an_unsupported_version_is_refused() {
        assert!(Manifest::parse("version = 2\n", std::path::Path::new("m")).is_err());
    }
}
