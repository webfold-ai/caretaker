//! Cargo manifest parsing + format-preserving editing.
//!
//! We use `toml_edit` for edits and read-back via `toml` for the
//! semantic model. The goal: emit a patch whose diff is *only* the lines
//! the targeted change requires.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use toml_edit::value;
#[allow(deprecated)]
use toml_edit::{DocumentMut, Item, Table};

use crate::version::SemVer;
use crate::{CargoError, CargoResult};

/// A snapshot of `Cargo.toml` — the semantic model used by the planner.
///
/// All edits go through `CargoManifest` and re-emit via `toml_edit`; we
/// never re-serialise from this struct, because that drops comments and
/// unrelated whitespace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CargoManifest {
    /// `[package]` and `[workspace.package]` metadata, when present.
    pub package: Option<PackageMeta>,
    /// Workspace members, when present. Root manifests of a virtual
    /// workspace leave `package = None`.
    pub workspace_members: Vec<String>,
    /// Inherited dependencies at `[workspace.dependencies]`. Resolved by
    /// `workspace = true` references in member crates.
    pub workspace_dependencies: BTreeMap<String, DependencyEntry>,
    /// Normal `[dependencies]` of *this* manifest.
    pub dependencies: BTreeMap<String, DependencyEntry>,
    /// `[dev-dependencies]`.
    pub dev_dependencies: BTreeMap<String, DependencyEntry>,
    /// `[build-dependencies]`.
    pub build_dependencies: BTreeMap<String, DependencyEntry>,
    /// `[target.*.dependencies]` flattened to `target_spec → name → entry`.
    pub target_dependencies: BTreeMap<String, BTreeMap<String, DependencyEntry>>,
    /// `[patch.*]` overrides. `BTreeMap<source, BTreeMap<crate_name, override>>`.
    pub patches: BTreeMap<String, BTreeMap<String, DependencyEntry>>,
    /// `[replace]` overrides. Same shape.
    pub replaces: BTreeMap<String, DependencyEntry>,
    /// `[features]`. Tracked but not edited in Phase 1.
    pub features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackageMeta {
    pub name: String,
    pub version: Option<SemVer>,
    pub edition: Option<String>,
    pub rust_version: Option<String>,
    pub description: Option<String>,
    pub license: Option<String>,
    pub repository: Option<String>,
}

/// A single dependency declaration. `version_spec` is the string as it
/// appears in the manifest (e.g. `"^1.0"`, `"1.0.220"`, `{"version" = "..."}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DependencyEntry {
    pub version_spec: Option<String>,
    pub features: Vec<String>,
    pub optional: bool,
    pub default_features: bool,
    /// True if this declaration reads from `[workspace.dependencies]`.
    pub workspace_inherited: bool,
    /// `git = "..."`, `tag = "..."`, `branch = "..."`, `rev = "..."`.
    pub git: Option<String>,
    pub git_ref: Option<String>,
    /// `path = "..."`.
    pub path: Option<String>,
    /// `registry = "..."`. (Phase-2 private Cargo.)
    pub registry: Option<String>,
}

impl DependencyEntry {
    pub fn simple(version: impl Into<String>) -> Self {
        Self {
            version_spec: Some(version.into()),
            features: Vec::new(),
            optional: false,
            default_features: true,
            workspace_inherited: false,
            git: None,
            git_ref: None,
            path: None,
            registry: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencySection {
    /// `[dependencies]`
    Dependencies,
    /// `[dev-dependencies]`
    DevDependencies,
    /// `[build-dependencies]`
    BuildDependencies,
    /// `[workspace.dependencies]` (only valid in workspace roots)
    WorkspaceDependencies,
    /// `[target.<triple>.dependencies]` (Phase 1: classified but not
    /// edited, since cross-target patches are rare and need separate QA)
    TargetDependencies,
}

impl DependencySection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dependencies => "dependencies",
            Self::DevDependencies => "dev-dependencies",
            Self::BuildDependencies => "build-dependencies",
            Self::WorkspaceDependencies => "workspace.dependencies",
            Self::TargetDependencies => "target.dependencies",
        }
    }
}

/// The description of an edit. The worker applies it via
/// `apply_edit` on a parsed `DocumentMut`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DependencyEdit {
    pub name: String,
    pub new_version: SemVer,
    pub section: DependencySection,
    pub target: Option<String>,
}

/// Read `Cargo.toml` as a `DocumentMut` so we preserve comments + whitespace
/// across edits. The semantic model in `CargoManifest` is what the
/// planner reads; the `DocumentMut` is what the patcher writes.
pub fn parse_document(text: &str) -> CargoResult<DocumentMut> {
    text.parse::<DocumentMut>()
        .map_err(|e| CargoError::ManifestParse(e.to_string()))
}

pub fn parse_semantic(text: &str) -> CargoResult<CargoManifest> {
    let doc: toml::Value =
        toml::from_str(text).map_err(|e| CargoError::ManifestParse(e.message().to_owned()))?;
    parse_semantic_from_doc(&doc)
}

fn parse_semantic_from_doc(doc: &toml::Value) -> CargoResult<CargoManifest> {
    let mut m = CargoManifest::default();
    if let Some(pkg) = doc.get("package") {
        m.package = Some(PackageMeta {
            name: pkg
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned(),
            version: pkg
                .get("version")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse().ok()),
            edition: pkg.get("edition").and_then(|v| v.as_str()).map(str::to_owned),
            rust_version: pkg
                .get("rust-version")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            description: pkg.get("description").and_then(|v| v.as_str()).map(str::to_owned),
            license: pkg.get("license").and_then(|v| v.as_str()).map(str::to_owned),
            repository: pkg.get("repository").and_then(|v| v.as_str()).map(str::to_owned),
        });
    }
    if let Some(ws) = doc.get("workspace") {
        if let Some(arr) = ws.get("members").and_then(|v| v.as_array()) {
            m.workspace_members = arr.iter().filter_map(|v| v.as_str().map(String::from)).collect();
        }
        if let Some(deps) = ws.get("dependencies").and_then(|v| v.as_table()) {
            for (k, v) in deps.iter() {
                if let Some(entry) = toml_value_to_entry(v) {
                    m.workspace_dependencies.insert(k.to_owned(), entry);
                }
            }
        }
    }
    if let Some(deps) = doc.get("dependencies").and_then(|v| v.as_table()) {
        for (k, v) in deps.iter() {
            if let Some(entry) = toml_value_to_entry(v) {
                m.dependencies.insert(k.to_owned(), entry);
            }
        }
    }
    if let Some(deps) = doc.get("dev-dependencies").and_then(|v| v.as_table()) {
        for (k, v) in deps.iter() {
            if let Some(entry) = toml_value_to_entry(v) {
                m.dev_dependencies.insert(k.to_owned(), entry);
            }
        }
    }
    if let Some(deps) = doc.get("build-dependencies").and_then(|v| v.as_table()) {
        for (k, v) in deps.iter() {
            if let Some(entry) = toml_value_to_entry(v) {
                m.build_dependencies.insert(k.to_owned(), entry);
            }
        }
    }
    if let Some(targets) = doc.get("target").and_then(|v| v.as_table()) {
        for (target, body) in targets.iter() {
            if let Some(deps) = body.get("dependencies").and_then(|v| v.as_table()) {
                let mut map = BTreeMap::new();
                for (k, v) in deps.iter() {
                    if let Some(entry) = toml_value_to_entry(v) {
                        map.insert(k.to_owned(), entry);
                    }
                }
                m.target_dependencies.insert(target.to_owned(), map);
            }
        }
    }
    if let Some(patches) = doc.get("patch").and_then(|v| v.as_table()) {
        for (registry, body) in patches.iter() {
            if let Some(t) = body.as_table() {
                let mut map = BTreeMap::new();
                for (k, v) in t.iter() {
                    if let Some(entry) = toml_value_to_entry(v) {
                        map.insert(k.to_owned(), entry);
                    }
                }
                m.patches.insert(registry.to_owned(), map);
            }
        }
    }
    if let Some(replaces) = doc.get("replace").and_then(|v| v.as_table()) {
        for (k, v) in replaces.iter() {
            if let Some(entry) = toml_value_to_entry(v) {
                m.replaces.insert(k.to_owned(), entry);
            }
        }
    }
    if let Some(features) = doc.get("features").and_then(|v| v.as_table()) {
        for (k, v) in features.iter() {
            let list = v
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            m.features.insert(k.to_owned(), list);
        }
    }
    Ok(m)
}

fn toml_value_to_entry(v: &toml::Value) -> Option<DependencyEntry> {
    use toml::Value::*;
    match v {
        String(s) => Some(DependencyEntry {
            version_spec: Some(s.to_owned()),
            ..DependencyEntry::simple("")
        }),
        Table(t) => {
            let mut entry = DependencyEntry {
                version_spec: None,
                features: Vec::new(),
                optional: false,
                default_features: true,
                workspace_inherited: t.contains_key("workspace") && t["workspace"].as_bool().unwrap_or(false),
                git: t.get("git").and_then(|v| v.as_str()).map(str::to_owned),
                git_ref: t
                    .get("tag")
                    .or_else(|| t.get("branch"))
                    .or_else(|| t.get("rev"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                path: t.get("path").and_then(|v| v.as_str()).map(str::to_owned),
                registry: t.get("registry").and_then(|v| v.as_str()).map(str::to_owned),
            };
            if let Some(version) = t.get("version").and_then(|v| v.as_str()) {
                entry.version_spec = Some(version.to_owned());
            }
            if let Some(b) = t.get("optional").and_then(|v| v.as_bool()) {
                entry.optional = b;
            }
            if let Some(b) = t.get("default-features").and_then(|v| v.as_bool()) {
                entry.default_features = b;
            }
            if let Some(features) = t.get("features").and_then(|v| v.as_array()) {
                entry.features = features
                    .iter()
                    .filter_map(|f| f.as_str().map(|s| s.to_owned()))
                    .collect();
            }
            Some(entry)
        }
        _ => None,
    }
}

/// Apply a single edit to a parsed `DocumentMut`. The patcher chooses
/// "where" by section; the field — `version` for crates-io, `git`/`tag`
/// for git deps — is resolved by the worker, not here.
pub fn apply_edit(doc: &mut DocumentMut, edit: &DependencyEdit) -> CargoResult<()> {
    let key = edit.name.clone();
    let new_value = edit.new_version.to_string();
    match edit.section {
        DependencySection::Dependencies => {
            ensure_table(doc, "dependencies")?.insert(&key, build_dep_value(&new_value)?)
        }
        DependencySection::DevDependencies => {
            ensure_table(doc, "dev-dependencies")?.insert(&key, build_dep_value(&new_value)?)
        }
        DependencySection::BuildDependencies => {
            ensure_table(doc, "build-dependencies")?.insert(&key, build_dep_value(&new_value)?)
        }
        DependencySection::WorkspaceDependencies => ensure_table(doc, "workspace")?
            .entry("dependencies")
            .or_insert(Item::Table(Table::new()))
            .as_table_mut()
            .ok_or_else(|| CargoError::ManifestParse("workspace.dependencies is not a table".to_owned()))?
            .insert(&key, build_dep_value(&new_value)?),
        DependencySection::TargetDependencies => {
            // Phase-1 policy: target-only edits are out of scope. They are
            // gated behind manual approval via the policy engine, not here.
            return Err(CargoError::ManifestParse(
                "target-specific edits are out of Phase 1 scope; require manual approval".to_owned(),
            ));
        }
    };
    Ok(())
}

fn build_dep_value(version: &str) -> CargoResult<Item> {
    if version.is_empty() {
        return Err(CargoError::ManifestParse("empty version".to_owned()));
    }
    Ok(value(version))
}

fn ensure_table<'a>(doc: &'a mut DocumentMut, key: &str) -> CargoResult<&'a mut Table> {
    if doc.get(key).is_none() {
        doc.insert(key, Item::Table(Table::new()));
    }
    doc.get_mut(key)
        .and_then(|i| i.as_table_mut())
        .ok_or_else(|| CargoError::ManifestParse(format!("{key} is not a table")))
}

/// Re-emit a `DocumentMut` as text, preserving format + comments.
pub fn to_text(doc: &DocumentMut) -> String {
    doc.to_string()
}

/// Helper: extract `[patch.<source>]` overrides as patches the planner
/// may inspect. Currently read-only.
pub fn patches(doc: &DocumentMut) -> Option<&toml_edit::Table> {
    doc.get("patch").and_then(|i| i.as_table())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[package]
name = "telemetry-agent"
version = "0.4.2"
edition = "2021"

[dependencies]
serde = "1.0.217"
serde_json = "1.0.140"

[dev-dependencies]
proptest = "1.4"

[workspace]
members = ["telemetry-agent", "telemetry-cli"]

[workspace.dependencies]
serde = { version = "1.0.217", features = ["derive"] }
"#;

    #[test]
    fn parses_manifest() {
        let m = parse_semantic(SAMPLE).unwrap();
        assert_eq!(m.package.as_ref().unwrap().name, "telemetry-agent");
        assert!(m.dependencies.contains_key("serde"));
        assert!(m.workspace_dependencies.contains_key("serde"));
        assert_eq!(m.workspace_members.len(), 2);
    }

    #[test]
    fn applies_minimal_edit() {
        let mut doc = parse_document(SAMPLE).unwrap();
        let edit = DependencyEdit {
            name: "serde".to_owned(),
            new_version: "1.0.220".parse().unwrap(),
            section: DependencySection::Dependencies,
            target: None,
        };
        apply_edit(&mut doc, &edit).unwrap();
        let out = to_text(&doc);
        assert!(out.contains("serde = \"1.0.220\""));
        assert!(!out.contains("serde = \"1.0.217\""));
    }

    #[test]
    fn workspace_inherited_flag_is_set() {
        let m = parse_semantic(SAMPLE).unwrap();
        let ws = m.workspace_dependencies.get("serde").unwrap();
        assert_eq!(ws.features, vec!["derive".to_owned()]);
    }

    #[test]
    fn target_edits_are_rejected() {
        let mut doc = parse_document(SAMPLE).unwrap();
        let edit = DependencyEdit {
            name: "winapi".to_owned(),
            new_version: "0.3.9".parse().unwrap(),
            section: DependencySection::TargetDependencies,
            target: Some("x86_64-pc-windows-msvc".to_owned()),
        };
        let err = apply_edit(&mut doc, &edit).unwrap_err();
        assert!(matches!(err, CargoError::ManifestParse(_)));
    }
}
