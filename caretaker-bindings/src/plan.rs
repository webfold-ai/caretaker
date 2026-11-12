//! Turn a check into files: what to create or update so the repository meets the template.
//!
//! A plan writes the manifest (adding types, never removing), the generator examples, the CI
//! workflow and the dev-dependencies the generators need. It does not run the generators: the
//! outputs come from compiling the repository's own types, which only the repository's toolchain
//! can do. `apply` therefore leaves BND007 open until the generators have been run.

use std::path::{Path, PathBuf};

use serde::Serialize;
use toml_edit::{DocumentMut, Item, Table};

use crate::class::{classify, package_kind, BindingsClass, GeneratorKind};
use crate::error::BindingsError;
use crate::manifest::{merge, Manifest, Proposal};
use crate::render::{dev_dependencies, scaffold};
use crate::safe;
use crate::scan::Exposure;
use crate::template::Template;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Create,
    Update,
    Unchanged,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedFile {
    pub path: PathBuf,
    pub action: Action,
    #[serde(skip)]
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub class: BindingsClass,
    pub files: Vec<PlannedFile>,
    pub notes: Vec<String>,
}

impl Plan {
    /// Files that would change.
    pub fn changes(&self) -> impl Iterator<Item = &PlannedFile> {
        self.files.iter().filter(|f| f.action != Action::Unchanged)
    }
}

fn planned(root: &Path, path: PathBuf, content: String) -> Result<PlannedFile, BindingsError> {
    let full = safe::destination(root, &path)?;
    let action = match std::fs::read_to_string(&full) {
        Ok(existing) if existing == content => Action::Unchanged,
        Ok(_) => Action::Update,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Action::Create,
        Err(e) => return Err(BindingsError::io(full, e)),
    };
    Ok(PlannedFile {
        path,
        action,
        content,
    })
}

/// Add `deps` to `[dev-dependencies]`, leaving everything else as it was. `None` if nothing was missing.
fn add_dev_dependencies(
    text: &str,
    deps: &[(&'static str, String)],
    present: &std::collections::BTreeSet<String>,
) -> Result<Option<String>, BindingsError> {
    let missing: Vec<&(&str, String)> = deps.iter().filter(|(n, _)| !present.contains(*n)).collect();
    if missing.is_empty() {
        return Ok(None);
    }
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| BindingsError::Plan(format!("Cargo.toml: {e}")))?;
    if !doc.contains_key("dev-dependencies") {
        doc["dev-dependencies"] = Item::Table(Table::new());
    }
    let table = doc["dev-dependencies"]
        .as_table_mut()
        .ok_or_else(|| BindingsError::Plan("`dev-dependencies` must be a table".into()))?;
    for (name, spec) in missing {
        let value: toml_edit::Value = spec
            .parse()
            .map_err(|e: toml_edit::TomlError| BindingsError::Plan(format!("{name}: {e}")))?;
        table.insert(name, Item::Value(value));
    }
    Ok(Some(doc.to_string()))
}

/// The dependency a Facet generator needs, which the template pins.
pub const WIREFOLD_FACET: &str = "wirefold_facet";

/// Make sure `[[example]] name = "<example>"` exists with `required-features`, so a plain
/// `cargo test` (which builds examples) skips a generator whose types only derive a schema when a
/// feature is on. `None` if it already is.
fn ensure_example(text: &str, example: &str, features: &[String]) -> Result<Option<String>, BindingsError> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| BindingsError::Plan(format!("Cargo.toml: {e}")))?;
    if !doc.contains_key("example") {
        doc["example"] = Item::ArrayOfTables(toml_edit::ArrayOfTables::new());
    }
    let tables = doc["example"]
        .as_array_of_tables_mut()
        .ok_or_else(|| BindingsError::Plan("`example` must be an array of tables".into()))?;
    let wanted: toml_edit::Array = features.iter().map(String::as_str).collect();
    let pos = tables
        .iter()
        .position(|t| t.get("name").and_then(Item::as_str) == Some(example));
    let table = match pos {
        Some(i) => tables.get_mut(i),
        None => {
            let mut t = Table::new();
            t["name"] = toml_edit::value(example);
            tables.push(t);
            let last = tables.len() - 1;
            tables.get_mut(last)
        }
    };
    let Some(table) = table else {
        return Ok(None);
    };
    let current: Vec<String> = table
        .get("required-features")
        .and_then(Item::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    if current == features {
        return Ok(None);
    }
    table["required-features"] = toml_edit::value(wanted);
    Ok(Some(doc.to_string()))
}

/// Point `name`'s git dependency at `rev`, wherever it is declared. `None` if it already is, or if
/// `name` is not a git dependency on `git`.
fn repin(text: &str, name: &str, git: &str, rev: &str) -> Result<Option<String>, BindingsError> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| BindingsError::Plan(format!("Cargo.toml: {e}")))?;
    let mut changed = false;
    for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(item) = doc.get_mut(table).and_then(Item::as_table_like_mut) else {
            continue;
        };
        let Some(dep) = item.get_mut(name).and_then(Item::as_table_like_mut) else {
            continue;
        };
        let same_git = dep
            .get("git")
            .and_then(Item::as_str)
            .is_some_and(|g| g.trim_end_matches(".git") == git.trim_end_matches(".git"));
        if !same_git || dep.get("rev").and_then(Item::as_str) == Some(rev) {
            continue;
        }
        dep.insert("rev", toml_edit::value(rev));
        dep.remove("branch");
        dep.remove("tag");
        changed = true;
    }
    Ok(changed.then(|| doc.to_string()))
}

/// Plan the changes that bring the repository at `root` up to the template.
#[tracing::instrument(err, skip(template, exposure))]
pub fn plan(root: &Path, template: &Template, exposure: &Exposure) -> Result<Plan, BindingsError> {
    let class = classify(exposure);
    let mut plan = Plan {
        class,
        files: Vec::new(),
        notes: Vec::new(),
    };
    match class {
        BindingsClass::NoTypes => {
            plan.notes
                .push("no type derives serde, Facet or JsonSchema: nothing to bind".into());
            return Ok(plan);
        }
        BindingsClass::SerdeOnly => {
            plan.notes.push(
                "serde alone describes no schema, so nothing can be generated: derive schemars::JsonSchema or facet::Facet on the public API types first".into(),
            );
            return Ok(plan);
        }
        BindingsClass::Facet | BindingsClass::Schemars => {}
    }

    let manifest_rel = template.manifest_path.clone();
    let manifest_full = safe::destination(root, &manifest_rel)?;
    let existing = match std::fs::read_to_string(&manifest_full) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(BindingsError::io(&manifest_full, e)),
    };
    let current = match &existing {
        Some(text) => Some(Manifest::parse(text, &manifest_full)?),
        None => None,
    };

    let mut proposals = Vec::new();
    for pkg in &exposure.packages {
        let Some(kind) = package_kind(pkg) else {
            continue;
        };
        if current.as_ref().is_some_and(|m| m.ignored(&pkg.name).is_some()) {
            continue;
        }
        if !pkg.is_lib {
            plan.notes.push(format!(
                "{}: no src/lib.rs, so an example cannot name its types; move them to a library crate or list the package under [[ignore]]",
                pkg.name
            ));
            continue;
        }
        let roots: Vec<_> = pkg
            .types
            .iter()
            .filter(|t| t.kinds.contains(&kind.derive()) && t.public && !t.generic)
            .map(|t| t.path.clone())
            .collect();
        for t in pkg
            .types
            .iter()
            .filter(|t| t.kinds.contains(&kind.derive()) && (!t.public || t.generic))
        {
            plan.notes.push(format!(
                "{}: {} derives a schema but is {}; not proposed as a root",
                pkg.name,
                t.path,
                if t.generic { "generic" } else { "not public" }
            ));
        }
        // The features that gate the roots' schema derive, if they all agree on one.
        let features = {
            let mut gates: Vec<&str> = pkg
                .types
                .iter()
                .filter(|t| t.kinds.contains(&kind.derive()) && t.public && !t.generic)
                .filter_map(|t| t.schema_feature.as_deref())
                .collect();
            gates.sort_unstable();
            gates.dedup();
            let all_gated = pkg
                .types
                .iter()
                .filter(|t| t.kinds.contains(&kind.derive()) && t.public && !t.generic)
                .all(|t| t.schema_feature.is_some() && !t.schema_always);
            match (gates.as_slice(), all_gated) {
                ([one], true) => vec![(*one).to_owned()],
                ([], _) => Vec::new(),
                _ => {
                    plan.notes.push(format!(
                        "{}: schema derives are gated by different features or only some are gated; \
                         set `features` in the manifest by hand",
                        pkg.name
                    ));
                    Vec::new()
                }
            }
        };
        proposals.push(Proposal {
            package: pkg.name.clone(),
            kind,
            features,
            roots,
        });
    }

    // Always write the manifest: even with nothing to generate, it is where a human records what
    // was left out and why.
    let merged = merge(existing.as_deref(), &proposals)?;
    let manifest = Manifest::parse(&merged, &manifest_full)?;
    plan.files.push(planned(root, manifest_rel, merged)?);

    for r in scaffold(template, &exposure.packages, &manifest) {
        plan.files.push(planned(root, r.path, r.content)?);
    }

    for entry in &manifest.generators {
        let Some(pkg) = exposure.packages.iter().find(|p| p.name == entry.package) else {
            continue;
        };
        let manifest_path = pkg.dir.join("Cargo.toml");
        let cargo_full = safe::destination(root, &manifest_path)?;
        let text = std::fs::read_to_string(&cargo_full).map_err(|e| BindingsError::io(&cargo_full, e))?;
        let deps = dev_dependencies(template, entry.kind);
        let mut updated = text.clone();
        if let Some(t) = add_dev_dependencies(&updated, &deps, &pkg.deps)? {
            updated = t;
        }
        // A repository that already depends on wirefold_facet follows the template's pin.
        if entry.kind == GeneratorKind::Facet {
            match pkg.dep_specs.get(WIREFOLD_FACET) {
                Some(spec) if spec.workspace => plan.notes.push(format!(
                    "{}: wirefold_facet is inherited from the workspace manifest; its pin there must be {}",
                    pkg.name, template.facet.wirefold_facet_rev
                )),
                Some(_) => {
                    if let Some(t) = repin(
                        &updated,
                        WIREFOLD_FACET,
                        &template.facet.wirefold_facet_git,
                        &template.facet.wirefold_facet_rev,
                    )? {
                        updated = t;
                    }
                }
                None => {}
            }
        }
        if !entry.features.is_empty() {
            if let Some(t) = ensure_example(&updated, "gen_bindings", &entry.features)? {
                updated = t;
            }
        }
        if updated != text {
            plan.files.push(planned(root, manifest_path, updated)?);
        }
        if entry.kind == GeneratorKind::Facet && !pkg.depends_on("facet") {
            plan.notes.push(format!(
                "{}: derives Facet but does not depend on `facet` directly",
                pkg.name
            ));
        }
    }
    plan.notes.push(
        "generated outputs are not planned: run `cargo run --example gen_bindings -p <package>` for each generator and commit bindings/".into(),
    );
    Ok(plan)
}

/// Write the plan's changes under `root`. Returns how many files were written.
#[tracing::instrument(err, skip(plan))]
pub fn apply(root: &Path, plan: &Plan) -> Result<usize, BindingsError> {
    let mut written = 0;
    for f in plan.changes() {
        let path = safe::destination(root, &f.path)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| BindingsError::io(dir, e))?;
        }
        std::fs::write(&path, &f.content).map_err(|e| BindingsError::io(&path, e))?;
        written += 1;
    }
    Ok(written)
}
