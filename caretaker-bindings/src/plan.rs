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
    let action = match std::fs::read_to_string(root.join(&path)) {
        Ok(existing) if existing == content => Action::Unchanged,
        Ok(_) => Action::Update,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Action::Create,
        Err(e) => return Err(BindingsError::io(root.join(&path), e)),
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
    let existing = match std::fs::read_to_string(root.join(&manifest_rel)) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(BindingsError::io(root.join(&manifest_rel), e)),
    };
    let current = match &existing {
        Some(text) => Some(Manifest::parse(text, &root.join(&manifest_rel))?),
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
            .filter(|t| t.kinds.contains(&kind.derive()) && !(t.public && !t.generic))
        {
            plan.notes.push(format!(
                "{}: {} derives a schema but is {}; not proposed as a root",
                pkg.name,
                t.path,
                if t.generic { "generic" } else { "not public" }
            ));
        }
        proposals.push(Proposal {
            package: pkg.name.clone(),
            kind,
            roots,
        });
    }

    // Always write the manifest: even with nothing to generate, it is where a human records what
    // was left out and why.
    let merged = merge(existing.as_deref(), &proposals)?;
    let manifest = Manifest::parse(&merged, &root.join(&manifest_rel))?;
    plan.files.push(planned(root, manifest_rel, merged)?);

    for r in scaffold(template, &exposure.packages, &manifest) {
        plan.files.push(planned(root, r.path, r.content)?);
    }

    for entry in &manifest.generators {
        let Some(pkg) = exposure
            .packages
            .iter()
            .find(|p| p.name.as_str() == entry.package)
        else {
            continue;
        };
        let manifest_path = pkg.dir.join("Cargo.toml");
        let text = std::fs::read_to_string(root.join(&manifest_path))
            .map_err(|e| BindingsError::io(root.join(&manifest_path), e))?;
        let deps = dev_dependencies(template, entry.kind);
        if let Some(updated) = add_dev_dependencies(&text, &deps, &pkg.deps)? {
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
        let path = root.join(&f.path);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| BindingsError::io(dir, e))?;
        }
        std::fs::write(&path, &f.content).map_err(|e| BindingsError::io(&path, e))?;
        written += 1;
    }
    Ok(written)
}
