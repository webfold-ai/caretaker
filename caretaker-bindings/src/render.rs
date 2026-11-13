//! Render the files a repository carries from the template.
//!
//! Rendering is deterministic and the result is compared byte for byte with what is on disk, so a
//! hand edit and an out-of-date template both show up as drift. Every rendered file starts with a
//! line naming the template version that produced it.

use std::path::{Component, Path, PathBuf};

use crate::class::GeneratorKind;
use crate::manifest::{GeneratorEntry, Manifest};
use crate::scan::{Package, PackageName, TypePath};
use crate::template::{Target, Template};

/// What a rendered file is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    Generator(PackageName),
    Workflow,
}

#[derive(Debug, Clone)]
pub struct Rendered {
    /// Relative to the repository root.
    pub path: PathBuf,
    pub content: String,
    pub role: Role,
}

/// A generated output a generator is expected to have produced, relative to the repository root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub package: PackageName,
    pub path: PathBuf,
}

fn header(t: &Template, comment: &str) -> String {
    format!(
        "{comment} caretaker-bindings template v{}. Generated: edit bindings/bindings.toml, then run `caretaker-bindings plan --apply`.\n",
        t.version
    )
}

/// `../..` from `from` back to the repository root, then `to`.
fn relative_to_root(from: &Path, to: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in from.components() {
        if matches!(c, Component::Normal(_)) {
            out.push("..");
        }
    }
    out.join(to)
}

/// Targets a generator of `kind` writes.
pub fn targets(t: &Template, kind: GeneratorKind) -> &[Target] {
    match kind {
        GeneratorKind::Facet => &t.facet.targets,
        GeneratorKind::Schemars => &t.schemars.targets,
    }
}

/// `crate::tool::Input` becomes `tool.Input`; `crate::Input` becomes `Input`.
fn stem(root: &TypePath) -> String {
    root.as_str()
        .strip_prefix("crate::")
        .unwrap_or(root.as_str())
        .replace("::", ".")
}

/// The files `entry`'s generator is expected to have produced.
pub fn outputs(t: &Template, pkg: &Package, entry: &GeneratorEntry) -> Vec<Output> {
    let lib = pkg.name.lib_name();
    let base = &t.output_dir;
    let mut out = Vec::new();
    let mut add = |rel: PathBuf| {
        out.push(Output {
            package: pkg.name.clone(),
            path: base.join(rel),
        });
    };
    match entry.kind {
        GeneratorKind::Facet => {
            for target in &t.facet.targets {
                out.push(Output {
                    package: pkg.name.clone(),
                    path: facet_path(t, pkg, entry, *target),
                });
            }
        }
        GeneratorKind::Schemars => {
            for r in &entry.roots {
                add(PathBuf::from(format!("schema/{lib}/{}.schema.json", stem(r))));
            }
        }
    }
    out
}

/// Where a Facet generator writes `target`, relative to the repository root: the manifest's
/// override if it has one, else under the template's output directory.
pub fn facet_path(t: &Template, pkg: &Package, entry: &GeneratorEntry, target: Target) -> PathBuf {
    let lib = pkg.name.lib_name();
    let over = match target {
        Target::Python => &entry.outputs.python,
        Target::Typescript => &entry.outputs.typescript,
        Target::Go => &entry.outputs.go,
        Target::JsonSchema => &entry.outputs.json_schema,
    };
    if let Some(p) = over {
        return p.clone();
    }
    t.output_dir.join(match target {
        Target::Python => format!("python/{lib}.py"),
        Target::Typescript => format!("typescript/{}.ts", pkg.name),
        Target::Go => format!("go/{lib}/bindings.go"),
        Target::JsonSchema => format!("schema/{}.schema.json", pkg.name),
    })
}

/// How to select the package on a command line: `-p name` for one at the repository root, and
/// `--manifest-path dir/Cargo.toml` for one in a subdirectory, where there may be no root manifest.
pub fn package_selector(pkg: &Package) -> String {
    if pkg.dir.as_os_str().is_empty() {
        format!("-p {}", pkg.name)
    } else {
        format!(
            "--manifest-path {}/Cargo.toml",
            pkg.dir.to_string_lossy().replace('\\', "/")
        )
    }
}

/// `--features a,b ` for the generator's command line, or nothing.
pub fn features_flag(entry: &GeneratorEntry) -> String {
    if entry.features.is_empty() {
        String::new()
    } else {
        format!("--features {} ", entry.features.join(","))
    }
}

fn example_path(pkg: &Package) -> PathBuf {
    pkg.dir.join("examples/gen_bindings.rs")
}

fn generator(t: &Template, pkg: &Package, entry: &GeneratorEntry) -> Rendered {
    let lib = pkg.name.lib_name();
    let rel = relative_to_root(&pkg.dir, &t.output_dir);
    let rel = rel.to_string_lossy().replace('\\', "/");
    let mut s = header(t, "//");
    s.push_str(&format!(
        "//! Writes this package's language bindings. Run with\n//! `cargo run {}--example gen_bindings {}`.\n\n",
        features_flag(entry),
        package_selector(pkg)
    ));
    match entry.kind {
        GeneratorKind::Facet => {
            s.push_str(
                "use std::path::Path;\nuse std::{fs, io};\n\nuse wirefold_facet::{emit, Schema};\n\nfn write(out: &Path, rel: &str, body: &str) -> io::Result<()> {\n    let path = out.join(rel);\n    if let Some(dir) = path.parent() {\n        fs::create_dir_all(dir)?;\n    }\n    fs::write(path, body)\n}\n\n",
            );
            // The call widths depend on the paths, which rustfmt would rewrap; the file is generated.
            s.push_str("#[rustfmt::skip]\nfn main() -> Result<(), Box<dyn std::error::Error>> {\n");
            let root_rel = relative_to_root(&pkg.dir, Path::new(""));
            let root_rel = root_rel.to_string_lossy().replace('\\', "/");
            s.push_str(&format!(
                "    let root = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"{root_rel}\");\n    let mut schema = Schema::new();\n"
            ));
            for r in &entry.roots {
                s.push_str(&format!("    schema.add::<{}>();\n", r.external(&lib)));
            }
            s.push_str("    for w in &schema.warnings {\n        eprintln!(\"warning: {w}\");\n    }\n");
            for target in &t.facet.targets {
                let path = facet_path(t, pkg, entry, *target);
                let path = path.to_string_lossy().replace('\\', "/");
                let line = match target {
                    Target::Python => format!("    write(&root, \"{path}\", &emit::python(&schema))?;\n"),
                    Target::Typescript => {
                        format!("    write(&root, \"{path}\", &emit::typescript(&schema))?;\n")
                    }
                    Target::Go => {
                        format!("    write(&root, \"{path}\", &emit::go(&schema, \"{lib}\"))?;\n")
                    }
                    Target::JsonSchema => {
                        format!("    write(&root, \"{path}\", &emit::json_schema(&schema))?;\n")
                    }
                };
                s.push_str(&line);
            }
            s.push_str("    Ok(())\n}\n");
        }
        GeneratorKind::Schemars => {
            s.push_str("use std::fs;\nuse std::path::Path;\n\n");
            // The call widths depend on the paths, which rustfmt would rewrap; the file is generated.
            s.push_str("#[rustfmt::skip]\nfn main() -> Result<(), Box<dyn std::error::Error>> {\n");
            s.push_str(&format!(
                "    let out = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"{rel}\").join(\"schema\").join(\"{lib}\");\n    // This directory belongs to this generator: drop schemas of roots that were removed or excluded.\n    if out.exists() {{\n        fs::remove_dir_all(&out)?;\n    }}\n    fs::create_dir_all(&out)?;\n"
            ));
            for r in &entry.roots {
                let root = r;
                s.push_str(&format!(
                    "    fs::write(\n        out.join(\"{}.schema.json\"),\n        serde_json::to_string_pretty(&schemars::schema_for!({}))? + \"\\n\",\n    )?;\n",
                    stem(root),
                    root.external(&lib)
                ));
            }
            s.push_str("    Ok(())\n}\n");
        }
    }
    Rendered {
        path: example_path(pkg),
        content: s,
        role: Role::Generator(pkg.name.clone()),
    }
}

fn workflow(t: &Template, generators: &[(&Package, &GeneratorEntry)]) -> Rendered {
    let mut s = header(t, "#");
    s.push_str("name: bindings\n\non:\n  pull_request:\n  push:\n    branches: [main]\n\npermissions:\n  contents: read\n\njobs:\n  current:\n    name: Bindings are current\n    runs-on: ubuntu-latest\n    steps:\n");
    s.push_str(&format!(
        "      - uses: {}\n        with:\n          persist-credentials: false\n      - name: Install Rust\n        run: rustup toolchain install stable --profile minimal\n      - name: Generate the bindings\n        run: |\n",
        t.ci.checkout_action
    ));
    for (pkg, entry) in generators {
        s.push_str(&format!(
            "          cargo run {}{}--example gen_bindings {}\n",
            if entry.locked { "--locked " } else { "" },
            features_flag(entry),
            package_selector(pkg)
        ));
    }
    // Everything the generators write: the output directory, plus any target the manifest routed
    // elsewhere (an SDK keeps its Python and TypeScript types inside its own packages).
    let mut watched: Vec<String> = vec![t.output_dir.to_string_lossy().replace('\\', "/")];
    for (pkg, entry) in generators {
        for o in outputs(t, pkg, entry) {
            if !o.path.starts_with(&t.output_dir) {
                let p = o.path.to_string_lossy().replace('\\', "/");
                if !watched.contains(&p) {
                    watched.push(p);
                }
            }
        }
    }
    let dir = watched.join(" ");
    s.push_str(&format!(
        "      - name: Fail if the committed bindings are stale\n        run: |\n          if [ -n \"$(git status --porcelain -- {dir})\" ]; then\n            git status --porcelain -- {dir}\n            git --no-pager diff -- {dir} | head -200\n            echo \"::error::bindings are stale; run the generators and commit: {dir}\"\n            exit 1\n          fi\n"
    ));
    Rendered {
        path: t.workflow_path.clone(),
        content: s,
        role: Role::Workflow,
    }
}

/// Every scaffold file for the generators in `manifest`. A manifest entry whose package is not in
/// `packages` is skipped; `check` reports that separately.
pub fn scaffold(t: &Template, packages: &[Package], manifest: &Manifest) -> Vec<Rendered> {
    let mut pairs: Vec<(&Package, &GeneratorEntry)> = Vec::new();
    for entry in &manifest.generators {
        if let Some(pkg) = packages.iter().find(|p| p.name == entry.package) {
            pairs.push((pkg, entry));
        }
    }
    let mut files: Vec<Rendered> = pairs.iter().map(|(p, e)| generator(t, p, e)).collect();
    if !pairs.is_empty() {
        files.push(workflow(t, &pairs));
    }
    files
}

/// The dev-dependencies a package of `kind` needs, as `(name, TOML value)`.
pub fn dev_dependencies(t: &Template, kind: GeneratorKind) -> Vec<(&'static str, String)> {
    match kind {
        GeneratorKind::Facet => vec![(
            "wirefold_facet",
            format!(
                "{{ git = \"{}\", rev = \"{}\" }}",
                t.facet.wirefold_facet_git, t.facet.wirefold_facet_rev
            ),
        )],
        GeneratorKind::Schemars => vec![
            ("schemars", format!("\"{}\"", t.schemars.schemars_version)),
            ("serde_json", format!("\"{}\"", t.schemars.serde_json_version)),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_output_directory_is_found_from_a_nested_package() {
        assert_eq!(
            relative_to_root(Path::new("crates/a"), Path::new("bindings")),
            PathBuf::from("../../bindings")
        );
        assert_eq!(
            relative_to_root(Path::new(""), Path::new("bindings")),
            PathBuf::from("bindings")
        );
    }

    #[test]
    fn output_stems_drop_the_crate_prefix() {
        assert_eq!(stem(&TypePath::new("crate::tool::Input")), "tool.Input");
        assert_eq!(stem(&TypePath::new("crate::Input")), "Input");
    }
}
