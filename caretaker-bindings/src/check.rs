//! Hold a repository to the template.

use std::path::Path;

use serde::Serialize;

use crate::class::{classify, package_kind, BindingsClass, GeneratorKind};
use crate::error::BindingsError;
use crate::manifest::Manifest;
use crate::render::{dev_dependencies, outputs, scaffold, Role};
use crate::scan::{Exposure, Package};
use crate::template::{Severity, Template};

/// A rule in the standard. The id is stable: waivers and dashboards refer to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Rule {
    /// Types derive serde and nothing that describes a schema.
    Bnd001,
    /// The manifest is missing or does not parse.
    Bnd002,
    /// A package with schema-bearing types has no generator in the manifest.
    Bnd003,
    /// A generator lists no roots.
    Bnd004,
    /// A scaffold file (generator example or workflow) is missing.
    Bnd005,
    /// A scaffold file differs from what the template renders.
    Bnd006,
    /// A generated output is missing.
    Bnd007,
    /// A public type derives a schema and is neither a root nor excluded.
    Bnd008,
    /// The package has no library target, so an example cannot name its types.
    Bnd009,
    /// A dependency the generator needs is missing.
    Bnd010,
    /// The manifest names a type or package the scan cannot find.
    Bnd011,
    /// A Cargo manifest could not be parsed and was left out of the scan.
    Bnd012,
    /// A package is deliberately left out by the manifest's `[[ignore]]`.
    Bnd013,
    /// The repository pins a Rust older than the Facet path supports.
    Bnd014,
}

impl Rule {
    pub fn id(self) -> &'static str {
        match self {
            Self::Bnd001 => "BND001",
            Self::Bnd002 => "BND002",
            Self::Bnd003 => "BND003",
            Self::Bnd004 => "BND004",
            Self::Bnd005 => "BND005",
            Self::Bnd006 => "BND006",
            Self::Bnd007 => "BND007",
            Self::Bnd008 => "BND008",
            Self::Bnd009 => "BND009",
            Self::Bnd010 => "BND010",
            Self::Bnd011 => "BND011",
            Self::Bnd012 => "BND012",
            Self::Bnd013 => "BND013",
            Self::Bnd014 => "BND014",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule: Rule,
    pub severity: Severity,
    pub package: Option<String>,
    pub message: String,
    pub remedy: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub repo: String,
    pub class: BindingsClass,
    /// Packages whose types derive serde, Facet or JsonSchema, with counts.
    pub packages: Vec<PackageSummary>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageSummary {
    pub package: String,
    pub serde: usize,
    pub facet: usize,
    pub json_schema: usize,
}

impl Report {
    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }

    /// Compliant means no error findings, and no warnings when `deny_warnings` is set.
    pub fn compliant(&self, deny_warnings: bool) -> bool {
        self.count(Severity::Error) == 0 && (!deny_warnings || self.count(Severity::Warning) == 0)
    }
}

fn read_opt(path: &Path) -> Result<Option<String>, BindingsError> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(BindingsError::io(path, e)),
    }
}

fn list(items: &[String]) -> String {
    let shown: Vec<&str> = items.iter().take(5).map(String::as_str).collect();
    let more = items.len().saturating_sub(shown.len());
    if more > 0 {
        format!("{} and {more} more", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

/// Check the repository at `root`.
#[tracing::instrument(err, skip(template, exposure))]
pub fn check(root: &Path, template: &Template, exposure: &Exposure) -> Result<Report, BindingsError> {
    let class = classify(exposure);
    let repo = root.file_name().map_or_else(
        || root.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let packages = exposure
        .packages
        .iter()
        .filter(|p| !p.types.is_empty())
        .map(|p| {
            let n = |k| p.types.iter().filter(|t| t.kinds.contains(&k)).count();
            PackageSummary {
                package: p.name.to_string(),
                serde: n(crate::scan::DeriveKind::Serde),
                facet: n(crate::scan::DeriveKind::Facet),
                json_schema: n(crate::scan::DeriveKind::JsonSchema),
            }
        })
        .collect();
    let mut report = Report {
        repo,
        class,
        packages,
        findings: Vec::new(),
    };

    for (path, why) in &exposure.skipped {
        report.findings.push(Finding {
            rule: Rule::Bnd012,
            severity: Severity::Info,
            package: None,
            message: format!(
                "{} was not parsed and is not part of the scan: {}",
                path.display(),
                why.lines().next().unwrap_or("")
            ),
            remedy: "nothing, if it is a template; otherwise fix the manifest".into(),
        });
    }
    match class {
        BindingsClass::NoTypes => {}
        BindingsClass::SerdeOnly => {
            let names: Vec<String> = exposure
                .types()
                .filter(|(_, t)| t.public)
                .map(|(_, t)| t.path.to_string())
                .collect();
            report.findings.push(Finding {
                rule: Rule::Bnd001,
                severity: template.serde_only,
                package: None,
                message: format!(
                    "{} serde types and none derives a schema (public: {})",
                    exposure.types().count(),
                    if names.is_empty() { "none".into() } else { list(&names) }
                ),
                remedy: "derive schemars::JsonSchema (JSON Schema) or facet::Facet (every target) on the types that form the public API, then run `caretaker-bindings plan --apply`".into(),
            });
        }
        BindingsClass::Facet | BindingsClass::Schemars => {
            structural(root, template, exposure, &mut report)?;
        }
    }
    Ok(report)
}

fn push(report: &mut Report, rule: Rule, pkg: Option<&Package>, message: String, remedy: &str) {
    report.findings.push(Finding {
        rule,
        severity: Severity::Error,
        package: pkg.map(|p| p.name.to_string()),
        message,
        remedy: remedy.to_owned(),
    });
}

fn structural(root: &Path, t: &Template, e: &Exposure, report: &mut Report) -> Result<(), BindingsError> {
    const PLAN: &str = "run `caretaker-bindings plan --apply`";
    let manifest_path = root.join(&t.manifest_path);
    let manifest = match read_opt(&manifest_path)? {
        None => {
            push(
                report,
                Rule::Bnd002,
                None,
                format!("{} is missing", t.manifest_path.display()),
                PLAN,
            );
            None
        }
        Some(text) => match Manifest::parse(&text, &manifest_path) {
            Ok(m) => Some(m),
            Err(err) => {
                push(
                    report,
                    Rule::Bnd002,
                    None,
                    err.to_string(),
                    "fix the manifest by hand",
                );
                None
            }
        },
    };
    let Some(manifest) = manifest else {
        return Ok(());
    };

    for pkg in &e.packages {
        let Some(kind) = package_kind(pkg) else {
            continue;
        };
        if let Some(ignore) = manifest.ignored(&pkg.name) {
            report.findings.push(Finding {
                rule: Rule::Bnd013,
                severity: Severity::Info,
                package: Some(pkg.name.to_string()),
                message: format!("{} is ignored: {}", pkg.name, ignore.reason),
                remedy: "nothing; revisit the reason when the package's role changes".into(),
            });
            continue;
        }
        if !pkg.is_lib {
            push(
                report,
                Rule::Bnd009,
                Some(pkg),
                format!("{} has schema-bearing types but no src/lib.rs", pkg.name),
                "move the types into a library crate (an example can only name a library's public items), or list the package under [[ignore]] with a reason",
            );
            continue;
        }
        let Some(entry) = manifest.generator(&pkg.name) else {
            push(
                report,
                Rule::Bnd003,
                Some(pkg),
                format!("{} has schema-bearing types but no [[generator]]", pkg.name),
                PLAN,
            );
            continue;
        };
        if entry.roots.is_empty() {
            push(
                report,
                Rule::Bnd004,
                Some(pkg),
                format!("generator {} lists no roots", pkg.name),
                PLAN,
            );
        }
        check_types(report, pkg, kind, entry);
        check_deps(report, t, pkg, kind);
        check_features(report, pkg, entry);
        if kind == GeneratorKind::Facet {
            check_toolchain(report, t, e, pkg);
        }
        for o in outputs(t, pkg, entry) {
            if !root.join(&o.path).is_file() {
                push(
                    report,
                    Rule::Bnd007,
                    Some(pkg),
                    format!("{} is missing", o.path.display()),
                    &format!(
                        "run `cargo run --example gen_bindings -p {}` and commit the result",
                        pkg.name
                    ),
                );
            }
        }
    }
    for entry in &manifest.generators {
        if !e.packages.iter().any(|p| p.name == entry.package) {
            report.findings.push(Finding {
                rule: Rule::Bnd011,
                severity: Severity::Warning,
                package: Some(entry.package.to_string()),
                message: format!(
                    "the manifest names package {}, which is not in the repository",
                    entry.package
                ),
                remedy: "remove the [[generator]] entry".into(),
            });
        }
    }

    for r in scaffold(t, &e.packages, &manifest) {
        match read_opt(&root.join(&r.path))? {
            None => {
                let pkg = match &r.role {
                    Role::Generator(name) => Some(name.to_string()),
                    Role::Workflow => None,
                };
                report.findings.push(Finding {
                    rule: Rule::Bnd005,
                    severity: Severity::Error,
                    package: pkg,
                    message: format!("{} is missing", r.path.display()),
                    remedy: PLAN.into(),
                });
            }
            Some(on_disk) if on_disk != r.content => {
                let stale = on_disk.lines().next().is_some_and(|l| {
                    l.contains("caretaker-bindings template v")
                        && !l.contains(&format!("template v{} ", t.version))
                });
                report.findings.push(Finding {
                    rule: Rule::Bnd006,
                    severity: Severity::Error,
                    package: match &r.role {
                        Role::Generator(name) => Some(name.to_string()),
                        Role::Workflow => None,
                    },
                    message: format!(
                        "{} differs from the template (v{}){}",
                        r.path.display(),
                        t.version,
                        if stale {
                            ": it was rendered from an older template"
                        } else {
                            ": it was edited by hand or the manifest changed"
                        }
                    ),
                    remedy: PLAN.into(),
                });
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn check_types(
    report: &mut Report,
    pkg: &Package,
    kind: GeneratorKind,
    entry: &crate::manifest::GeneratorEntry,
) {
    let derive = kind.derive();
    let mut unlisted = Vec::new();
    for ty in &pkg.types {
        if ty.kinds.contains(&derive) && ty.public && !ty.generic && !entry.lists(&ty.path) {
            unlisted.push(ty.path.to_string());
        }
    }
    if !unlisted.is_empty() {
        push(
            report,
            Rule::Bnd008,
            Some(pkg),
            format!(
                "public types derive a schema but are neither roots nor excluded: {}",
                list(&unlisted)
            ),
            "run `caretaker-bindings plan --apply` to add them, or list them under `exclude`",
        );
    }
    let stale: Vec<String> = entry
        .roots
        .iter()
        .filter(|r| !pkg.types.iter().any(|t| &t.path == *r))
        .map(ToString::to_string)
        .collect();
    if !stale.is_empty() {
        report.findings.push(Finding {
            rule: Rule::Bnd011,
            severity: Severity::Warning,
            package: Some(pkg.name.to_string()),
            message: format!(
                "roots the scan cannot find (moved, renamed, or in an inline module): {}",
                list(&stale)
            ),
            remedy: "correct the path or remove the root".into(),
        });
    }
}

/// Facet needs a recent Rust. Either the repository's toolchain pin or the package's own
/// `rust-version` below the template's minimum means the generator cannot build there.
fn check_toolchain(report: &mut Report, t: &Template, e: &Exposure, pkg: &Package) {
    let Some(min) = crate::scan::major_minor(&t.facet.min_rust) else {
        return;
    };
    let pins = [
        e.toolchain.as_deref().map(|v| ("rust-toolchain", v)),
        pkg.rust_version.as_deref().map(|v| ("rust-version", v)),
    ];
    for (what, v) in pins.into_iter().flatten() {
        if crate::scan::major_minor(v).is_some_and(|have| have < min) {
            push(
                report,
                Rule::Bnd014,
                Some(pkg),
                format!(
                    "{} sets {what} = {v}, but the Facet path needs Rust {} or newer",
                    pkg.name, t.facet.min_rust
                ),
                "raise the pin, or derive schemars::JsonSchema instead (no Rust floor)",
            );
        }
    }
}

/// A generator that needs features must not break the package's plain build: the example has to
/// declare `required-features`, and the package has to define the features at all.
fn check_features(report: &mut Report, pkg: &Package, entry: &crate::manifest::GeneratorEntry) {
    if entry.features.is_empty() {
        return;
    }
    let undefined: Vec<&str> = entry
        .features
        .iter()
        .map(String::as_str)
        .filter(|f| !pkg.features.contains(*f))
        .collect();
    if !undefined.is_empty() {
        push(
            report,
            Rule::Bnd010,
            Some(pkg),
            format!("the generator needs features {} that {} does not define in [features]", undefined.join(", "), pkg.name),
            "define the feature (an optional `facet` dependency: `facet = [\"dep:facet\"]`), or correct `features` in the manifest",
        );
    }
    let declared = pkg.examples.get("gen_bindings");
    if declared.is_none_or(|r| r != &entry.features) {
        push(
            report,
            Rule::Bnd010,
            Some(pkg),
            format!(
                "[[example]] gen_bindings in {} does not declare required-features = [{}], so `cargo test` would try to build it without them",
                pkg.name,
                entry.features.iter().map(|f| format!("\"{f}\"")).collect::<Vec<_>>().join(", ")
            ),
            "run `caretaker-bindings plan --apply`",
        );
    }
}

fn check_deps(report: &mut Report, t: &Template, pkg: &Package, kind: GeneratorKind) {
    let missing: Vec<String> = dev_dependencies(t, kind)
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| !pkg.depends_on(n))
        .map(str::to_owned)
        .collect();
    if kind == GeneratorKind::Facet {
        if let Some(spec) = pkg.dep_specs.get(crate::plan::WIREFOLD_FACET) {
            let same_git = spec.git.as_deref().is_some_and(|g| {
                g.trim_end_matches(".git") == t.facet.wirefold_facet_git.trim_end_matches(".git")
            });
            if same_git && spec.rev.as_deref() != Some(t.facet.wirefold_facet_rev.as_str()) {
                push(
                    report,
                    Rule::Bnd010,
                    Some(pkg),
                    format!(
                        "{} pins wirefold_facet at {}; the template pins {}",
                        pkg.name,
                        spec.rev.as_deref().unwrap_or("(no rev)"),
                        t.facet.wirefold_facet_rev
                    ),
                    "run `caretaker-bindings plan --apply`",
                );
            }
        }
    }
    if !missing.is_empty() {
        push(
            report,
            Rule::Bnd010,
            Some(pkg),
            format!(
                "{} lacks dev-dependencies the generator needs: {}",
                pkg.name,
                missing.join(", ")
            ),
            "run `caretaker-bindings plan --apply`",
        );
    }
}
