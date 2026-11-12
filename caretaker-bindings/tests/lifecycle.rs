//! The standard end to end on fixture repositories: classify, check, plan, apply, check again,
//! then break the repository in each way a rule exists for.
//!
//! Compiling and running the generated examples needs the network (crates.io, and GitHub for
//! `wirefold_facet`), so those two tests only run when `CARETAKER_BINDINGS_COMPILE=1`.

use std::fs;
use std::path::Path;
use std::process::Command;

use caretaker_bindings::{apply, check, classify, plan, scan, BindingsClass, Rule, Severity, Template};
use tempfile::TempDir;

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().expect("has a parent")).expect("mkdir");
    fs::write(path, text).expect("write");
}

fn lib_repo(derive: &str, extra_deps: &str) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    write(
        dir.path(),
        "Cargo.toml",
        &format!("[package]\nname = \"demo-api\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde = {{ version = \"1\", features = [\"derive\"] }}\n{extra_deps}"),
    );
    write(dir.path(), "src/lib.rs", "pub mod model;\n");
    write(
        dir.path(),
        "src/model.rs",
        &format!("use serde::{{Deserialize, Serialize}};\n\n/// A job.\n#[derive(Debug, Serialize, Deserialize, {derive})]\npub struct Job {{\n    pub id: u32,\n    pub tags: Vec<String>,\n}}\n\n#[derive(Debug, Serialize, Deserialize, {derive})]\n#[repr(u8)]\npub enum State {{\n    Queued,\n    Done {{ ok: bool }},\n}}\n"),
    );
    dir
}

fn report(root: &Path, t: &Template) -> caretaker_bindings::Report {
    let e = scan(root).expect("scan");
    check(root, t, &e).expect("check")
}

fn rules(r: &caretaker_bindings::Report) -> Vec<&'static str> {
    r.findings.iter().map(|f| f.rule.id()).collect()
}

fn plan_and_apply(root: &Path, t: &Template) -> usize {
    let e = scan(root).expect("scan");
    let p = plan(root, t, &e).expect("plan");
    apply(root, &p).expect("apply")
}

#[test]
fn a_repo_with_no_schema_types_has_nothing_to_bind() {
    let dir = TempDir::new().expect("tempdir");
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(dir.path(), "src/lib.rs", "pub struct Plain;\n");
    let t = Template::builtin().expect("template");
    let r = report(dir.path(), &t);
    assert_eq!(r.class, BindingsClass::NoTypes);
    assert!(r.findings.is_empty());
    let e = scan(dir.path()).expect("scan");
    assert!(plan(dir.path(), &t, &e).expect("plan").files.is_empty());
}

#[test]
fn serde_alone_is_reported_at_the_templates_severity_and_generates_nothing() {
    let dir = lib_repo("Clone", "");
    let mut t = Template::builtin().expect("template");
    let r = report(dir.path(), &t);
    assert_eq!(r.class, BindingsClass::SerdeOnly);
    assert_eq!(rules(&r), ["BND001"]);
    assert_eq!(r.findings[0].severity, Severity::Warning);
    assert!(r.compliant(false));
    assert!(!r.compliant(true));
    t.serde_only = Severity::Error;
    assert!(!report(dir.path(), &t).compliant(false));
    let e = scan(dir.path()).expect("scan");
    let p = plan(dir.path(), &t, &e).expect("plan");
    assert!(p.files.is_empty());
    assert!(p.notes[0].contains("serde alone"));
}

#[test]
fn schemars_lifecycle_plan_apply_and_every_drift_rule() {
    let dir = lib_repo("schemars::JsonSchema", "schemars = \"1\"\n");
    let t = Template::builtin().expect("template");
    assert_eq!(
        classify(&scan(dir.path()).expect("scan")),
        BindingsClass::Schemars
    );

    // Before: no manifest.
    assert_eq!(rules(&report(dir.path(), &t)), ["BND002"]);

    // Plan is a dry run until applied.
    let e = scan(dir.path()).expect("scan");
    let p = plan(dir.path(), &t, &e).expect("plan");
    assert!(!dir.path().join("bindings/bindings.toml").exists());
    let paths: Vec<String> = p.files.iter().map(|f| f.path.display().to_string()).collect();
    assert!(paths.contains(&"bindings/bindings.toml".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"examples/gen_bindings.rs".to_string()),
        "{paths:?}"
    );
    assert!(
        paths.contains(&".github/workflows/bindings.yml".to_string()),
        "{paths:?}"
    );
    assert!(paths.contains(&"Cargo.toml".to_string()), "{paths:?}");

    assert!(plan_and_apply(dir.path(), &t) >= 4);
    let manifest = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    assert!(manifest.contains("crate::model::Job") && manifest.contains("crate::model::State"));
    let cargo = fs::read_to_string(dir.path().join("Cargo.toml")).expect("cargo");
    assert!(cargo.contains("[dev-dependencies]") && cargo.contains("serde_json"));
    // Existing dependencies are not duplicated.
    assert_eq!(cargo.matches("schemars").count(), 1);

    // After apply, only the outputs are missing, one per root.
    let r = report(dir.path(), &t);
    assert_eq!(rules(&r), ["BND007", "BND007"], "{:#?}", r.findings);

    // Planning again changes nothing.
    let e = scan(dir.path()).expect("scan");
    assert_eq!(plan(dir.path(), &t, &e).expect("plan").changes().count(), 0);

    // Simulate the generator having run.
    write(
        dir.path(),
        "bindings/schema/demo_api/model.Job.schema.json",
        "{}\n",
    );
    write(
        dir.path(),
        "bindings/schema/demo_api/model.State.schema.json",
        "{}\n",
    );
    assert!(report(dir.path(), &t).findings.is_empty());

    // BND008: a new public type that derives a schema.
    let mut model = fs::read_to_string(dir.path().join("src/model.rs")).expect("model");
    model.push_str("\n#[derive(serde::Serialize, schemars::JsonSchema)]\npub struct Extra;\n");
    write(dir.path(), "src/model.rs", &model);
    let r = report(dir.path(), &t);
    assert_eq!(rules(&r), ["BND008"]);
    // ...is fixed by plan, which appends it and leaves the rest alone.
    plan_and_apply(dir.path(), &t);
    let manifest = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    assert!(manifest.contains("crate::model::Extra"));
    write(
        dir.path(),
        "bindings/schema/demo_api/model.Extra.schema.json",
        "{}\n",
    );
    assert!(report(dir.path(), &t).findings.is_empty());

    // ...or by excluding it on purpose.
    let excluded = manifest
        .replace("    \"crate::model::Extra\",\n", "")
        .replace("exclude = []", "exclude = [\"crate::model::Extra\"]");
    write(dir.path(), "bindings/bindings.toml", &excluded);
    // The generator no longer matches the manifest, so it is stale until re-rendered.
    assert_eq!(rules(&report(dir.path(), &t)), ["BND006"]);
    plan_and_apply(dir.path(), &t);
    assert!(
        report(dir.path(), &t).findings.is_empty(),
        "{:#?}",
        report(dir.path(), &t).findings
    );
    // The exclusion survives a plan: caretaker never puts an excluded type back.
    let after = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    assert!(
        after.contains("exclude = [\"crate::model::Extra\"]")
            && !after.contains("    \"crate::model::Extra\"")
    );

    // BND006: a hand edit to the generator.
    let ex = fs::read_to_string(dir.path().join("examples/gen_bindings.rs")).expect("example");
    write(
        dir.path(),
        "examples/gen_bindings.rs",
        &format!("{ex}// hand edit\n"),
    );
    assert_eq!(rules(&report(dir.path(), &t)), ["BND006"]);
    plan_and_apply(dir.path(), &t);
    assert!(report(dir.path(), &t).findings.is_empty());

    // BND006 again, from a template change: bumping the version makes every scaffold stale.
    let mut newer = t.clone();
    newer.version += 1;
    let r = report(dir.path(), &newer);
    assert_eq!(rules(&r), ["BND006", "BND006"], "{:#?}", r.findings);
    assert!(r.findings.iter().all(|f| f.message.contains("older template")));

    // BND005: a missing workflow.
    fs::remove_file(dir.path().join(".github/workflows/bindings.yml")).expect("rm");
    assert_eq!(rules(&report(dir.path(), &t)), ["BND005"]);
}

#[test]
fn a_binary_only_package_cannot_be_bound_until_a_human_says_why_it_is_ignored() {
    let dir = TempDir::new().expect("tempdir");
    write(dir.path(), "Cargo.toml", "[package]\nname = \"bin-only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nschemars = \"1\"\n");
    write(
        dir.path(),
        "src/main.rs",
        "#[derive(schemars::JsonSchema)]\npub struct A;\nfn main() {}\n",
    );
    let t = Template::builtin().expect("template");
    assert_eq!(rules(&report(dir.path(), &t)), ["BND002"]);

    // The manifest is written even though there is nothing to generate, and says why.
    let e = scan(dir.path()).expect("scan");
    let p = plan(dir.path(), &t, &e).expect("plan");
    assert_eq!(p.files.len(), 1);
    assert!(p.notes.iter().any(|n| n.contains("no src/lib.rs")));
    apply(dir.path(), &p).expect("apply");
    assert_eq!(rules(&report(dir.path(), &t)), ["BND009"]);

    // A human lists the package, with a reason. Planning keeps that and generates nothing.
    let m = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    write(
        dir.path(),
        "bindings/bindings.toml",
        &format!(
            "{m}\n[[ignore]]\npackage = \"bin-only\"\nreason = \"MCP tool parameters, not a public API\"\n"
        ),
    );
    let r = report(dir.path(), &t);
    assert_eq!(rules(&r), ["BND013"]);
    assert!(r.compliant(true));
    assert_eq!(plan_and_apply(dir.path(), &t), 0);
}

#[test]
fn facet_packages_get_every_target_and_the_wirefold_dependency() {
    let dir = lib_repo("facet::Facet", "facet = \"0.46\"\n");
    let t = Template::builtin().expect("template");
    assert_eq!(report(dir.path(), &t).class, BindingsClass::Facet);
    plan_and_apply(dir.path(), &t);
    let cargo = fs::read_to_string(dir.path().join("Cargo.toml")).expect("cargo");
    assert!(cargo.contains("wirefold_facet") && cargo.contains(&t.facet.wirefold_facet_rev));
    let example = fs::read_to_string(dir.path().join("examples/gen_bindings.rs")).expect("example");
    for needle in [
        "demo_api::model::Job",
        "emit::python",
        "emit::typescript",
        "emit::go",
        "emit::json_schema",
    ] {
        assert!(example.contains(needle), "{needle} missing from {example}");
    }
    // One output per target.
    let r = report(dir.path(), &t);
    assert_eq!(rules(&r), ["BND007"; 4], "{:#?}", r.findings);
}

#[test]
fn a_manifest_naming_a_vanished_package_is_a_warning() {
    let dir = lib_repo("schemars::JsonSchema", "schemars = \"1\"\n");
    let t = Template::builtin().expect("template");
    plan_and_apply(dir.path(), &t);
    let m = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    write(
        dir.path(),
        "bindings/bindings.toml",
        &format!("{m}\n[[generator]]\npackage = \"gone\"\nkind = \"schemars\"\nroots = []\nexclude = []\n"),
    );
    let r = report(dir.path(), &t);
    assert!(r
        .findings
        .iter()
        .any(|f| f.rule == Rule::Bnd011 && f.severity == Severity::Warning));
}

/// The two compile tests share one target directory (so dependencies build once), and `cargo run`
/// releases its build lock before executing the uplifted `examples/gen_bindings`, which both
/// fixtures produce. Without this, one test can run the other's generator.
static COMPILE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn run_generator(root: &Path) {
    run_generator_with(root, &[]);
}

fn run_generator_with(root: &Path, extra: &[&str]) {
    let out = Command::new("cargo")
        .args(["run", "--quiet"])
        .args(extra)
        .args(["--example", "gen_bindings"])
        .current_dir(root)
        // Do not inherit the toolchain this test run was pinned to: the fixture picks its own.
        .env_remove("RUSTUP_TOOLCHAIN")
        .env(
            "CARGO_TARGET_DIR",
            std::env::temp_dir().join("caretaker-bindings-fixture-target"),
        )
        .output()
        .expect("spawn cargo");
    assert!(
        out.status.success(),
        "generator failed\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_rendered_schemars_generator_compiles_runs_and_satisfies_the_standard() {
    if std::env::var_os("CARETAKER_BINDINGS_COMPILE").is_none() {
        eprintln!("skipping: set CARETAKER_BINDINGS_COMPILE=1 to compile fixtures");
        return;
    }
    let _serial = COMPILE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = lib_repo("schemars::JsonSchema", "schemars = \"1\"\n");
    let t = Template::builtin().expect("template");
    plan_and_apply(dir.path(), &t);
    run_generator(dir.path());
    let r = report(dir.path(), &t);
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    let schema = fs::read_to_string(dir.path().join("bindings/schema/demo_api/model.Job.schema.json"))
        .expect("schema");
    assert!(schema.contains("\"tags\""), "{schema}");

    // A schema whose root is gone does not outlive it: the generator owns its directory.
    let stale = dir
        .path()
        .join("bindings/schema/demo_api/removed.Root.schema.json");
    fs::write(&stale, "{}\n").expect("write");
    run_generator(dir.path());
    assert!(!stale.exists(), "the generator left an obsolete schema behind");
    assert!(report(dir.path(), &t).findings.is_empty());
}

#[test]
fn the_rendered_facet_generator_compiles_runs_and_satisfies_the_standard() {
    if std::env::var_os("CARETAKER_BINDINGS_COMPILE").is_none() {
        eprintln!("skipping: set CARETAKER_BINDINGS_COMPILE=1 to compile fixtures");
        return;
    }
    let _serial = COMPILE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = lib_repo("facet::Facet", "facet = \"0.46\"\n");
    let t = Template::builtin().expect("template");
    plan_and_apply(dir.path(), &t);
    run_generator(dir.path());
    let r = report(dir.path(), &t);
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
    let py = fs::read_to_string(dir.path().join("bindings/python/demo_api.py")).expect("python");
    assert!(py.contains("class Job"), "{py}");
}

#[test]
fn an_unparseable_manifest_is_reported_and_does_not_hide_the_rest() {
    let dir = lib_repo("schemars::JsonSchema", "schemars = \"1\"\n");
    write(
        dir.path(),
        "tools/gen/Cargo.toml",
        "[package]\nname = \"x\"\n{{PLACEHOLDER}} = 1\n",
    );
    let t = Template::builtin().expect("template");
    let r = report(dir.path(), &t);
    assert_eq!(r.class, BindingsClass::Schemars);
    assert!(r
        .findings
        .iter()
        .any(|f| f.rule == Rule::Bnd012 && f.severity == Severity::Info));
    // Info never makes a repository non-compliant.
    plan_and_apply(dir.path(), &t);
    let r = report(dir.path(), &t);
    assert!(r
        .findings
        .iter()
        .all(|f| f.rule == Rule::Bnd012 || f.rule == Rule::Bnd007));
}

#[test]
fn a_template_pin_bump_reaches_repositories_that_already_depend_on_wirefold_facet() {
    let dir = lib_repo("facet::Facet", "facet = \"0.46\"\n");
    let t = Template::builtin().expect("template");
    plan_and_apply(dir.path(), &t);
    for o in [
        "python/demo_api.py",
        "typescript/demo-api.ts",
        "go/demo_api/bindings.go",
        "schema/demo-api.schema.json",
    ] {
        write(dir.path(), &format!("bindings/{o}"), "x\n");
    }
    assert!(report(dir.path(), &t).findings.is_empty());

    // The template moves its pin. The repository already has the dependency by name.
    let mut newer = t.clone();
    newer.facet.wirefold_facet_rev = "1234567890123456789012345678901234567890".into();
    let r = report(dir.path(), &newer);
    assert_eq!(rules(&r), ["BND010"], "{:#?}", r.findings);
    assert!(r.findings[0].message.contains("pins wirefold_facet at"));

    assert!(plan_and_apply(dir.path(), &newer) >= 1);
    let cargo = fs::read_to_string(dir.path().join("Cargo.toml")).expect("cargo");
    assert!(cargo.contains("1234567890123456789012345678901234567890"));
    assert!(!cargo.contains(&t.facet.wirefold_facet_rev));
    assert!(report(dir.path(), &newer).findings.is_empty());
    // Nothing left to do.
    assert_eq!(plan_and_apply(dir.path(), &newer), 0);
}

#[cfg(unix)]
#[test]
fn a_symlinked_destination_is_refused_and_nothing_outside_the_checkout_is_written() {
    let dir = lib_repo("schemars::JsonSchema", "schemars = \"1\"\n");
    let outside = TempDir::new().expect("tempdir");
    let victim = outside.path().join("victim.rs");
    fs::write(&victim, "precious").expect("write");
    fs::create_dir_all(dir.path().join("examples")).expect("mkdir");
    std::os::unix::fs::symlink(&victim, dir.path().join("examples/gen_bindings.rs")).expect("link");
    let t = Template::builtin().expect("template");
    let e = scan(dir.path()).expect("scan");
    let err = plan(dir.path(), &t, &e).expect_err("a link at the destination is an error");
    assert!(err.to_string().contains("symbolic link"), "{err}");
    assert_eq!(fs::read_to_string(&victim).expect("read"), "precious");

    // A linked parent directory is refused the same way.
    fs::remove_file(dir.path().join("examples/gen_bindings.rs")).expect("rm");
    fs::remove_dir(dir.path().join("examples")).expect("rmdir");
    std::os::unix::fs::symlink(outside.path(), dir.path().join("examples")).expect("link");
    let err = plan(dir.path(), &t, &e).expect_err("a linked parent is an error");
    assert!(err.to_string().contains("symbolic link"), "{err}");
    assert!(!outside.path().join("gen_bindings.rs").exists());
}

#[test]
fn a_package_that_is_both_generator_and_ignored_is_a_manifest_error() {
    let dir = lib_repo("schemars::JsonSchema", "schemars = \"1\"\n");
    let t = Template::builtin().expect("template");
    plan_and_apply(dir.path(), &t);
    let m = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    write(
        dir.path(),
        "bindings/bindings.toml",
        &format!("{m}\n[[ignore]]\npackage = \"demo-api\"\nreason = \"changed my mind\"\n"),
    );
    let r = report(dir.path(), &t);
    assert_eq!(rules(&r), ["BND002"]);
    assert!(r.findings[0]
        .message
        .contains("both a [[generator]] and an [[ignore]]"));
}

#[test]
fn the_facet_path_is_refused_on_a_toolchain_it_cannot_build_on() {
    let dir = lib_repo("facet::Facet", "facet = \"0.46\"\n");
    let t = Template::builtin().expect("template");
    plan_and_apply(dir.path(), &t);
    for o in [
        "python/demo_api.py",
        "typescript/demo-api.ts",
        "go/demo_api/bindings.go",
        "schema/demo-api.schema.json",
    ] {
        write(dir.path(), &format!("bindings/{o}"), "x\n");
    }
    assert!(report(dir.path(), &t).findings.is_empty());

    write(
        dir.path(),
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.88.0\"\n",
    );
    let r = report(dir.path(), &t);
    assert_eq!(rules(&r), ["BND014"], "{:#?}", r.findings);
    assert!(r.findings[0].message.contains("1.88.0") && r.findings[0].message.contains("1.90"));

    // A moving channel is not a pin to compare, and a new enough pin is fine.
    write(
        dir.path(),
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"stable\"\n",
    );
    assert!(report(dir.path(), &t).findings.is_empty());
    write(
        dir.path(),
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.91.0\"\n",
    );
    assert!(report(dir.path(), &t).findings.is_empty());
}

/// An SDK-shaped fixture: the Rust crate lives in `rust/` (there is no root manifest), the schema
/// derive is behind an optional feature, and the Python and TypeScript types belong inside the
/// package directories, not under `bindings/`.
fn sdk_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    write(
        dir.path(),
        "rust/Cargo.toml",
        "[package]\nname = \"demo-sdk\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\nfacet = { version = \"0.46\", optional = true }\n\n[features]\nfacet = [\"dep:facet\"]\n",
    );
    write(dir.path(), "rust/src/lib.rs", "pub mod types;\n");
    write(
        dir.path(),
        "rust/src/types.rs",
        "use serde::{Deserialize, Serialize};\n\n/// A paper.\n#[derive(Debug, Clone, Serialize, Deserialize)]\n#[cfg_attr(feature = \"facet\", derive(facet::Facet))]\npub struct Paper {\n    pub id: String,\n    pub authors: Vec<String>,\n    pub note: Option<String>,\n}\n",
    );
    dir
}

#[test]
fn a_feature_gated_facet_sdk_is_planned_checked_and_keeps_plain_builds_working() {
    let dir = sdk_repo();
    let t = Template::builtin().expect("template");
    assert_eq!(report(dir.path(), &t).class, BindingsClass::Facet);

    plan_and_apply(dir.path(), &t);
    let manifest = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    assert!(manifest.contains("features = [\"facet\"]"), "{manifest}");
    assert!(manifest.contains("crate::types::Paper"), "{manifest}");
    let cargo = fs::read_to_string(dir.path().join("rust/Cargo.toml")).expect("cargo");
    assert!(
        cargo.contains("[[example]]") && cargo.contains("required-features = [\"facet\"]"),
        "{cargo}"
    );
    let workflow = fs::read_to_string(dir.path().join(".github/workflows/bindings.yml")).expect("workflow");
    assert!(
        workflow.contains(
            "cargo run --locked --features facet --example gen_bindings --manifest-path rust/Cargo.toml"
        ),
        "{workflow}"
    );

    // A human routes the Python and TypeScript types into the package.
    write(
        dir.path(),
        "bindings/bindings.toml",
        &format!("{manifest}\n[generator.outputs]\npython = \"python/demo/types_generated.py\"\ntypescript = \"src/generated.ts\"\n"),
    );
    let r = report(dir.path(), &t);
    assert!(
        r.findings.iter().any(|f| f.rule == Rule::Bnd006),
        "the generator is stale: {:#?}",
        r.findings
    );
    plan_and_apply(dir.path(), &t);
    let example = fs::read_to_string(dir.path().join("rust/examples/gen_bindings.rs")).expect("example");
    assert!(
        example.contains("python/demo/types_generated.py") && example.contains("src/generated.ts"),
        "{example}"
    );
    assert!(
        example.contains("bindings/go/demo_sdk/bindings.go"),
        "the other targets keep their defaults"
    );

    // A repository that does not commit its Cargo.lock opts out of --locked.
    let current = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    let unlocked = current.replace("features = [\"facet\"]", "features = [\"facet\"]\nlocked = false");
    write(dir.path(), "bindings/bindings.toml", &unlocked);
    plan_and_apply(dir.path(), &t);
    let workflow = fs::read_to_string(dir.path().join(".github/workflows/bindings.yml")).expect("workflow");
    assert!(
        workflow.contains("cargo run --features facet --example gen_bindings"),
        "{workflow}"
    );
    assert!(!workflow.contains("--locked"), "{workflow}");
    write(dir.path(), "bindings/bindings.toml", &current);
    plan_and_apply(dir.path(), &t);
    // The staleness check watches the routed outputs too, not just `bindings/`.
    let workflow = fs::read_to_string(dir.path().join(".github/workflows/bindings.yml")).expect("workflow");
    assert!(
        workflow
            .contains("git status --porcelain -- bindings python/demo/types_generated.py src/generated.ts"),
        "{workflow}"
    );
    // The generated example is not rewrapped by rustfmt.
    let example = fs::read_to_string(dir.path().join("rust/examples/gen_bindings.rs")).expect("example");
    assert!(example.contains("#[rustfmt::skip]\nfn main()"), "{example}");

    // Missing required-features is a finding, not a silent break of `cargo test`.
    let broken = cargo.replace("required-features = [\"facet\"]\n", "");
    write(dir.path(), "rust/Cargo.toml", &broken);
    let r = report(dir.path(), &t);
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule == Rule::Bnd010 && f.message.contains("required-features")),
        "{:#?}",
        r.findings
    );
    write(dir.path(), "rust/Cargo.toml", &cargo);

    // Outputs the generator has not produced yet are BND007 at the overridden paths.
    let r = report(dir.path(), &t);
    let missing: Vec<&str> = r
        .findings
        .iter()
        .filter(|f| f.rule == Rule::Bnd007)
        .map(|f| f.message.as_str())
        .collect();
    assert!(
        missing
            .iter()
            .any(|m| m.contains("python/demo/types_generated.py")),
        "{missing:?}"
    );
    assert!(
        missing.iter().any(|m| m.contains("src/generated.ts")),
        "{missing:?}"
    );
}

#[test]
fn the_rendered_feature_gated_generator_runs_with_the_feature_and_the_plain_build_skips_it() {
    if std::env::var_os("CARETAKER_BINDINGS_COMPILE").is_none() {
        eprintln!("skipping: set CARETAKER_BINDINGS_COMPILE=1 to compile fixtures");
        return;
    }
    let _serial = COMPILE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = sdk_repo();
    let t = Template::builtin().expect("template");
    plan_and_apply(dir.path(), &t);
    let manifest = fs::read_to_string(dir.path().join("bindings/bindings.toml")).expect("manifest");
    write(
        dir.path(),
        "bindings/bindings.toml",
        &format!("{manifest}\n[generator.outputs]\npython = \"python/demo/types_generated.py\"\ntypescript = \"src/generated.ts\"\n"),
    );
    plan_and_apply(dir.path(), &t);

    // Without the feature, building every example must still succeed: the generator is skipped.
    let plain = Command::new("cargo")
        .args(["build", "--quiet", "--examples"])
        .current_dir(dir.path().join("rust"))
        .env_remove("RUSTUP_TOOLCHAIN")
        .env(
            "CARGO_TARGET_DIR",
            std::env::temp_dir().join("caretaker-bindings-fixture-target"),
        )
        .output()
        .expect("spawn cargo");
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );

    run_generator_with(&dir.path().join("rust"), &["--features", "facet"]);
    let ts = fs::read_to_string(dir.path().join("src/generated.ts")).expect("typescript");
    assert!(
        ts.contains("export interface Paper") && ts.contains("note?: string | null"),
        "{ts}"
    );
    let py = fs::read_to_string(dir.path().join("python/demo/types_generated.py")).expect("python");
    assert!(py.contains("class Paper") && py.contains("def from_dict"), "{py}");
    let r = report(dir.path(), &t);
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
}
