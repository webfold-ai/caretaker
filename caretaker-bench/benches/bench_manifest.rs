//! `bench_manifest` — `Cargo.toml` parse + edit round-trip.
//!
//! Phase 1 SLA: every dependency update writes a minimal `Cargo.toml`
//! patch via `toml_edit::DocumentMut` to preserve comments + whitespace.
//! For a 30-repo fleet with ~10 deps each, that's ~300 parse-edit-reserialise
//! rounds per reconciliation tick.
//!
//! Two scenarios:
//! - **Small manifest** — typical library `Cargo.toml` (10–20 deps).
//! - **Workspace manifest** — workspace root with 50–100 `workspace.dependencies` entries.
//!
//! Both measure parse + a single-version bump + re-serialise.

use criterion::{criterion_group, criterion_main, Criterion, Throughput};

use caretaker_bench::fixtures;
use caretaker_cargo::manifest::{
    apply_edit, parse_document, parse_semantic, DependencyEdit, DependencySection,
};
use caretaker_cargo::SemVer;

/// Build a realistic workspace root `Cargo.toml` with N workspace
/// dependencies, used as the bench input for the workspace scenario.
fn workspace_manifest(extra_deps: usize) -> String {
    let mut s = String::from(
        r#"[workspace]
resolver = "2"
members = [
    "crate_a",
    "crate_b",
    "crate_c",
]

[workspace.package]
version = "0.1.0"
edition = "2021"
rust-version = "1.88"
license = "MIT OR Apache-2.0"

[workspace.dependencies]
serde = "1.0.217"
serde_json = "1"
chrono = "0.4"
"#,
    );
    for i in 0..extra_deps {
        s.push_str(&format!("dep_{i} = \"1.0.0\"\n"));
    }
    s
}

fn bench_parse_edit_reserialise(c: &mut Criterion) {
    let mut group = c.benchmark_group("manifest_parse_edit_reserialise");

    let small = fixtures::SAMPLE_CARGO_TOML.to_string();
    let medium = workspace_manifest(50);
    let large = workspace_manifest(200);

    let edit_serde = DependencyEdit {
        name: "serde".to_owned(),
        new_version: SemVer::new(1, 0, 220),
        section: DependencySection::WorkspaceDependencies,
        target: None,
    };

    group.throughput(Throughput::Bytes(small.len() as u64));
    group.bench_with_input("small_parse_edit", &small, |b, text| {
        b.iter(|| {
            let mut doc = parse_document(text).expect("parse small");
            apply_edit(&mut doc, &edit_serde).expect("apply edit");
            let _ = doc.to_string();
        })
    });

    group.throughput(Throughput::Bytes(medium.len() as u64));
    group.bench_with_input("workspace_50_deps", &medium, |b, text| {
        b.iter(|| {
            let mut doc = parse_document(text).expect("parse medium");
            apply_edit(&mut doc, &edit_serde).expect("apply edit");
            let _ = doc.to_string();
        })
    });

    group.throughput(Throughput::Bytes(large.len() as u64));
    group.bench_with_input("workspace_200_deps", &large, |b, text| {
        b.iter(|| {
            let mut doc = parse_document(text).expect("parse large");
            apply_edit(&mut doc, &edit_serde).expect("apply edit");
            let _ = doc.to_string();
        })
    });

    // `parse_semantic` (the planner's view) vs `parse_document`
    // (the patcher's view) — they're different code paths.
    group.bench_with_input("semantic_small", &small, |b, text| {
        b.iter(|| {
            let _ = parse_semantic(text).expect("parse semantic small");
        })
    });

    group.bench_with_input("semantic_workspace_50", &medium, |b, text| {
        b.iter(|| {
            let _ = parse_semantic(text).expect("parse semantic medium");
        })
    });

    group.finish();
}

criterion_group!(benches, bench_parse_edit_reserialise);
criterion_main!(benches);
