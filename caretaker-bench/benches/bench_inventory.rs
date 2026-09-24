//! `bench_inventory` — repository classification throughput.
//!
//! Phase 1 SLA: the daemon's reconciliation loop walks the entire forge
//! fleet every 5 minutes. For 30 repos, that's 30 `inspect()` calls per
//! tick. Each inspect walks the repo tree (depth 8) and parses
//! `Cargo.toml` if present.
//!
//! Two scenarios:
//! - **Rust repo** — has a `Cargo.toml` + `Cargo.lock` + `rust-toolchain.toml`;
//!   exercises the full classification path including the manifest parse.
//! - **Non-Rust repo** — only the walk path runs.
//!
//! The walk is `WalkDir::new(root).max_depth(8)` per `inspect()`, so the
//! number of files in the repo is the dominant cost. We don't need to
//! allocate a real repo; we synthesise a flat `Vec<(path, ext)>` and
//! measure the file-share classifier directly.

use criterion::{criterion_group, criterion_main, Criterion, Throughput};

use caretaker_bench::fixtures;
use caretaker_inventory::{Criticality, Exposure, ReleaseMode, RepositoryClassification, RepositoryKind};

fn classify_no_io(extensions: &[(&str, &str)]) -> RepositoryClassification {
    // Mimic the same logic as `Inventory::inspect` but without walking
    // the FS. This is the **hot inner loop** of the classifier.
    let mut total = 0u64;
    let mut rust = 0u64;
    for (_, ext) in extensions {
        match *ext {
            "rs" => {
                rust += 1;
                total += 1;
            }
            "toml" | "lock" => {
                total += 1;
            }
            "py" | "ts" | "tsx" | "js" | "go" | "java" | "rb" | "cs" => {
                total += 1;
            }
            _ => {}
        }
    }
    let rust_share = if total == 0 {
        0.0
    } else {
        rust as f32 / total as f32
    };
    RepositoryClassification {
        kind: if rust_share > 0.5 {
            RepositoryKind::RustService
        } else if rust_share > 0.1 {
            RepositoryKind::RustLibrary
        } else {
            RepositoryKind::Other
        },
        criticality: Criticality::Tier3,
        exposure: Exposure::Internal,
        release_mode: ReleaseMode::Internal,
        languages: Default::default(),
        has_cargo_manifest: extensions.iter().any(|(p, _)| p.ends_with("Cargo.toml")),
        has_cargo_lock: extensions.iter().any(|(p, _)| p.ends_with("Cargo.lock")),
        has_rust_toolchain_file: extensions.iter().any(|(p, _)| p.contains("rust-toolchain")),
        rust_score: rust_share,
    }
}

fn bench_classify(c: &mut Criterion) {
    let mut group = c.benchmark_group("inventory_classify");

    // Realistic sizes: a small Rust crate (~50 files), a large monorepo
    // (~10k files), and a typical open-source project (~500 files).
    let small = fixtures::SAMPLE_REPO_LISTING.to_vec();
    let medium: Vec<(&str, &str)> = (0..500)
        .map(|i| (Box::leak(format!("file_{i}.rs").into_boxed_str()) as &str, "rs"))
        .collect();
    let large: Vec<(&str, &str)> = (0..10_000)
        .map(|i| {
            let ext = if i % 3 == 0 { "rs" } else { "txt" };
            (Box::leak(format!("file_{i}.{ext}").into_boxed_str()) as &str, ext)
        })
        .collect();

    group.throughput(Throughput::Elements(small.len() as u64));
    group.bench_with_input("rust_small_18_files", &small, |b, ext| {
        b.iter(|| {
            let _ = classify_no_io(ext);
        })
    });
    group.bench_with_input("rust_medium_500_files", &medium, |b, ext| {
        b.iter(|| {
            let _ = classify_no_io(ext);
        })
    });
    group.bench_with_input("rust_large_10k_files", &large, |b, ext| {
        b.iter(|| {
            let _ = classify_no_io(ext);
        })
    });

    group.finish();
}

criterion_group!(benches, bench_classify);
criterion_main!(benches);
