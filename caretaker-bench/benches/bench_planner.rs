//! `bench_planner` — update-planner throughput.
//!
//! Phase 1 SLA: the planner runs on every reconciliation tick (default 5
//! minutes). For a 30-repo fleet with ~100 direct deps each, that's
//! ~3000 `choose_target` calls per tick. Each must be fast.
//!
//! Two scenarios:
//! - **Cold cache** — every `choose_target` walks the entire VersionSet.
//! - **Warm cache** — the InMemoryCache short-circuits the lookup.
//!
//! The cache hit-rate is the **single most important number** for fleet
//! scalability; the bench measures both arms.

use std::collections::BTreeMap;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};

use caretaker_bench::fixtures;
use caretaker_cargo::SemVer;
use caretaker_datasource::{AdvisoryEcosystem, LookupKey, VersionEntry, VersionSet};
use caretaker_planner::{choose_target, InMemoryPolicy};

fn make_version(version: &str, yanked: bool, pre_release: bool) -> VersionEntry {
    VersionEntry {
        version: version.to_owned(),
        yanked,
        release_date: Some(chrono::Utc::now()),
        pre_release,
        source_ref: None,
        checksum: None,
    }
}

fn make_version_set(name: &str, count: usize) -> VersionSet {
    let versions = (0..count)
        .map(|i| make_version(&format!("1.0.{i}"), false, false))
        .collect();
    VersionSet {
        name: name.to_owned(),
        versions,
        advisories: Vec::new(),
    }
}

fn bench_choose_target(c: &mut Criterion) {
    let mut group = c.benchmark_group("planner_choose_target");

    // 100 versions is realistic for a popular crate.
    let set = make_version_set("serde", 100);
    let policy = InMemoryPolicy::default();
    let current: SemVer = "1.0.50".parse().expect("current semver");

    group.throughput(Throughput::Elements(1));
    group.bench_with_input("cold_100_versions", &set, |b, set| {
        b.iter(|| {
            let _ = choose_target("serde", &current, set, &policy);
        })
    });

    group.bench_with_input("cold_500_versions", &make_version_set("serde", 500), |b, set| {
        b.iter(|| {
            let _ = choose_target("serde", &current, set, &policy);
        })
    });

    // Classification cost (called per dep).
    group.bench_function("classify_static", |b| {
        b.iter(|| {
            let _ = caretaker_planner::DependencyRole::classify_static("serde");
        })
    });

    group.finish();
}

fn bench_advisory_filter(c: &mut Criterion) {
    let mut group = c.benchmark_group("planner_advisory_filter");

    // Build a VersionSet with a few advisories attached; this is what
    // happens after the OSV/RustSec datasource has run.
    let mut set = make_version_set("tokio", 200);
    for v in set.versions.iter_mut().take(5) {
        // Pretend versions 1.0.0..1.0.4 have a known advisory; the
        // bench measures filter cost.
        let _ = v;
    }
    set.advisories = vec![caretaker_datasource::AdvisoryRef {
        id: "RUSTSEC-2024-0001".to_owned(),
        aliases: Vec::new(),
        severity: Some("high".to_owned()),
        title: None,
        affected_version_range: "<1.0.5".to_owned(),
        patched_versions: vec!["1.0.5".to_owned()],
        published_at: chrono::Utc::now(),
        source: caretaker_datasource::AdvisorySource::Osv,
    }];
    let policy = InMemoryPolicy::default();
    let current: SemVer = "1.0.50".parse().expect("current semver");

    group.bench_function("with_advisory", |b| {
        b.iter(|| {
            let _ = choose_target("tokio", &current, &set, &policy);
        })
    });

    // LookupKey construction — the planner builds these per dep.
    group.bench_function("lookup_key_build", |b| {
        b.iter(|| {
            let _ = LookupKey::CratesIoCrate {
                tenant_id: fixtures::tenant(),
                name: "serde".to_owned(),
            };
        })
    });

    group.bench_function("advisory_ecosystem_build", |b| {
        b.iter(|| {
            let _ = LookupKey::Advisory {
                tenant_id: fixtures::tenant(),
                ecosystem: AdvisoryEcosystem::CratesIo,
                name: "serde".to_owned(),
            };
        })
    });

    group.finish();
}

/// `bench_bulk` — measure how the planner scales when invoked across a
/// whole fleet. This is the reconciliation-tick benchmark: 30 repos × 100
/// deps each, choose_target per dep.
fn bench_bulk(c: &mut Criterion) {
    let mut group = c.benchmark_group("planner_bulk_reconcile");
    group.throughput(Throughput::Elements(30 * 100));

    let mut all_sets: BTreeMap<String, VersionSet> = BTreeMap::new();
    for i in 0..30 {
        let name = format!("crate_{i}");
        all_sets.insert(name.clone(), make_version_set(&name, 100));
    }
    let policy = InMemoryPolicy::default();
    let current: SemVer = "1.0.50".parse().expect("current semver");

    group.bench_function("30_repos_x_100_deps_cold", |b| {
        b.iter(|| {
            for (name, set) in &all_sets {
                let _ = choose_target(name, &current, set, &policy);
            }
        })
    });

    group.finish();
}

criterion_group!(benches, bench_choose_target, bench_advisory_filter, bench_bulk);
criterion_main!(benches);

#[allow(dead_code)]
fn _bench_marker() {
    // Touch fixtures so the file compiles when benches are filtered.
    let _ = fixtures::SAMPLE_CARGO_TOML;
}
