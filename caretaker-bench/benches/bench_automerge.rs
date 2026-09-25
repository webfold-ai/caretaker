//! `bench_automerge` — auto-merge policy evaluator throughput.
//!
//! The evaluator runs on every PlanUpdate. For a 30-repo fleet with ~50
//! direct deps and a typical deny-list of 5 rules + allow-list of 20
//! rules, the planner calls `evaluate()` ~1500 times per tick.
//!
//! Floor targets:
//!   - empty evaluator (the deny-by-default path)  < 1us
//!   - deny-list hit (Tier-0 + major bump)         < 1us
//!   - allow-list hit (Tier-3 + patch)              < 5us
//!   - severity filter                              < 100ns

use criterion::{criterion_group, criterion_main, Criterion};

use caretaker_inventory::Criticality;
use caretaker_policy::automerge::{AutoMergeEvaluator, Rule, UpdateRequest};

fn bench_evaluator(c: &mut Criterion) {
    let mut group = c.benchmark_group("automerge_evaluator");

    // Empty evaluator — the deny-by-default path.
    group.bench_function("empty_deny_by_default", |b| {
        let e = AutoMergeEvaluator::default();
        let req = UpdateRequest {
            update_type: "patch",
            dependency_role: "runtime",
            tier: Criticality::Tier3,
            advisory_severity: None,
        };
        b.iter(|| e.evaluate(&req))
    });

    // Realistic deny-list + allow-list with 5 / 20 rules.
    let mut e = AutoMergeEvaluator::default();
    e.deny.push(Rule {
        update_types: vec!["major".to_owned()],
        ..Rule::default()
    });
    e.deny.push(Rule {
        repository_tiers: vec!["tier-0".to_owned()],
        advisory_severity_at_or_above: Some("high".to_owned()),
        ..Rule::default()
    });
    for i in 0..20 {
        e.allow.push(Rule {
            update_types: if i % 2 == 0 {
                vec!["patch".to_owned(), "minor".to_owned()]
            } else {
                vec![]
            },
            repository_tiers: if i % 3 == 0 {
                vec![format!("tier-{}", i % 4)]
            } else {
                vec![]
            },
            ..Rule::default()
        });
    }

    group.bench_function("deny_list_hit", |b| {
        // Tier-0 + major bump — both deny rules match.
        let req = UpdateRequest {
            update_type: "major",
            dependency_role: "runtime",
            tier: Criticality::Tier0,
            advisory_severity: None,
        };
        b.iter(|| e.evaluate(&req))
    });

    group.bench_function("allow_list_hit", |b| {
        // Tier-3 + patch — first allow rule matches.
        let req = UpdateRequest {
            update_type: "patch",
            dependency_role: "runtime",
            tier: Criticality::Tier3,
            advisory_severity: None,
        };
        b.iter(|| e.evaluate(&req))
    });

    group.bench_function("no_rule_matches", |b| {
        // Tier-1 + security, no rule explicitly allows security on Tier-1.
        let req = UpdateRequest {
            update_type: "security",
            dependency_role: "runtime",
            tier: Criticality::Tier1,
            advisory_severity: Some("medium"),
        };
        b.iter(|| e.evaluate(&req))
    });

    group.finish();
}

fn bench_rule_match(c: &mut Criterion) {
    let mut group = c.benchmark_group("automerge_rule_match");

    let r = Rule {
        update_types: vec!["patch".to_owned()],
        dependency_roles: vec!["runtime".to_owned()],
        repository_tiers: vec!["tier-0".to_owned(), "tier-1".to_owned()],
        advisory_severity_at_or_above: Some("high".to_owned()),
        direct: None,
    };
    let req = UpdateRequest {
        update_type: "patch",
        dependency_role: "runtime",
        tier: Criticality::Tier0,
        advisory_severity: Some("high"),
    };

    group.bench_function("hit", |b| b.iter(|| r.matches(&req)));
    group.bench_function("miss_tier", |b| {
        let req2 = UpdateRequest {
            tier: Criticality::Tier3,
            ..req.clone()
        };
        b.iter(|| r.matches(&req2))
    });

    group.finish();
}

criterion_group!(benches, bench_evaluator, bench_rule_match);
criterion_main!(benches);
