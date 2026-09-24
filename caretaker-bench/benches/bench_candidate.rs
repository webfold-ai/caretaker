//! `bench_candidate` — merge-candidate state machine throughput.
//!
//! Phase 2 SLA: the per-repository merge-candidate queue serialises one
//! candidate at a time, so the state-machine transition cost is the
//! floor on merge throughput per repo. We measure that.
//!
//! What this bench does NOT measure: the actual candidate-build (`git
//! merge-tree`, ref-update, network roundtrip to the forge). Those live
//! in `caretaker-worker` and `caretaker-merge` IO paths; they're gated by
//! the merge queue and dominated by the forge roundtrip, not by the state
//! machine.

use std::sync::Arc;

use criterion::{criterion_group, criterion_main, Criterion};

use caretaker_bench::fixtures;
use caretaker_merge::candidate::{
    CandidateEngine, CandidateRequest, CandidateState, MergeCandidate, MergeStrategy,
};
use caretaker_merge::RepositoryQueue;

fn bench_state_transitions(c: &mut Criterion) {
    let mut group = c.benchmark_group("candidate_state_machine");

    let change_id = fixtures::change_id();
    let repository_id = fixtures::repository();
    let queue = Arc::new(RepositoryQueue::default());
    let engine = CandidateEngine::new(queue);

    let _request = CandidateRequest {
        change_id: change_id.clone(),
        repository_id: repository_id.clone(),
        repository_root: std::path::PathBuf::from("/repo"),
        change_head_sha: fixtures::zero_sha().as_str().to_owned(),
        target_sha: fixtures::zero_sha().as_str().to_owned(),
        method: caretaker_domain::MergeMethod::Squash,
        evaluation_profile: "rust-fast".to_string(),
        policy_digest: "sha256:0".repeat(8),
    };

    // 1) Allocate a MergeCandidate struct in memory (no IO). This is the
    // floor on candidate-build cost.
    group.bench_function("allocate_only", |b| {
        b.iter(|| {
            let candidate = MergeCandidate {
                id: format!("cand_{change_id}"),
                repository_id: repository_id.clone(),
                target_sha: fixtures::zero_sha().as_str().to_owned(),
                candidate_sha: None,
                ordered_change_ids: vec![change_id.clone()],
                strategy: MergeStrategy::Synthetic,
                evaluation_profile: "rust-fast".to_string(),
                policy_digest: "sha256:0".repeat(8),
                state: CandidateState::Building,
                created_at: chrono::Utc::now(),
                completed_at: None,
            };
            assert!(matches!(candidate.state, CandidateState::Building));
        })
    });

    // 2) Authorise round-trip. Skips IO entirely; measures the in-memory
    // state machine + the authorizer gate. The engine is constructed
    // with the default DenyAllAuthorizer, so this bench verifies the
    // denypath (which is the important path to keep cheap).
    group.bench_function("authorise_round_trip", |b| {
        let candidate = MergeCandidate {
            id: format!("cand_{change_id}"),
            repository_id: repository_id.clone(),
            target_sha: fixtures::zero_sha().as_str().to_owned(),
            candidate_sha: Some(fixtures::one_sha().as_str().to_owned()),
            ordered_change_ids: vec![change_id.clone()],
            strategy: MergeStrategy::Synthetic,
            evaluation_profile: "rust-fast".to_string(),
            policy_digest: "sha256:0".repeat(8),
            state: CandidateState::Built,
            created_at: fixtures::fixed_timestamp(),
            completed_at: Some(fixtures::fixed_timestamp()),
        };
        let principal = caretaker_domain::authorize::Principal::MergeQueueController;
        b.iter(|| {
            // engine.authorise takes (tenant_id, candidate, principal).
            // The default engine uses DenyAllAuthorizer, so this
            // returns Err — but the gate still has to be fast.
            let _ = engine.authorise(fixtures::tenant(), candidate.clone(), principal);
        })
    });

    // 3) Serialise round-trip — what we'd write into sangdb.
    group.bench_function("serialise_roundtrip", |b| {
        let candidate = MergeCandidate {
            id: format!("cand_{change_id}"),
            repository_id: repository_id.clone(),
            target_sha: fixtures::zero_sha().as_str().to_owned(),
            candidate_sha: Some(fixtures::one_sha().as_str().to_owned()),
            ordered_change_ids: vec![change_id.clone()],
            strategy: MergeStrategy::Synthetic,
            evaluation_profile: "rust-fast".to_string(),
            policy_digest: "sha256:0".repeat(8),
            state: CandidateState::Built,
            created_at: fixtures::fixed_timestamp(),
            completed_at: Some(fixtures::fixed_timestamp()),
        };
        b.iter(|| {
            let json = serde_json::to_string(&candidate).expect("serialise");
            let _: MergeCandidate = serde_json::from_str(&json).expect("deserialise");
        })
    });

    group.finish();
}

criterion_group!(benches, bench_state_transitions);
criterion_main!(benches);
