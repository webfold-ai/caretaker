//! Focused sanity tests for the fold that pair with the bounded model
//! check in [`fleet_lease::fold::model_check_with`]. The exhaustive
//! BFS lives in the library so the hardening test in
//! `tests/hardening.rs` can drive it with a mutant.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions"
)]

use fleet_lease::{
    fold,
    model::{Event, LeaseState, Spec},
    Effect, RejectReason, State,
};

fn project() -> String {
    "acme/site".into()
}

fn spec() -> Spec {
    Spec {
        lane: 1,
        cpu: 4,
        mem_gb: 8,
        disk_gb: 20,
        ttl_secs: 60,
    }
}

#[test]
fn idempotent_released_is_a_no_op() {
    let events = [
        Event::Requested {
            job_id: 0,
            project: project(),
            spec: spec(),
            fence: 0,
        },
        Event::Spawned {
            job_id: 0,
            handle: 0,
            fence: 1,
        },
        Event::MarkedBusy {
            job_id: 0,
            fence: 1,
        },
        Event::Released {
            job_id: 0,
            fence: 1,
        },
        Event::Released {
            job_id: 0,
            fence: 1,
        },
    ];
    let (state, _) = fold::replay_with_effects(events.to_vec());
    assert_eq!(state.leases.get(&0).unwrap().state, LeaseState::Draining);
}

#[test]
fn stale_fence_released_rejected_with_stale_fence_reason() {
    let events = [
        Event::Requested {
            job_id: 0,
            project: project(),
            spec: spec(),
            fence: 0,
        },
        Event::Spawned {
            job_id: 0,
            handle: 0,
            fence: 1,
        },
        Event::Released {
            job_id: 0,
            fence: 0,
        },
    ];
    let (state, effects) = fold::replay_with_effects(events.to_vec());
    assert_eq!(state.leases.get(&0).unwrap().state, LeaseState::Ready);
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::Reject {
            reason: RejectReason::StaleFence { .. },
            ..
        }
    )));
}

#[test]
fn model_check_with_real_apply_finds_no_violation() {
    let (total, violations) = fold::model_check_with(fleet_lease::apply as fold::ApplyFn, 2);
    assert!(
        violations.is_empty(),
        "the real apply should satisfy every checker, got {violations:?} after {total} states"
    );
    // Sanity: the BFS explored a non-trivial number of states.
    assert!(total > 1000, "model check explored only {total} states");
}

#[allow(dead_code)]
fn _assert_state_is_send_sync() {
    fn assert<T: Send + Sync>() {}
    assert::<State>();
}
