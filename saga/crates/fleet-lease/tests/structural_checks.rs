//! Independent structural checkers `check_p1` / `check_p4`.
//!
//! Every checker is run on the real fold's output (must be `Ok`) and on a
//! mutant of the real fold (must be `Err`). The mutants wrap the real
//! [`fleet_lease::apply`] and deviate in exactly one mechanism, per the
//! negative-control rule: no hand-written broken function is asserted to
//! be broken; only a deviation from the real fold is.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions"
)]

use fleet_lease::{
    apply, check_p1, check_p4, fold::Violation, Effect, Event, LeaseState, Spec, State,
};

fn spec() -> Spec {
    Spec {
        lane: 1,
        cpu: 4,
        mem_gb: 8,
        disk_gb: 20,
        ttl_secs: 60,
    }
}

fn req(job_id: u64, fence: u64) -> Event {
    Event::Requested {
        job_id,
        project: "acme/site".into(),
        spec: spec(),
        fence,
    }
}

fn spawned(job_id: u64, handle: u64, fence: u64) -> Event {
    Event::Spawned {
        job_id,
        handle,
        fence,
    }
}

fn destroy_failed(job_id: u64, handle: u64, fence: u64) -> Event {
    Event::DestroyFailed {
        job_id,
        handle,
        fence,
    }
}

fn released(job_id: u64, fence: u64) -> Event {
    Event::Released { job_id, fence }
}

/// A state the real fold produced: two live leases, distinct handles.
fn real_two_lease_state() -> State {
    let events = [req(0, 0), spawned(0, 100, 1), req(1, 0), spawned(1, 101, 2)];
    let mut state = State::default();
    for event in events {
        let (next, _) = apply(state, event);
        state = next;
    }
    state
}

// ---------------------------------------------------------------------------
// check_p1: at most one live lease per job id and per handle.
// ---------------------------------------------------------------------------

#[test]
fn check_p1_passes_on_real_fold_states() {
    let empty = State::default();
    assert_eq!(check_p1(&empty), Ok(()));
    let two = real_two_lease_state();
    assert_eq!(check_p1(&two), Ok(()));
    // Draining leases with handles still count: they are live until
    // Destroyed removes them.
    let (draining, _) = {
        let (s, _) = apply(two.clone(), released(0, 1));
        (s, ())
    };
    assert_eq!(check_p1(&draining), Ok(()));
}

/// Mutant: wrap the real fold, then point the second lease at the first
/// lease's handle. Only the per-handle uniqueness mechanism is removed.
fn m_handle_share(state: State, event: Event) -> (State, Vec<Effect>) {
    let share = matches!(event, Event::Spawned { job_id: 1, .. });
    let (mut state, effects) = apply(state, event);
    if share {
        if let Some(lease) = state.leases.get_mut(&1) {
            lease.handle = Some(100); // job 0's handle
        }
    }
    (state, effects)
}

#[test]
fn check_p1_catches_handle_sharing_mutant() {
    let mut state = State::default();
    for event in [req(0, 0), spawned(0, 100, 1), req(1, 0), spawned(1, 101, 2)] {
        let (next, _) = m_handle_share(state, event);
        state = next;
    }
    let result = check_p1(&state);
    assert!(
        matches!(
            result,
            Err(Violation::P1HandleSharedBetweenJobs { handle: 100, .. })
        ),
        "expected P1HandleSharedBetweenJobs, got {result:?}"
    );
    // And the real fold on the same prefix passes.
    assert_eq!(check_p1(&real_two_lease_state()), Ok(()));
}

#[test]
fn check_p1_catches_duplicate_job_allocation_mutant() {
    let (prev, _) = apply(State::default(), req(7, 0));
    let (real, _) = apply(prev.clone(), req(7, 1));
    assert_eq!(check_p1(&real), Ok(()));
    // M1: remove duplicate suppression by storing another allocation for
    // the same logical job under an alternate allocation key.
    let (mut mutant, _) = apply(prev, req(7, 1));
    let lease = mutant.leases.get(&7).expect("real lease").clone();
    mutant.leases.insert(1007, lease);
    assert_eq!(
        check_p1(&mutant),
        Err(Violation::P1LeaseDuplicatedJob { job_id: 7 })
    );
}

// ---------------------------------------------------------------------------
// check_p4: a failed destroy keeps the handle and the lease.
// ---------------------------------------------------------------------------

#[test]
fn check_p4_passes_on_the_real_fold() {
    // Applicable DestroyFailed: lease exists, fence matches.
    let prev = {
        let events = [req(0, 0), spawned(0, 100, 1), released(0, 1)];
        let mut s = State::default();
        for event in events {
            let (next, _) = apply(s, event);
            s = next;
        }
        s
    };
    let event = destroy_failed(0, 100, 1);
    let (next, _) = apply(prev.clone(), event.clone());
    assert_eq!(check_p4(&prev, &event, &next), Ok(()));
    assert_eq!(
        next.leases.get(&0).map(|l| l.state),
        Some(LeaseState::Draining),
        "the real fold keeps the lease"
    );

    // Inapplicable DestroyFailed (stale fence): rejection must not mutate.
    let stale = destroy_failed(0, 100, 0);
    let (next, _) = apply(prev.clone(), stale.clone());
    assert_eq!(check_p4(&prev, &stale, &next), Ok(()));

    // Inapplicable DestroyFailed (unknown job): rejection must not mutate.
    let unknown = destroy_failed(99, 100, 1);
    let (next, _) = apply(prev.clone(), unknown.clone());
    assert_eq!(check_p4(&prev, &unknown, &next), Ok(()));

    // Every other event is vacuous.
    let (next, _) = apply(prev.clone(), released(0, 1));
    assert_eq!(check_p4(&prev, &released(0, 1), &next), Ok(()));
}

/// M3 from the mutant table: `DestroyFailed` removes the lease. The real
/// fold retains both lease and handle; the mutant drops the lease.
fn m3_destroy_failed_removes_lease(state: State, event: Event) -> (State, Vec<Effect>) {
    let (mut state, effects) = apply(state, event.clone());
    if let Event::DestroyFailed { job_id, .. } = event {
        state.leases.remove(&job_id);
    }
    (state, effects)
}

#[test]
fn check_p4_catches_m3_destroy_failed_drops_lease() {
    let prev = {
        let events = [req(0, 0), spawned(0, 100, 1), released(0, 1)];
        let mut s = State::default();
        for event in events {
            let (next, _) = apply(s, event);
            s = next;
        }
        s
    };
    let event = destroy_failed(0, 100, 1);
    let (next, _) = m3_destroy_failed_removes_lease(prev.clone(), event.clone());
    let result = check_p4(&prev, &event, &next);
    assert!(
        matches!(
            result,
            Err(Violation::P4DestroyFailedDroppedLease { job_id: 0 })
        ),
        "expected P4DestroyFailedDroppedLease, got {result:?}"
    );
}

/// Mutant: `DestroyFailed` keeps the lease but drops the handle mapping.
fn m3b_destroy_failed_drops_handle_map(state: State, event: Event) -> (State, Vec<Effect>) {
    let (mut state, effects) = apply(state, event.clone());
    if let Event::DestroyFailed { handle, .. } = event {
        state.handle_to_job.remove(&handle);
    }
    (state, effects)
}

#[test]
fn check_p4_catches_destroy_failed_dropping_the_handle_mapping() {
    let prev = {
        let events = [req(0, 0), spawned(0, 100, 1), released(0, 1)];
        let mut s = State::default();
        for event in events {
            let (next, _) = apply(s, event);
            s = next;
        }
        s
    };
    let event = destroy_failed(0, 100, 1);
    let (next, _) = m3b_destroy_failed_drops_handle_map(prev.clone(), event.clone());
    let result = check_p4(&prev, &event, &next);
    assert!(
        matches!(
            result,
            Err(Violation::P4DestroyFailedDroppedHandle {
                job_id: 0,
                handle: 100
            })
        ),
        "expected P4DestroyFailedDroppedHandle, got {result:?}"
    );
}

/// Mutant: an inapplicable `DestroyFailed` (stale fence) mutates the state
/// anyway. check_p4 requires a rejected event to leave the state untouched.
fn m3c_destroy_failed_mutates_on_reject(state: State, event: Event) -> (State, Vec<Effect>) {
    let (mut state, effects) = apply(state, event.clone());
    if let Event::DestroyFailed { job_id, fence, .. } = event {
        let stale = state
            .leases
            .get(&job_id)
            .is_some_and(|lease| lease.fence != fence);
        if stale {
            // Wrong: mutate on rejection.
            state.now = state.now.saturating_add(1);
        }
    }
    (state, effects)
}

#[test]
fn check_p4_catches_mutation_on_rejected_destroy_failed() {
    let prev = {
        let events = [req(0, 0), spawned(0, 100, 1)];
        let mut s = State::default();
        for event in events {
            let (next, _) = apply(s, event);
            s = next;
        }
        s
    };
    let event = destroy_failed(0, 100, 0); // stale fence: must be rejected
    let (next, _) = m3c_destroy_failed_mutates_on_reject(prev.clone(), event.clone());
    let result = check_p4(&prev, &event, &next);
    assert!(
        matches!(
            result,
            Err(Violation::P4DestroyFailedMutatedOnReject { job_id: 0 })
        ),
        "expected P4DestroyFailedMutatedOnReject, got {result:?}"
    );
}
