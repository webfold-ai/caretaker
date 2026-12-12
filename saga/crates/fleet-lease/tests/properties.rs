//! Positive unit tests for properties P1-P7.
//!
//! The negative-control tests that previously lived here were
//! tautological: they defined a broken function, asserted that it was
//! broken, and ran one example. The hardened replacements live in
//! `tests/hardening.rs`: every property checker is exercised against the
//! real fold (must pass) and against seven mutants of the real fold
//! (each must make at least one checker fire). The model check in
//! `tests/model_check.rs` runs the same property checkers over every
//! event sequence up to length 6.
//!
//! Keep the file as a regression net for the positive properties; the
//! hardened tests cover the negative side.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions"
)]

use fleet_lease::{
    apply, fold, Effect, Event, InMemoryLog, LeaseLog, LeaseState, RejectReason, Spec, State, Tick,
};

fn spec(ttl_secs: u32) -> Spec {
    Spec {
        lane: 1,
        cpu: 4,
        mem_gb: 8,
        disk_gb: 20,
        ttl_secs,
    }
}

fn requested(job_id: u64, fence: u64, ttl: u32) -> Event {
    Event::Requested {
        job_id,
        project: "acme/site".into(),
        spec: spec(ttl),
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

fn spawn_failed(job_id: u64, fence: u64) -> Event {
    Event::SpawnFailed { job_id, fence }
}

fn marked_busy(job_id: u64, fence: u64) -> Event {
    Event::MarkedBusy { job_id, fence }
}

fn released(job_id: u64, fence: u64) -> Event {
    Event::Released { job_id, fence }
}

fn destroyed(job_id: u64, handle: u64, fence: u64) -> Event {
    Event::Destroyed {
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

fn released_no_lease(job_id: u64, fence: u64) -> Event {
    Event::ReleasedNoLease { job_id, fence }
}

fn tick(now: Tick) -> Event {
    Event::Tick { now }
}

fn run(events: &[Event]) -> (State, Vec<Effect>) {
    fold::replay_with_effects(events.to_vec())
}

// ---------------------------------------------------------------------------
// P1: at most one live lease per job id, per handle.
// ---------------------------------------------------------------------------

#[test]
fn p1_repeated_request_for_same_job_creates_one_lease_and_one_spawn() {
    let (state, effects) = run(&[requested(7, 0, 60), requested(7, 1, 60)]);
    assert_eq!(state.leases.len(), 1);
    assert!(state.has_lease(7));
    let spawn_count = effects
        .iter()
        .filter(|e| matches!(e, Effect::Spawn { .. }))
        .count();
    assert_eq!(spawn_count, 1);
}

#[test]
fn p1_each_handle_is_assigned_to_at_most_one_job() {
    let events = [
        requested(0, 0, 60),
        spawned(0, 100, 1),
        requested(1, 0, 60),
        spawned(1, 101, 2),
    ];
    let (state, _) = run(&events);
    assert_eq!(state.handle_to_job.len(), 2);
    assert_eq!(state.handle_to_job.get(&100), Some(&0));
    assert_eq!(state.handle_to_job.get(&101), Some(&1));
}

// ---------------------------------------------------------------------------
// P2: repeated Requested deliveries return the same lease and cause exactly
//     one Spawn effect.
// ---------------------------------------------------------------------------

#[test]
fn p2_repeated_requested_deliveries_cause_exactly_one_spawn_effect() {
    let (state, effects) = run(&[
        requested(42, 0, 60),
        requested(42, 1, 60),
        requested(42, 2, 60),
    ]);
    let spawn_count = effects
        .iter()
        .filter(|e| matches!(e, Effect::Spawn { .. }))
        .count();
    assert_eq!(spawn_count, 1);
    assert_eq!(state.leases.len(), 1);
    assert_eq!(state.leases.get(&42).unwrap().fence, 1);
}

// ---------------------------------------------------------------------------
// P3: a failed spawn leaves no live resource.
// ---------------------------------------------------------------------------

#[test]
fn p3_failed_spawn_marks_lease_draining_with_no_handle() {
    let (state, effects) = run(&[requested(11, 0, 60), spawn_failed(11, 1)]);
    let lease = state.leases.get(&11).expect("lease still tracked");
    assert_eq!(lease.state, LeaseState::Draining);
    assert!(lease.handle.is_none());
    assert!(effects.iter().any(|e| matches!(e, Effect::Forget { .. })));
}

#[test]
fn p3_destroyed_after_forget_retires_and_drops_the_lease() {
    let (state, _) = run(&[
        requested(11, 0, 60),
        spawn_failed(11, 1),
        destroyed(11, 0, 1),
    ]);
    assert!(!state.has_lease(11));
    assert!(state.retired.contains(&11));
    assert!(state.handle_to_job.is_empty());
}

// ---------------------------------------------------------------------------
// P4: sweep reaps Draining and expired leases; a failed destroy keeps the
//     lease and handle for retry.
// ---------------------------------------------------------------------------

#[test]
fn p4_draining_lease_is_reaped_by_destroyed() {
    let (state, _) = run(&[
        requested(0, 0, 60),
        spawned(0, 10, 1),
        marked_busy(0, 1),
        released(0, 1),
        destroyed(0, 10, 1),
    ]);
    assert!(!state.has_lease(0));
    assert!(state.retired.contains(&0));
    assert!(!state.handle_to_job.contains_key(&10));
}

#[test]
fn p4_failed_destroy_keeps_the_lease_and_handle_for_retry() {
    let (state, _) = run(&[
        requested(0, 0, 60),
        spawned(0, 10, 1),
        marked_busy(0, 1),
        released(0, 1),
        destroy_failed(0, 10, 1),
    ]);
    assert!(state.has_lease(0));
    assert_eq!(state.handle_to_job.get(&10), Some(&0));
    assert_eq!(state.leases.get(&0).unwrap().state, LeaseState::Draining);
    let (state, _) = apply(state, destroyed(0, 10, 1));
    assert!(!state.has_lease(0));
    assert!(state.retired.contains(&0));
}

#[test]
fn p4_expiry_drives_a_ready_lease_to_expired_and_destroy_forgets_it() {
    let (state, _) = run(&[requested(0, 0, 60), spawned(0, 10, 1), tick(60)]);
    assert_eq!(state.leases.get(&0).unwrap().state, LeaseState::Expired);
    let (state, _) = apply(state, destroyed(0, 10, 1));
    assert!(!state.has_lease(0));
    assert!(state.retired.contains(&0));
}

// ---------------------------------------------------------------------------
// P5: completed-before-queued delivery order is handled.
// ---------------------------------------------------------------------------

#[test]
fn p5_released_before_requested_retires_the_job() {
    let (state, effects) = run(&[released_no_lease(5, 0), requested(5, 0, 60)]);
    assert!(!state.has_lease(5));
    assert!(state.retired.contains(&5));
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::Reject {
            reason: RejectReason::AlreadyRetired,
            ..
        }
    )));
}

// ---------------------------------------------------------------------------
// P6: replay(log) == live state after any prefix, and after a simulated
//     crash at every append boundary.
// ---------------------------------------------------------------------------

#[test]
fn p6_replay_equals_live_state_after_every_prefix() {
    let events = [
        requested(0, 0, 60),
        spawned(0, 10, 1),
        marked_busy(0, 1),
        released(0, 1),
        destroyed(0, 10, 1),
        requested(1, 0, 60),
        spawned(1, 11, 2),
        tick(120),
    ];
    let mut live = State::default();
    for (i, event) in events.iter().enumerate() {
        let (s, _) = apply(live.clone(), event.clone());
        live = s;
        let prefix: Vec<Event> = events.iter().take(i + 1).cloned().collect();
        let replayed = fold::replay(prefix);
        assert_eq!(
            replayed,
            live,
            "replay diverged from live at prefix length {}",
            i + 1
        );
    }
}

#[test]
fn p6_simulated_crash_at_every_append_boundary_drops_nothing() {
    let events = [
        requested(0, 0, 60),
        spawned(0, 10, 1),
        released(0, 1),
        destroyed(0, 10, 1),
        requested(1, 0, 60),
        spawned(1, 11, 2),
    ];
    let mut live = State::default();
    let mut log = InMemoryLog::new();
    for (i, event) in events.iter().enumerate() {
        let (s, _) = apply(live.clone(), event.clone());
        live = s;
        log.append(event);
        let prefix: Vec<Event> = events.iter().take(i + 1).cloned().collect();
        let rebuilt_log = InMemoryLog::from_events(prefix);
        let replayed = fold::replay(rebuilt_log.iter().cloned());
        assert_eq!(replayed, live, "diverged at boundary {}", i + 1);
    }
}

// ---------------------------------------------------------------------------
// P7: stale fence is rejected.
// ---------------------------------------------------------------------------

#[test]
fn p7_stale_fence_on_a_later_event_is_rejected() {
    let (state, effects) = run(&[
        requested(0, 0, 60), // creates lease, fence = 1
        spawned(0, 10, 0),   // stale fence; rejected
    ]);
    let lease = state.leases.get(&0).expect("lease still Requested");
    assert_eq!(lease.state, LeaseState::Requested);
    assert!(lease.handle.is_none());
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::Reject {
            reason: RejectReason::StaleFence { .. },
            ..
        }
    )));
}

#[test]
fn p7_fresh_fence_on_a_duplicate_requested_is_idempotent() {
    let (state, effects) = run(&[requested(0, 0, 60), requested(0, 1, 60)]);
    assert_eq!(state.leases.len(), 1);
    assert_eq!(state.leases.get(&0).unwrap().fence, 1);
    assert!(!effects.iter().any(|e| matches!(e, Effect::Reject { .. })));
}

#[test]
fn p7_stale_requested_for_already_destroyed_job_is_rejected() {
    let (state, effects) = run(&[
        requested(0, 0, 60),
        spawned(0, 10, 1),
        released(0, 1),
        destroyed(0, 10, 1),
        requested(0, 0, 60),
    ]);
    assert!(!state.has_lease(0));
    assert!(effects.iter().any(|e| matches!(
        e,
        Effect::Reject {
            reason: RejectReason::AlreadyRetired,
            ..
        }
    )));
}
