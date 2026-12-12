//! Mutant table for `fleet-lease`.
//!
//! Each mutant is a `fn(State, Event) -> (State, Vec<Effect>)` that wraps
//! the real [`fleet_lease::fold::apply`] and removes or alters exactly one
//! mechanism. The model check runs every event sequence up to length 6
//! over 2 jobs and 2 handles through each mutant and through the real
//! fold, then:
//!
//! - runs [`fleet_lease::fold::check_invariants_with_bound`] on the
//!   mutant's state to catch P1, P3, P4;
//! - compares the mutant's state to the real fold's state on the same
//!   prefix to catch P6 (replay == live) and P7 (stale fence never
//!   changes state).
//!
//! A mutant is *caught* if the model check reports at least one
//! `Violation`. The property that fires is recorded in the mutant table.
//!
//! The mutants are plain `fn` pointers, never hand-written stand-ins for
//! the real fold: each one calls the real [`apply`] first and only
//! deviates after that, so a missing mechanism in the real fold is the
//! only thing the property checkers can find.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions"
)]

use fleet_lease::{
    apply,
    fold::{check_invariants_with_bound, model_check_with, ApplyFn, Violation},
    Effect, Event, Lease, LeaseState, Spec, State,
};

const MAX_LEASES_BOUND: usize = 2;

// ----- Mutants ------------------------------------------------------------
//
// Each mutant has the signature `fn(State, Event) -> (State, Vec<Effect>)`.
// They call the real `apply` first, then deviate. This is the only way a
// missing-mechanism check can fail: if the real fold already implements
// the mechanism, the mutant's deviation is the only thing the property
// checkers can observe.

/// M1: a duplicate `Requested` allocates a second lease for the SAME
/// logical job under an alternate allocation key (`job_id + 1000`).
/// `check_p1` catches duplicate logical job IDs independently of the
/// model count bound and reference-state comparison.
fn m1_duplicate_request_allocates(state: State, event: Event) -> (State, Vec<Effect>) {
    let duplicate = matches!(&event, Event::Requested { job_id, .. } if state.has_lease(*job_id));
    let (mut state, mut effects) = apply(state, event.clone());
    if !duplicate {
        return (state, effects);
    }
    if let Event::Requested {
        job_id,
        project,
        spec,
        ..
    } = event
    {
        // Remove duplicate suppression; keep the logical job ID while
        // representing the second allocation with another map key.
        let phantom_id = job_id.wrapping_add(1000);
        let new_fence = state.next_fence.saturating_add(1);
        state.next_fence = new_fence;
        let deadline_tick = state.now.saturating_add(u64::from(spec.ttl_secs));
        let phantom = Lease {
            job_id,
            project,
            spec: spec.clone(),
            state: LeaseState::Requested,
            fence: new_fence,
            deadline_tick,
            handle: None,
        };
        state.leases.insert(phantom_id, phantom);
        effects.push(Effect::Spawn {
            job_id,
            spec,
            fence: new_fence,
        });
    }
    (state, effects)
}

/// M2: `SpawnFailed` leaves the handle set. The real fold clears
/// `lease.handle` on `SpawnFailed`. The mutant re-sets it to a sentinel
/// without registering the handle in `handle_to_job`. This is caught
/// by P3 (handle held without a corresponding `handle_to_job` entry).
fn m2_spawn_failed_leaves_handle(state: State, event: Event) -> (State, Vec<Effect>) {
    let (mut state, effects) = apply(state, event.clone());
    if let Event::SpawnFailed { job_id, .. } = event {
        if let Some(lease) = state.leases.get_mut(&job_id) {
            // Re-set a phantom handle. The real fold deliberately left
            // this None.
            lease.handle = Some(u64::MAX);
            // Do NOT insert into handle_to_job. P3 catches this.
        }
    }
    (state, effects)
}

/// M3: `DestroyFailed` removes the lease. The real fold retains both
/// the lease and the handle for retry. The mutant drops the lease but
/// leaves `handle_to_job` pointing at the now-missing lease. P4
/// (handle_to_job ↔ leases consistency) catches this.
fn m3_destroy_failed_removes_lease(state: State, event: Event) -> (State, Vec<Effect>) {
    let (mut state, effects) = apply(state, event.clone());
    if let Event::DestroyFailed { job_id, .. } = event {
        // Drop the lease (the wrong thing to do). Leave handle_to_job
        // alone so the inconsistency is observable.
        state.leases.remove(&job_id);
    }
    (state, effects)
}

/// M4: fence check removed. The real fold rejects every event whose
/// `fence` does not match the lease's `fence`. The mutant patches the
/// event's `fence` to a value the real fold would accept, so the real
/// fold's fence check is bypassed. The state diverges from the real
/// fold on the same prefix. Caught by the state-divergence check
/// (P6/P7).
fn m4_fence_check_removed(state: State, event: Event) -> (State, Vec<Effect>) {
    let patched = match event {
        Event::Requested {
            job_id,
            project,
            spec,
            fence: _,
        } => Event::Requested {
            job_id,
            project,
            spec,
            fence: state.next_fence,
        },
        Event::Spawned {
            job_id,
            handle,
            fence: _,
        } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::Spawned {
                job_id,
                handle,
                fence,
            }
        }
        Event::SpawnFailed { job_id, fence: _ } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::SpawnFailed { job_id, fence }
        }
        Event::MarkedBusy { job_id, fence: _ } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::MarkedBusy { job_id, fence }
        }
        Event::Released { job_id, fence: _ } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::Released { job_id, fence }
        }
        Event::Destroyed {
            job_id,
            handle,
            fence: _,
        } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::Destroyed {
                job_id,
                handle,
                fence,
            }
        }
        Event::DestroyFailed {
            job_id,
            handle,
            fence: _,
        } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::DestroyFailed {
                job_id,
                handle,
                fence,
            }
        }
        Event::ReleasedNoLease { job_id, fence: _ } => Event::ReleasedNoLease { job_id, fence: 0 },
        Event::Renewed {
            job_id,
            fence: _,
            new_deadline_tick,
        } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::Renewed {
                job_id,
                fence,
                new_deadline_tick,
            }
        }
        Event::Expired { job_id, fence: _ } => {
            let fence = state
                .leases
                .get(&job_id)
                .map(|l| l.fence)
                .unwrap_or(state.next_fence);
            Event::Expired { job_id, fence }
        }
        Event::Tick { now } => Event::Tick { now },
    };
    apply(state, patched)
}

/// M5: `ReleasedNoLease` is ignored. The real fold inserts the job id
/// into `retired`. The mutant drops the event. Caught by state
/// divergence: the real fold's `retired` differs from the mutant's
/// empty `retired`.
fn m5_released_no_lease_ignored(state: State, event: Event) -> (State, Vec<Effect>) {
    if matches!(event, Event::ReleasedNoLease { .. }) {
        return (state, Vec::new());
    }
    apply(state, event)
}

/// M6: `MarkedBusy` is silently dropped. The real fold advances the
/// lease from `Ready` to `Busy`. The mutant keeps the lease in
/// `Ready`. Caught by state divergence on any prefix that includes
/// `MarkedBusy` followed by a state-dependent event.
fn m6_marked_busy_dropped(state: State, event: Event) -> (State, Vec<Effect>) {
    if matches!(event, Event::MarkedBusy { .. }) {
        return (state, Vec::new());
    }
    apply(state, event)
}

/// M7: `Expired` never reaps. The real fold drives past-deadline
/// leases from `Ready`/`Busy` to `Expired` on `Tick`. The mutant
/// reverts any `Expired` lease back to `Ready` after the real fold
/// runs. Caught by state divergence.
fn m7_expired_never_reaps(state: State, event: Event) -> (State, Vec<Effect>) {
    let (mut state, effects) = apply(state, event);
    for lease in state.leases.values_mut() {
        if lease.state == LeaseState::Expired {
            lease.state = LeaseState::Ready;
        }
    }
    (state, effects)
}

// ----- Mutant table -------------------------------------------------------

/// One row of the mutant table. `property` names the [`Violation`]
/// variant that first fired; if the mutant is not caught, `property`
/// is `"none"` and `caught` is `false`.
struct MutantResult {
    name: &'static str,
    property: String,
    all_properties: String,
    caught: bool,
    total_visited: usize,
}

fn run_mutant(name: &'static str, mutant: ApplyFn) -> MutantResult {
    let (total_visited, violations) = model_check_with(mutant, MAX_LEASES_BOUND);
    let caught = !violations.is_empty();
    let property = if caught {
        first_property(&violations[0])
    } else {
        "none".to_string()
    };
    let all_properties = all_properties(&violations);
    MutantResult {
        name,
        property,
        all_properties,
        caught,
        total_visited,
    }
}

fn first_property(v: &Violation) -> String {
    match v {
        Violation::P1HandleSharedBetweenJobs { .. } => "P1".into(),
        Violation::P1TooManyLeases { .. } => "P1 (bound)".into(),
        Violation::P1LeaseDuplicatedJob { .. } => "P1".into(),
        Violation::P3HandleHeldWithoutSpawned { .. } => "P3".into(),
        Violation::P4LeaseOrHandleMissing { .. } => "P4".into(),
        Violation::P4DestroyFailedDroppedLease { .. }
        | Violation::P4DestroyFailedDroppedHandle { .. }
        | Violation::P4DestroyFailedMutatedOnReject { .. } => "P4 (relational)".into(),
        Violation::StateDivergence { .. } => "P6/P7".into(),
    }
}

/// Every checker that fired across the model-check run, in first-fire
/// order, deduplicated. Used to report the full attribution (a mutant is
/// often caught by more than one checker).
fn all_properties(violations: &[Violation]) -> String {
    let mut seen: Vec<String> = Vec::new();
    for v in violations {
        let p = first_property(v);
        if !seen.contains(&p) {
            seen.push(p);
        }
    }
    seen.join(", ")
}

fn assert_real_apply_passes() {
    let (total_visited, violations) = model_check_with(apply as ApplyFn, MAX_LEASES_BOUND);
    assert!(
        violations.is_empty(),
        "the real apply should satisfy every checker, got {violations:?} after {total_visited} states"
    );
}

#[test]
fn real_apply_passes_every_checker() {
    assert_real_apply_passes();
}

#[test]
fn mutant_table_every_mutant_is_caught() {
    assert_real_apply_passes();
    let mutants: Vec<(&'static str, ApplyFn)> = vec![
        ("M1", m1_duplicate_request_allocates as ApplyFn),
        ("M2", m2_spawn_failed_leaves_handle as ApplyFn),
        ("M3", m3_destroy_failed_removes_lease as ApplyFn),
        ("M4", m4_fence_check_removed as ApplyFn),
        ("M5", m5_released_no_lease_ignored as ApplyFn),
        ("M6", m6_marked_busy_dropped as ApplyFn),
        ("M7", m7_expired_never_reaps as ApplyFn),
    ];
    let mut results: Vec<MutantResult> = Vec::new();
    for (name, mutant) in mutants {
        results.push(run_mutant(name, mutant));
    }
    // Emit the table for the test log.
    eprintln!();
    eprintln!("| Mutant | Caught | First checker | All checkers | States explored |");
    eprintln!("|--------|--------|---------------|--------------|-----------------|");
    for r in &results {
        eprintln!(
            "| {}     | {:5}  | {:13} | {:12} | {:>15} |",
            r.name,
            if r.caught { "yes" } else { "NO" },
            r.property,
            r.all_properties,
            r.total_visited
        );
    }
    eprintln!();
    let uncaught: Vec<&str> = results
        .iter()
        .filter(|r| !r.caught)
        .map(|r| r.name)
        .collect();
    assert!(
        uncaught.is_empty(),
        "the following mutants SURVIVED the property checkers: {uncaught:?}. \
         Add a missing property or strengthen check_invariants; this is a real finding."
    );
    // Task-required attribution: M1 and M3 must be caught by structural
    // checkers, not only by reference comparison (state divergence).
    let m1 = results.iter().find(|r| r.name == "M1");
    let m3 = results.iter().find(|r| r.name == "M3");
    assert!(
        m1.is_some_and(|r| r.all_properties.contains("P1")),
        "M1 must be caught by a P1 structural checker, got: {:?}",
        m1.map(|r| &r.all_properties)
    );
    assert!(
        m3.is_some_and(|r| r.all_properties.contains("P4")),
        "M3 must be caught by a P4 structural checker, got: {:?}",
        m3.map(|r| &r.all_properties)
    );
}

/// Sanity: the bound on leases is reachable. The P1 auxiliary check
/// would otherwise be vacuous. This test uses a hand-built state to
/// prove the checker fires when more than `max_leases` leases are
/// present.
#[test]
fn p1_auxiliary_bound_is_actually_checked() {
    let mut state = State::default();
    let mut next_fence = 1u64;
    for job_id in 0..3u64 {
        let lease = Lease {
            job_id,
            project: "x".into(),
            spec: Spec {
                lane: 0,
                cpu: 1,
                mem_gb: 1,
                disk_gb: 1,
                ttl_secs: 60,
            },
            state: LeaseState::Requested,
            fence: next_fence,
            deadline_tick: 0,
            handle: None,
        };
        next_fence = next_fence.saturating_add(1);
        state.leases.insert(job_id, lease);
    }
    state.next_fence = next_fence;
    let result = check_invariants_with_bound(&state, 2);
    assert!(
        matches!(result, Err(Violation::P1TooManyLeases { .. })),
        "expected P1TooManyLeases, got {result:?}"
    );
}
