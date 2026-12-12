//! `Renewed` / `Expired`: heartbeats move a lease's deadline, `Tick` then
//! expires on the renewed deadline, and the laws R1–R4 / E1–E2 (proved for
//! the extracted fold in `proofs/lean/Theorems.lean`) hold on the bounded
//! reachable space.
//!
//! Negative control: ONE checker, [`check_renewal_laws`], a function over a
//! candidate fold. The real [`apply`] must pass it; every mutant below calls
//! the real [`apply`] and alters one point of the renewal path, and must be
//! rejected by the same checker for the law it breaks.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions"
)]

use fleet_lease::{
    apply, check_renewal_laws, file_log::FileLog, fold, ApplyFn, Effect, Event, LeaseLog,
    LeaseState, RejectReason, RenewViolation, Spec, State, EVT_RENEWED, RENEW_MAX_DEPTH,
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

fn requested(job_id: u64, fence: u64, ttl_secs: u32) -> Event {
    Event::Requested {
        job_id,
        project: "acme/site".into(),
        spec: spec(ttl_secs),
        fence,
    }
}

fn renewed(job_id: u64, fence: u64, new_deadline_tick: u64) -> Event {
    Event::Renewed {
        job_id,
        fence,
        new_deadline_tick,
    }
}

fn run(events: &[Event]) -> (State, Vec<Effect>) {
    fold::replay_with_effects(events.to_vec())
}

/// Lease for job 7: fence 1, created at tick 100 with a 60-tick TTL
/// (deadline 160), spawned on handle 70.
fn live_lease() -> Vec<Event> {
    vec![
        Event::Tick { now: 100 },
        requested(7, 0, 60),
        Event::Spawned {
            job_id: 7,
            handle: 70,
            fence: 1,
        },
    ]
}

#[test]
fn heartbeat_renewal_moves_the_tick_expiry() {
    let mut events = live_lease();
    // Heartbeat at tick 150 renews for another TTL: deadline 210.
    events.push(Event::Tick { now: 150 });
    events.push(renewed(7, 1, 210));
    // The old deadline (160) passes: the lease stays live.
    events.push(Event::Tick { now: 170 });
    let (state, _) = run(&events);
    let lease = state.leases.get(&7).expect("lease");
    assert_eq!(lease.deadline_tick, 210);
    assert_eq!(lease.state, LeaseState::Ready);
    // Control: without the renewal the same Tick expires it.
    let mut control = live_lease();
    control.push(Event::Tick { now: 150 });
    control.push(Event::Tick { now: 170 });
    let (state, _) = run(&control);
    assert_eq!(
        state.leases.get(&7).expect("lease").state,
        LeaseState::Expired
    );
    // Heartbeats stop: the renewed deadline passes and Tick expires it.
    events.push(Event::Tick { now: 210 });
    let (state, _) = run(&events);
    assert_eq!(
        state.leases.get(&7).expect("lease").state,
        LeaseState::Expired
    );
    // A late heartbeat after expiry is rejected and changes nothing.
    let (before, _) = run(&events);
    events.push(renewed(7, 1, 400));
    let (after, effects) = run(&events);
    assert_eq!(after, before);
    assert_eq!(
        effects.last(),
        Some(&Effect::Reject {
            job_id: 7,
            reason: RejectReason::InvalidTransition {
                from: LeaseState::Expired,
                event: EVT_RENEWED,
            },
        })
    );
}

#[test]
fn renewal_never_shortens_and_is_idempotent() {
    let mut events = live_lease();
    events.push(renewed(7, 1, 300));
    let (once, _) = run(&events);
    events.push(renewed(7, 1, 300));
    let (twice, effects) = run(&events);
    assert_eq!(once, twice);
    assert_eq!(effects.len(), 1, "only the Spawn effect: {effects:?}");
    events.push(renewed(7, 1, 200));
    let (shorter, _) = run(&events);
    assert_eq!(shorter, once);
    assert_eq!(shorter.leases.get(&7).expect("lease").deadline_tick, 300);
}

#[test]
fn renewal_with_another_fence_is_rejected() {
    let base = live_lease();
    let (before, _) = run(&base);
    for fence in [0, 2] {
        let mut events = base.clone();
        events.push(renewed(7, fence, 300));
        let (after, effects) = run(&events);
        assert_eq!(after, before);
        assert_eq!(
            effects.last(),
            Some(&Effect::Reject {
                job_id: 7,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: 1,
                },
            })
        );
    }
}

#[test]
fn renewal_never_resurrects_a_released_or_destroyed_lease() {
    let mut events = live_lease();
    events.push(Event::Released {
        job_id: 7,
        fence: 1,
    });
    let (released, _) = run(&events);
    events.push(renewed(7, 1, 300));
    let (after, _) = run(&events);
    assert_eq!(after, released);
    assert_eq!(
        after.leases.get(&7).expect("lease").state,
        LeaseState::Draining
    );
    events.push(Event::Destroyed {
        job_id: 7,
        handle: 70,
        fence: 1,
    });
    let (destroyed, _) = run(&events);
    events.push(renewed(7, 1, 300));
    let (after, effects) = run(&events);
    assert_eq!(after, destroyed);
    assert!(!after.has_lease(7));
    assert_eq!(
        effects.last(),
        Some(&Effect::Reject {
            job_id: 7,
            reason: RejectReason::UnknownJob,
        })
    );
}

#[test]
fn explicit_expiry_is_fenced_and_terminal() {
    let mut events = live_lease();
    let (before, _) = run(&events);
    events.push(Event::Expired {
        job_id: 7,
        fence: 0,
    });
    let (stale, _) = run(&events);
    assert_eq!(stale, before);
    events.push(Event::Expired {
        job_id: 7,
        fence: 1,
    });
    let (expired, _) = run(&events);
    assert_eq!(
        expired.leases.get(&7).expect("lease").state,
        LeaseState::Expired
    );
    // Expired is terminal: a second expiry and a renewal change nothing.
    events.push(Event::Expired {
        job_id: 7,
        fence: 1,
    });
    events.push(renewed(7, 1, 300));
    let (after, _) = run(&events);
    assert_eq!(after, expired);
}

#[test]
fn renewal_and_expiry_survive_the_file_log() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("fleet-lease-renewal.log");
    let _ = std::fs::remove_file(&path);
    let mut events = live_lease();
    events.push(renewed(7, 1, 300));
    events.push(requested(8, 1, 60));
    events.push(Event::Expired {
        job_id: 8,
        fence: 2,
    });
    {
        let mut log = FileLog::open(&path).expect("open log");
        for event in &events {
            log.append(event);
        }
        log.sync();
    }
    let log = FileLog::open(&path).expect("reopen log");
    let read: Vec<Event> = log.read_from(0).into_iter().map(|(e, _)| e).collect();
    assert_eq!(read, events);
    let replayed = fold::replay(read);
    assert_eq!(replayed.leases.get(&7).expect("lease").deadline_tick, 300);
    assert_eq!(
        replayed.leases.get(&8).expect("lease").state,
        LeaseState::Expired
    );
    assert_eq!(replayed, run(&events).0);
    let _ = std::fs::remove_file(&path);
}

// ----- Mutants: the real fold with one point of the renewal path changed ----

fn live_matching(state: &State, job_id: u64, fence: u64) -> bool {
    state
        .leases
        .get(&job_id)
        .is_some_and(|l| l.fence == fence && !l.state.is_terminal_for_handle())
}

/// MR1: renew shortens. A renewal with the live fence sets the deadline to
/// the event's value even when that is earlier.
fn mr1_renew_shortens(state: State, event: Event) -> (State, Vec<Effect>) {
    let target = match event {
        Event::Renewed {
            job_id,
            fence,
            new_deadline_tick,
        } if live_matching(&state, job_id, fence) => Some((job_id, new_deadline_tick)),
        _ => None,
    };
    let (mut next, effects) = apply(state, event);
    if let Some((job_id, deadline)) = target {
        if let Some(lease) = next.leases.get_mut(&job_id) {
            lease.deadline_tick = deadline;
        }
    }
    (next, effects)
}

/// MR2: renew ignores the fence. The event's fence is replaced by the live
/// lease's before the real fold runs.
fn mr2_renew_ignores_fence(state: State, event: Event) -> (State, Vec<Effect>) {
    let event = match event {
        Event::Renewed {
            job_id,
            fence,
            new_deadline_tick,
        } => Event::Renewed {
            job_id,
            fence: state.leases.get(&job_id).map_or(fence, |l| l.fence),
            new_deadline_tick,
        },
        other => other,
    };
    apply(state, event)
}

/// MR3: renew resurrects a released lease. A renewal with the lease's fence
/// on a `Draining` (released) or `Expired` lease puts it back to `Ready`
/// with the new deadline.
fn mr3_renew_resurrects_released(state: State, event: Event) -> (State, Vec<Effect>) {
    let target = match event {
        Event::Renewed {
            job_id,
            fence,
            new_deadline_tick,
        } if state
            .leases
            .get(&job_id)
            .is_some_and(|l| l.fence == fence && l.state.is_terminal_for_handle()) =>
        {
            Some((job_id, new_deadline_tick))
        }
        _ => None,
    };
    let (mut next, effects) = apply(state, event);
    if let Some((job_id, deadline)) = target {
        if let Some(lease) = next.leases.get_mut(&job_id) {
            lease.state = LeaseState::Ready;
            lease.deadline_tick = deadline;
        }
    }
    (next, effects)
}

/// MR4: renew on an equal fence double-applies. A renewal with the live
/// fence that the real fold treats as already applied (deadline at or
/// above the event's) extends the deadline again by the lease's TTL.
fn mr4_equal_fence_double_applies(state: State, event: Event) -> (State, Vec<Effect>) {
    let target = match event {
        Event::Renewed {
            job_id,
            fence,
            new_deadline_tick,
        } if live_matching(&state, job_id, fence)
            && state
                .leases
                .get(&job_id)
                .is_some_and(|l| new_deadline_tick <= l.deadline_tick) =>
        {
            Some(job_id)
        }
        _ => None,
    };
    let (mut next, effects) = apply(state, event);
    if let Some(job_id) = target {
        if let Some(lease) = next.leases.get_mut(&job_id) {
            lease.deadline_tick = lease
                .deadline_tick
                .saturating_add(u64::from(lease.spec.ttl_secs));
        }
    }
    (next, effects)
}

/// MR5: explicit expiry ignores the fence (same shape as MR2, for `Expired`).
fn mr5_expire_ignores_fence(state: State, event: Event) -> (State, Vec<Effect>) {
    let event = match event {
        Event::Expired { job_id, fence } => Event::Expired {
            job_id,
            fence: state.leases.get(&job_id).map_or(fence, |l| l.fence),
        },
        other => other,
    };
    apply(state, event)
}

fn law(v: &RenewViolation) -> &'static str {
    match v {
        RenewViolation::R1Shortened { .. } => "R1",
        RenewViolation::R1NotExact { .. } => "R1 (exact)",
        RenewViolation::R2FenceIgnored { .. } => "R2",
        RenewViolation::R3TerminalRenewed { .. } => "R3",
        RenewViolation::R4NotIdempotent { .. } => "R4",
        RenewViolation::E1ExpireNoopChanged { .. } => "E1",
        RenewViolation::E2ExpireNotExact { .. } => "E2",
        RenewViolation::P1(_) => "P1",
    }
}

fn laws(violations: &[RenewViolation]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for v in violations {
        let l = law(v);
        if !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

#[test]
fn real_fold_satisfies_the_renewal_laws() {
    let (states, violations) = check_renewal_laws(apply as ApplyFn, RENEW_MAX_DEPTH);
    assert!(states > 1_000, "checker explored only {states} states");
    assert!(
        violations.is_empty(),
        "real apply broke {:?} over {states} states: {:?}",
        laws(&violations),
        violations.first()
    );
}

#[test]
fn renewal_mutants_are_rejected_by_the_same_checker() {
    let (real_states, real) = check_renewal_laws(apply as ApplyFn, RENEW_MAX_DEPTH);
    assert!(real.is_empty(), "real apply must pass: {:?}", laws(&real));
    let mutants: [(&str, ApplyFn, &str); 5] = [
        ("MR1 renew shortens", mr1_renew_shortens, "R1"),
        ("MR2 renew ignores fence", mr2_renew_ignores_fence, "R2"),
        (
            "MR3 renew resurrects released lease",
            mr3_renew_resurrects_released,
            "R3",
        ),
        (
            "MR4 equal-fence renew double-applies",
            mr4_equal_fence_double_applies,
            "R4",
        ),
        ("MR5 expire ignores fence", mr5_expire_ignores_fence, "E1"),
    ];
    eprintln!("\n| mutant | rejected | laws broken | states |");
    eprintln!("|---|---|---|---|");
    eprintln!("| real apply | no (Ok) | - | {real_states} |");
    let mut survivors = Vec::new();
    for (name, mutant, expected) in mutants {
        let (states, violations) = check_renewal_laws(mutant, RENEW_MAX_DEPTH);
        let broken = laws(&violations);
        eprintln!(
            "| {name} | {} | {} | {states} |",
            if broken.is_empty() { "NO" } else { "yes" },
            broken.join(", ")
        );
        if !broken.contains(&expected) {
            survivors.push((name, expected, broken));
        }
    }
    assert!(
        survivors.is_empty(),
        "mutants not rejected for their law: {survivors:?}"
    );
}
