//! The bounded model check and the structural [`Violation`] reporter.
//!
//! The pure fold in [`crate::fold`] does not need any of this code; the
//! model check checks the real fold empirically. The Lean extraction
//! gate and Rust tests are separate; symbolic coverage is documented in
//! `proofs/README.md`.
//!
//! Why is this in its own module?
//!
//! The functions in this file use Rust constructs Aeneas cannot extract
//! today: function-pointer types (`fn(State, Event) -> (State,
//! Vec<Effect>)`), labelled `break` to an outer `while let`, and arrow
//! types from the `Vec<Violation>` walker. Splitting them out keeps the
//! extraction target (`fold.rs`) free of those constructs while leaving
//! the `cargo test` surface unchanged. See `proofs/README.md` for the
//! full "what blocks extraction" table.
//!
//! Tests in `tests/hardening.rs` and `tests/model_check.rs` still
//! import [`model_check_with`], [`check_invariants`], and [`Violation`]
//! from `fleet_lease::fold`; `lib.rs` re-exports them for backwards
//! compatibility.

use crate::fold::apply;
use crate::model::{Effect, Event, HandleId, JobId, Lease, LeaseState, Spec, State};

/// Job ids explored by the bounded model check.
pub const MODEL_JOB_IDS: &[u64] = &[0, 1];
/// Handle ids explored by the bounded model check.
pub const MODEL_HANDLE_IDS: &[u64] = &[0, 1];
/// TTL carried by every event the model check generates.
pub const MODEL_TTL_SECS: u32 = 50;
/// Tick increment used by the model check.
pub const MODEL_TICK_STEP: u64 = 50;
/// Maximum tick value used by the model check.
pub const MODEL_MAX_NOW: u64 = 200;
/// Maximum event-sequence length the model check explores.
pub const MODEL_MAX_DEPTH: usize = 6;

/// A function with the same signature as [`apply`]. Used by the model check
/// to run a candidate fold (the real one or a mutant) over every reachable
/// event sequence.
pub type ApplyFn = fn(State, Event) -> (State, Vec<Effect>);

/// A property violation observed by [`check_invariants`] or by the model
/// check's state-comparison path. Each variant names the property that
/// fired so the mutant table can attribute a catch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// P1: two live leases both reference the same handle.
    P1HandleSharedBetweenJobs { handle: u64, jobs: Vec<u64> },
    /// P1 (auxiliary): more live leases than the model check should ever
    /// produce. Catches mutants that allocate phantom leases (M1).
    P1TooManyLeases { observed: usize, bound: usize },
    /// P3: a lease holds a handle that is not recorded in
    /// `state.handle_to_job`. Catches mutants that set the handle without
    /// also registering it (M2).
    P3HandleHeldWithoutSpawned { job_id: u64, handle: u64 },
    /// P4: `state.handle_to_job` references a job id that no longer has a
    /// lease, or whose lease does not own that handle. Catches mutants
    /// that drop the lease on `DestroyFailed` (M3).
    P4LeaseOrHandleMissing { job_id: u64, handle: u64 },
    /// P6 / P7: the state produced by the candidate fold diverges from the
    /// state produced by the real fold on the same event prefix. Catches
    /// mutants that drop events, bypass the fence check, or revert
    /// transitions (M4, M5, M6, M7, and any other mechanism removal).
    StateDivergence { prefix_len: usize },
    /// P1 (job): two live lease values carry the same logical job ID,
    /// even if a mutant stores them under different allocation keys.
    P1LeaseDuplicatedJob { job_id: u64 },
    /// P4 (relational): [`Event::DestroyFailed`] was applicable (the lease
    /// existed with a matching fence) but the next state no longer holds
    /// the lease, or the lease lost its handle. A failed destroy must keep
    /// both so the sweep can retry.
    P4DestroyFailedDroppedLease { job_id: u64 },
    /// P4 (relational): [`Event::DestroyFailed`] kept the lease but the
    /// handle mapping was dropped.
    P4DestroyFailedDroppedHandle { job_id: u64, handle: u64 },
    /// P4 (relational): [`Event::DestroyFailed`] was not applicable
    /// (unknown job or stale fence) yet the state changed anyway. A
    /// rejected event must leave the state untouched.
    P4DestroyFailedMutatedOnReject { job_id: u64 },
}

/// Independent structural checker for **P1**: at most one live lease per
/// job id and per handle.
///
/// This is deliberately standalone (it does not call
/// [`check_invariants_with_bound`]) so hosts can run exactly this property
/// — and only this property — on a live state, and so the mutant table can
/// attribute a catch to P1 without involving the count bound or the
/// reference-comparison (state-divergence) path.
///
/// Logical job IDs are checked in lease values, not just map keys: a
/// duplicate-allocation mutant may store a second lease under another key.
pub fn check_p1(state: &State) -> Result<(), Violation> {
    // Check logical IDs in values: uniqueness of map keys alone cannot
    // exclude a second allocation for the same logical job.
    let mut job_ids: Vec<JobId> = Vec::new();
    for lease in state.leases.values() {
        let job_id = lease.job_id;
        if job_ids.contains(&job_id) {
            return Err(Violation::P1LeaseDuplicatedJob { job_id });
        }
        job_ids.push(job_id);
    }
    // At most one live lease per handle, checked on the leases themselves
    // (not on `handle_to_job`, which a mutant could leave stale).
    let mut handle_owners: Vec<(HandleId, JobId)> = Vec::new();
    for &(job_id, ref lease) in &state.leases {
        if let Some(handle) = lease.handle {
            for (h, j) in &handle_owners {
                if *h == handle && *j != job_id {
                    return Err(Violation::P1HandleSharedBetweenJobs {
                        handle,
                        jobs: vec![*j, job_id],
                    });
                }
            }
            handle_owners.push((handle, job_id));
        }
    }
    Ok(())
}

/// Independent relational checker for **P4**: a failed destroy keeps the
/// handle and the lease.
///
/// Unlike the state-level checkers, `check_p4` sees the transition
/// `(prev, event, next)`, so it can state the property exactly:
///
/// - If `event` is [`Event::DestroyFailed`] and it was *applicable* in
///   `prev` (the lease exists and the fence matches), then `next` must
///   still hold the lease, with the same handle, and `handle_to_job` must
///   still map the handle to the job.
/// - If `event` is [`Event::DestroyFailed`] and it was *not* applicable
///   (unknown job or stale fence), the fold must have rejected it:
///   `next` must equal `prev`.
/// - For every other event the property is vacuous and `Ok(())` is
///   returned.
pub fn check_p4(prev: &State, event: &Event, next: &State) -> Result<(), Violation> {
    let Event::DestroyFailed {
        job_id,
        handle,
        fence,
    } = event
    else {
        return Ok(());
    };
    match prev.leases.get(job_id) {
        Some(lease) if lease.fence == *fence => {
            match next.leases.get(job_id) {
                Some(next_lease) if next_lease == lease => {}
                _ => {
                    return Err(Violation::P4DestroyFailedDroppedLease { job_id: *job_id });
                }
            }
            if let Some(h) = lease.handle {
                if next.handle_to_job.get(&h) != Some(job_id) {
                    return Err(Violation::P4DestroyFailedDroppedHandle {
                        job_id: *job_id,
                        handle: h,
                    });
                }
            }
            if prev.handle_to_job.get(handle) == Some(job_id)
                && next.handle_to_job.get(handle) != Some(job_id)
            {
                return Err(Violation::P4DestroyFailedDroppedHandle {
                    job_id: *job_id,
                    handle: *handle,
                });
            }
            Ok(())
        }
        _ => {
            if next != prev {
                return Err(Violation::P4DestroyFailedMutatedOnReject { job_id: *job_id });
            }
            Ok(())
        }
    }
}

/// Check the structural invariants P1, P3, and P4 on a single [`State`].
/// P6/P7 are checked by the model check via [`crate::fold::apply`] state
/// comparison; they cannot be expressed as a pure state predicate
/// because the state alone does not record the event trace that
/// produced it.
pub fn check_invariants(state: &State) -> Result<(), Violation> {
    check_invariants_with_bound(state, usize::MAX)
}

/// Like [`check_invariants`] but also enforces an upper bound on the
/// number of live leases. The model check passes `2` (its job count) so
/// mutants that allocate phantom leases (M1) are caught by the P1
/// auxiliary check.
pub fn check_invariants_with_bound(state: &State, max_leases: usize) -> Result<(), Violation> {
    // P1 (count): at most `max_leases` live leases.
    if state.leases.len() > max_leases {
        return Err(Violation::P1TooManyLeases {
            observed: state.leases.len(),
            bound: max_leases,
        });
    }
    // P1 (handle): each handle maps to at most one job id.
    let mut seen: Vec<(HandleId, JobId)> = Vec::new();
    for &(handle, job_id) in &state.handle_to_job {
        for (h, j) in &seen {
            if *h == handle && *j != job_id {
                return Err(Violation::P1HandleSharedBetweenJobs {
                    handle,
                    jobs: vec![*j, job_id],
                });
            }
        }
        seen.push((handle, job_id));
    }
    // P3: every lease's handle, if Some, must be in handle_to_job.
    for &(job_id, ref lease) in &state.leases {
        if let Some(handle) = lease.handle {
            if state.handle_to_job.get(&handle) != Some(&job_id) {
                return Err(Violation::P3HandleHeldWithoutSpawned { job_id, handle });
            }
        }
    }
    // P4: every (handle, job) in handle_to_job must point at a live
    // lease that owns that handle. Catches M3 (drop on DestroyFailed).
    for &(handle, job_id) in &state.handle_to_job {
        match state.leases.get(&job_id) {
            Some(lease) if lease.handle == Some(handle) => {}
            _ => {
                return Err(Violation::P4LeaseOrHandleMissing { job_id, handle });
            }
        }
    }
    Ok(())
}

/// Bounded model check. Walks every event sequence up to length
/// [`MODEL_MAX_DEPTH`] over [`MODEL_JOB_IDS`] and [`MODEL_HANDLE_IDS`]
/// and at every reachable state runs [`check_invariants_with_bound`]
/// (P1/P3/P4) and compares the candidate state to the real fold's
/// state on the same prefix (P6/P7). Returns the number of
/// (state, prefix) pairs visited together with every violation.
pub fn model_check_with(apply_fn: ApplyFn, max_leases: usize) -> (usize, Vec<Violation>) {
    // We track only the candidate state to avoid visiting the same
    // (candidate_state, prefix) pair twice. The dual-state BFS keeps
    // the real state alongside for state-divergence comparison.
    let mut visited: Vec<State> = Vec::new();
    let mut frontier: Vec<(State, State, Vec<Event>)> =
        vec![(State::default(), State::default(), Vec::new())];
    let mut total_visited = 0usize;
    let mut violations: Vec<Violation> = Vec::new();

    while let Some((candidate_state, real_state, prefix)) = frontier.pop() {
        total_visited = total_visited.saturating_add(1);

        // P1 standalone: per-job / per-handle uniqueness on the
        // candidate state, independent of the count bound below.
        if let Err(violation) = check_p1(&candidate_state) {
            violations.push(violation);
        }
        if let Err(violation) = check_invariants_with_bound(&candidate_state, max_leases) {
            violations.push(violation);
        }

        let real_state_from_prefix = rebuild_real_state(&prefix);
        if candidate_state != real_state_from_prefix {
            violations.push(Violation::StateDivergence {
                prefix_len: prefix.len(),
            });
        }

        if !visited.contains(&candidate_state) {
            visited.push(candidate_state.clone());
        }

        if prefix.len() >= MODEL_MAX_DEPTH {
            continue;
        }

        for event in next_events_for_model_check(&real_state) {
            let (next_candidate, _) = apply_fn(real_state.clone(), event.clone());
            let (next_real, _) = apply(real_state.clone(), event.clone());
            // P4 relational: the candidate's transition out of the real
            // state must keep lease and handle across a failed destroy.
            // Checked per transition (not per visit) so the violation is
            // attributed to the transition that caused it.
            if let Err(violation) = check_p4(&real_state, &event, &next_candidate) {
                violations.push(violation);
            }
            let mut next_prefix = prefix.clone();
            next_prefix.push(event);
            frontier.push((next_candidate, next_real, next_prefix));
        }
    }
    (total_visited, violations)
}

fn rebuild_real_state(prefix: &[Event]) -> State {
    let mut state = State::default();
    for event in prefix {
        let (next, _) = apply(state, event.clone());
        state = next;
    }
    state
}

/// Generate every "interesting" next event for the given state in the
/// bounded model check. The alphabet is fixed: two job ids, two handle
/// ids, fences derived from the lease or `next_fence`, and a tick that
/// advances in [`MODEL_TICK_STEP`] increments up to [`MODEL_MAX_NOW`].
pub fn next_events_for_model_check(state: &State) -> Vec<Event> {
    let mut out = Vec::new();
    for &job_id in MODEL_JOB_IDS {
        if let Some(lease) = state.leases.get(&job_id) {
            out.extend(events_for_live_job(job_id, lease));
        } else if state.retired.contains(&job_id) {
            out.push(Event::Requested {
                job_id,
                project: "acme/site".into(),
                spec: model_spec(),
                fence: 0,
            });
        } else {
            out.push(Event::Requested {
                job_id,
                project: "acme/site".into(),
                spec: model_spec(),
                fence: state.next_fence,
            });
            out.push(Event::ReleasedNoLease { job_id, fence: 0 });
        }
    }
    let next_now = state.now.saturating_add(MODEL_TICK_STEP);
    if next_now <= MODEL_MAX_NOW {
        out.push(Event::Tick { now: next_now });
    }
    out
}

fn model_spec() -> Spec {
    Spec {
        lane: 1,
        cpu: 4,
        mem_gb: 8,
        disk_gb: 20,
        ttl_secs: MODEL_TTL_SECS,
    }
}

fn events_for_live_job(job_id: JobId, lease: &Lease) -> Vec<Event> {
    let mut out = Vec::new();
    let f = lease.fence;
    let stale_f = f.saturating_sub(1);
    // A duplicate Requested for a live lease: the real fold is
    // idempotent on equal fence and rejects on stale fence. The model
    // check exercises both to catch mutants that allocate phantom
    // leases (M1) or that accept stale fences (M4).
    out.push(Event::Requested {
        job_id,
        project: "acme/site".into(),
        spec: model_spec(),
        fence: f,
    });
    out.push(Event::Requested {
        job_id,
        project: "acme/site".into(),
        spec: model_spec(),
        fence: stale_f,
    });
    match lease.state {
        LeaseState::Requested => {
            for &handle in MODEL_HANDLE_IDS {
                out.push(Event::Spawned {
                    job_id,
                    handle,
                    fence: f,
                });
                out.push(Event::Spawned {
                    job_id,
                    handle,
                    fence: stale_f,
                });
            }
            out.push(Event::SpawnFailed { job_id, fence: f });
            out.push(Event::SpawnFailed {
                job_id,
                fence: stale_f,
            });
            out.push(Event::Released { job_id, fence: f });
        }
        LeaseState::Ready => {
            out.push(Event::MarkedBusy { job_id, fence: f });
            out.push(Event::MarkedBusy {
                job_id,
                fence: stale_f,
            });
            out.push(Event::Released { job_id, fence: f });
            out.push(Event::Released {
                job_id,
                fence: stale_f,
            });
            let stored_handle = lease.handle.unwrap_or(0);
            out.push(Event::Destroyed {
                job_id,
                handle: stored_handle,
                fence: f,
            });
            out.push(Event::DestroyFailed {
                job_id,
                handle: stored_handle,
                fence: f,
            });
        }
        LeaseState::Busy => {
            out.push(Event::Released { job_id, fence: f });
            out.push(Event::Released {
                job_id,
                fence: stale_f,
            });
            out.push(Event::MarkedBusy {
                job_id,
                fence: stale_f,
            });
            let stored_handle = lease.handle.unwrap_or(0);
            out.push(Event::Destroyed {
                job_id,
                handle: stored_handle,
                fence: f,
            });
        }
        LeaseState::Draining | LeaseState::Expired => {
            let stored_handle = lease.handle.unwrap_or(0);
            out.push(Event::Destroyed {
                job_id,
                handle: stored_handle,
                fence: f,
            });
            out.push(Event::Destroyed {
                job_id,
                handle: stored_handle,
                fence: stale_f,
            });
            out.push(Event::DestroyFailed {
                job_id,
                handle: stored_handle,
                fence: f,
            });
            out.push(Event::Released { job_id, fence: f });
        }
        LeaseState::Provisioning => {
            out.push(Event::Released { job_id, fence: f });
        }
    }
    out
}

/// A renewal or explicit-expiry law broken by a candidate fold. Each variant
/// names the law (the Lean theorem of the same number states it for the real
/// fold over every state; this checker tests any [`ApplyFn`] on a bounded
/// reachable space, so mutants can be run through it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewViolation {
    /// R1: after a `Renewed`, some lease that existed before is gone or has
    /// an earlier deadline.
    R1Shortened { job_id: JobId },
    /// R1 (exact): a `Renewed` that must not extend (deadline at or below the
    /// current one) changed the state, or one that must extend did not set
    /// the deadline to exactly `new_deadline_tick` and change nothing else.
    R1NotExact { job_id: JobId },
    /// R2: a `Renewed` whose fence is not the live lease's changed the state.
    R2FenceIgnored { job_id: JobId },
    /// R3: a `Renewed` for a `Draining`/`Expired` lease, or for a job with no
    /// lease, changed the state.
    R3TerminalRenewed { job_id: JobId },
    /// R4: applying the same `Renewed` to its own result changed the state.
    R4NotIdempotent { job_id: JobId },
    /// E1: an `Expired` with a fence other than the live lease's, or for a
    /// terminal or absent lease, changed the state.
    E1ExpireNoopChanged { job_id: JobId },
    /// E2: an applicable `Expired` did not move exactly that lease to `Expired`.
    E2ExpireNotExact { job_id: JobId },
    /// T4 (bounded): the state after a renewal/expiry event fails [`check_p1`].
    P1(Violation),
}

/// Depth of the event sequences [`check_renewal_laws`] explores by default.
pub const RENEW_MAX_DEPTH: usize = 5;

/// Bounded property checker for the `Renewed` / `Expired` laws (R1–R4, E1,
/// E2, and P1 after every such event).
///
/// Walks every state the *candidate* reaches from `State::default()` in at
/// most `max_depth` events (the base alphabet of
/// [`next_events_for_model_check`] plus [`renewal_events_for_model_check`]),
/// deduplicating states, and at every state applies every renewal/expiry
/// event through the candidate and checks the result against the laws,
/// which are stated over the input state only (no comparison with the real
/// fold). Returns the number of distinct states checked and every violation.
pub fn check_renewal_laws(apply_fn: ApplyFn, max_depth: usize) -> (usize, Vec<RenewViolation>) {
    let mut seen: Vec<State> = vec![State::default()];
    let mut frontier: Vec<State> = vec![State::default()];
    let mut violations: Vec<RenewViolation> = Vec::new();
    let mut depth = 0usize;
    while depth < max_depth && !frontier.is_empty() {
        let mut next_frontier: Vec<State> = Vec::new();
        for state in &frontier {
            for event in renewal_events_for_model_check(state) {
                let (next, _) = apply_fn(state.clone(), event.clone());
                renewal_laws(apply_fn, state, &event, &next, &mut violations);
                if !seen.contains(&next) {
                    seen.push(next.clone());
                    next_frontier.push(next);
                }
            }
            for event in next_events_for_model_check(state) {
                let (next, _) = apply_fn(state.clone(), event);
                if !seen.contains(&next) {
                    seen.push(next.clone());
                    next_frontier.push(next);
                }
            }
        }
        frontier = next_frontier;
        depth = depth.saturating_add(1);
    }
    (seen.len(), violations)
}

/// `Renewed` and `Expired` events the renewal checker applies at `state`:
/// for each model job with a lease, the live fence and its two neighbours,
/// and deadlines one below, equal to, and one tick step above the current
/// deadline; for a job without a lease, the next fence.
pub fn renewal_events_for_model_check(state: &State) -> Vec<Event> {
    let mut out = Vec::new();
    for &job_id in MODEL_JOB_IDS {
        if let Some(lease) = state.leases.get(&job_id) {
            let f = lease.fence;
            let d = lease.deadline_tick;
            for fence in [f, f.saturating_sub(1), f.saturating_add(1)] {
                for new_deadline_tick in [d.saturating_sub(1), d, d.saturating_add(MODEL_TICK_STEP)]
                {
                    out.push(Event::Renewed {
                        job_id,
                        fence,
                        new_deadline_tick,
                    });
                }
                out.push(Event::Expired { job_id, fence });
            }
        } else {
            out.push(Event::Renewed {
                job_id,
                fence: state.next_fence,
                new_deadline_tick: state.now.saturating_add(MODEL_TICK_STEP),
            });
            out.push(Event::Expired {
                job_id,
                fence: state.next_fence,
            });
        }
    }
    out
}

fn renewal_laws(
    apply_fn: ApplyFn,
    prev: &State,
    event: &Event,
    next: &State,
    violations: &mut Vec<RenewViolation>,
) {
    if let Err(violation) = check_p1(next) {
        violations.push(RenewViolation::P1(violation));
    }
    match *event {
        Event::Renewed {
            job_id,
            fence,
            new_deadline_tick,
        } => {
            for &(job, ref lease) in &prev.leases {
                match next.leases.get(&job) {
                    Some(after) if after.deadline_tick >= lease.deadline_tick => {}
                    _ => violations.push(RenewViolation::R1Shortened { job_id: job }),
                }
            }
            let expected = match prev.leases.get(&job_id) {
                None => Err(RenewViolation::R3TerminalRenewed { job_id }),
                Some(lease) if lease.fence != fence => {
                    Err(RenewViolation::R2FenceIgnored { job_id })
                }
                Some(lease) if lease.state.is_terminal_for_handle() => {
                    Err(RenewViolation::R3TerminalRenewed { job_id })
                }
                Some(lease) if new_deadline_tick <= lease.deadline_tick => {
                    Err(RenewViolation::R1NotExact { job_id })
                }
                Some(_) => {
                    let mut extended = prev.clone();
                    if let Some(lease) = extended.leases.get_mut(&job_id) {
                        lease.deadline_tick = new_deadline_tick;
                    }
                    Ok(extended)
                }
            };
            match expected {
                Ok(extended) if *next != extended => {
                    violations.push(RenewViolation::R1NotExact { job_id });
                }
                Err(law) if next != prev => violations.push(law),
                _ => {}
            }
            let (again, _) = apply_fn(next.clone(), event.clone());
            if again != *next {
                violations.push(RenewViolation::R4NotIdempotent { job_id });
            }
        }
        Event::Expired { job_id, fence } => {
            let applicable = prev
                .leases
                .get(&job_id)
                .is_some_and(|lease| lease.fence == fence && !lease.state.is_terminal_for_handle());
            if applicable {
                let mut expired = prev.clone();
                if let Some(lease) = expired.leases.get_mut(&job_id) {
                    lease.state = LeaseState::Expired;
                }
                if *next != expired {
                    violations.push(RenewViolation::E2ExpireNotExact { job_id });
                }
            } else if next != prev {
                violations.push(RenewViolation::E1ExpireNoopChanged { job_id });
            }
        }
        _ => {}
    }
}
