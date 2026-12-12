//! The pure fold: `apply(state, event) -> (state, effects)` and a
//! [`replay`] helper for test fixtures and the file log.
//!
//! The fold never panics, never indexes, never unwraps. Every branch
//! returns a new state and the effects the host must carry out. A
//! rejection returns the state unchanged plus a [`Effect::Reject`] so
//! the host can log it; the rejection is not a panic.

// Explicit matches keep the production call graph free of opaque Option::map.
#![allow(clippy::manual_map)]

use crate::model::{
    Effect, Event, Fence, HandleId, JobId, LeaseState, RejectReason, Spec, State, Tick,
    EVT_MARKED_BUSY, EVT_RENEWED, EVT_SPAWNED, EVT_SPAWN_FAILED,
};

// Job ids explored by the bounded model check. Re-exported from
// [`crate::model_check`] for backwards compatibility; the originals
// live in `model_check.rs` so the Aeneas extraction target stays free
// of function-pointer types and model-check-only code.
pub use crate::model_check::{
    MODEL_HANDLE_IDS, MODEL_JOB_IDS, MODEL_MAX_DEPTH, MODEL_MAX_NOW, MODEL_TICK_STEP,
    MODEL_TTL_SECS,
};

// `ApplyFn`, `Violation`, `check_invariants`, `check_invariants_with_bound`,
// `model_check_with`, `next_events_for_model_check` and the model-check
// helpers all live in [`crate::model_check`] now. They are re-exported
// from this module in [`crate::lib`] for backwards compatibility with
// `tests/hardening.rs` and `tests/model_check.rs`. See `proofs/README.md`
// for why this module was split out.
pub use crate::model_check::{
    check_invariants, check_invariants_with_bound, check_p1, check_p4, model_check_with,
    next_events_for_model_check, ApplyFn, Violation,
};

/// Apply one event to `state`. Returns the new state and the effects the
/// host must carry out.
///
/// Properties the fold guarantees:
/// - `apply` is pure: equal `(state, event)` always yields equal `(state', effects)`;
/// - replay of any prefix of `events` yields the state the live host would
///   have after processing the same prefix;
/// - every lease is created at most once per `job_id` (the second
///   [`Event::Requested`] is a no-op when the fence is fresh, and a
///   rejection when the fence is stale);
/// - a stale fence is rejected with [`RejectReason::StaleFence`];
/// - a lease past its deadline at the next [`Event::Tick`] transitions to
///   [`LeaseState::Expired`].
pub fn apply(state: State, event: Event) -> (State, Vec<Effect>) {
    match event {
        Event::Tick { now } => tick(state, now),
        Event::Requested {
            job_id,
            project,
            spec,
            fence,
        } => requested(state, job_id, project, spec, fence),
        Event::Spawned {
            job_id,
            handle,
            fence,
        } => spawned(state, job_id, handle, fence),
        Event::SpawnFailed { job_id, fence } => spawn_failed(state, job_id, fence),
        Event::MarkedBusy { job_id, fence } => marked_busy(state, job_id, fence),
        Event::Released { job_id, fence } => released(state, job_id, fence),
        Event::Destroyed {
            job_id,
            handle,
            fence,
        } => destroyed(state, job_id, handle, fence),
        Event::DestroyFailed {
            job_id,
            handle,
            fence,
        } => destroy_failed(state, job_id, handle, fence),
        Event::ReleasedNoLease { job_id, fence } => released_no_lease(state, job_id, fence),
        Event::Renewed {
            job_id,
            fence,
            new_deadline_tick,
        } => renewed(state, job_id, fence, new_deadline_tick),
        Event::Expired { job_id, fence } => expired(state, job_id, fence),
    }
}

fn tick(mut state: State, now: Tick) -> (State, Vec<Effect>) {
    state.now = now;
    // Preserve key order while separating read and mutation passes.
    // Plain loops avoid unmodelled iterator adapters in the extraction.
    let mut to_expire: Vec<JobId> = Vec::new();
    for (job_id, lease) in state.leases.iter() {
        if lease.state != LeaseState::Draining
            && lease.state != LeaseState::Expired
            && now >= lease.deadline_tick
        {
            to_expire.push(*job_id);
        }
    }
    for job_id in to_expire {
        if let Some(lease) = state.leases.get_mut(&job_id) {
            lease.state = LeaseState::Expired;
        }
    }
    (state, Vec::new())
}

fn requested(
    mut state: State,
    job_id: JobId,
    project: String,
    spec: Spec,
    fence: Fence,
) -> (State, Vec<Effect>) {
    if state.retired.contains(&job_id) {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::AlreadyRetired,
            }],
        );
    }
    let existing_fence = match state.leases.lease_info(&job_id) {
        Some((fence, _, _)) => Some(fence),
        None => None,
    };
    if let Some(current) = existing_fence {
        if fence < current {
            return (
                state,
                vec![Effect::Reject {
                    job_id,
                    reason: RejectReason::StaleFence {
                        observed: fence,
                        current,
                    },
                }],
            );
        }
        return (state, Vec::new());
    }
    if fence > state.next_fence {
        let current = state.next_fence;
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current,
                },
            }],
        );
    }
    let deadline_tick = state.now.saturating_add(u64::from(spec.ttl_secs));
    state.next_fence = state.next_fence.saturating_add(1);
    let new_fence = state.next_fence;
    let lease = crate::model::Lease {
        job_id,
        project,
        spec: spec.clone(),
        state: LeaseState::Requested,
        fence: new_fence,
        deadline_tick,
        handle: None,
    };
    state.leases.insert(job_id, lease);
    (
        state,
        vec![Effect::Spawn {
            job_id,
            spec,
            fence: new_fence,
        }],
    )
}

fn spawned(
    mut state: State,
    job_id: JobId,
    handle: HandleId,
    fence: Fence,
) -> (State, Vec<Effect>) {
    let lease_info = match state.leases.lease_info(&job_id) {
        Some((fence, state, _)) => Some((fence, state)),
        None => None,
    };
    let Some((current_fence, current_state)) = lease_info else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    if current_state != LeaseState::Requested {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::InvalidTransition {
                    from: current_state,
                    event: EVT_SPAWNED,
                },
            }],
        );
    }
    // The handle must not be in use by another live lease. Two leases
    // sharing a handle would be a P1 violation.
    if let Some(other_job) = state.handle_to_job.get_cloned(&handle) {
        if other_job != job_id {
            return (
                state,
                vec![Effect::Reject {
                    job_id,
                    reason: RejectReason::UnknownHandle,
                }],
            );
        }
    }
    let Some(lease) = state.leases.get_mut(&job_id) else {
        // Re-verified; we already checked the lease exists. If somehow it
        // is gone, return the same UnknownJob rejection: the lease is
        // not there to mutate.
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    // The spawn attempt is observable as a transient transition through
    // Provisioning before the handle is recorded.
    lease.state = LeaseState::Provisioning;
    lease.state = LeaseState::Ready;
    lease.handle = Some(handle);
    state.handle_to_job.insert(handle, job_id);
    (state, Vec::new())
}

fn spawn_failed(mut state: State, job_id: JobId, fence: Fence) -> (State, Vec<Effect>) {
    let lease_info = match state.leases.lease_info(&job_id) {
        Some((fence, state, _)) => Some((fence, state)),
        None => None,
    };
    let Some((current_fence, current_state)) = lease_info else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    if current_state == LeaseState::Ready
        || current_state == LeaseState::Busy
        || current_state == LeaseState::Draining
        || current_state == LeaseState::Expired
    {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::InvalidTransition {
                    from: current_state,
                    event: EVT_SPAWN_FAILED,
                },
            }],
        );
    }
    // No handle was ever produced, so the cleanup obligation is a
    // forget-only Destroyed: the host emits Destroyed with the sentinel
    // handle `0` (meaning "no handle was allocated") and the fold
    // retires the lease without a destroy call.
    let Some(lease) = state.leases.get_mut(&job_id) else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    lease.state = LeaseState::Draining;
    lease.handle = None;
    (state, vec![Effect::Forget { job_id, fence }])
}

fn marked_busy(mut state: State, job_id: JobId, fence: Fence) -> (State, Vec<Effect>) {
    let lease_info = match state.leases.lease_info(&job_id) {
        Some((fence, state, _)) => Some((fence, state)),
        None => None,
    };
    let Some((current_fence, current_state)) = lease_info else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    if current_state != LeaseState::Ready {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::InvalidTransition {
                    from: current_state,
                    event: EVT_MARKED_BUSY,
                },
            }],
        );
    }
    let Some(lease) = state.leases.get_mut(&job_id) else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    lease.state = LeaseState::Busy;
    (state, Vec::new())
}

fn released(mut state: State, job_id: JobId, fence: Fence) -> (State, Vec<Effect>) {
    let lease_info = match state.leases.lease_info(&job_id) {
        Some((fence, state, _)) => Some((fence, state)),
        None => None,
    };
    let Some((current_fence, current_state)) = lease_info else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    if current_state == LeaseState::Draining || current_state == LeaseState::Expired {
        return (state, Vec::new());
    }
    let Some(lease) = state.leases.get_mut(&job_id) else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    lease.state = LeaseState::Draining;
    (state, Vec::new())
}

fn destroyed(
    mut state: State,
    job_id: JobId,
    handle: HandleId,
    fence: Fence,
) -> (State, Vec<Effect>) {
    let lease_info = match state.leases.lease_info(&job_id) {
        Some((fence, _, handle)) => Some((fence, handle)),
        None => None,
    };
    let Some((current_fence, stored_handle)) = lease_info else {
        state.handle_to_job.remove(&handle);
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    if let Some(stored) = stored_handle {
        if stored != handle {
            return (
                state,
                vec![Effect::Reject {
                    job_id,
                    reason: RejectReason::UnknownHandle,
                }],
            );
        }
        state.handle_to_job.remove(&handle);
    }
    // If the lease had no real handle (e.g. after SpawnFailed), the
    // Destroyed event's handle is a sentinel (0) and must NOT be
    // removed from `handle_to_job` — it may belong to another lease.
    state.leases.remove(&job_id);
    state.retired.insert(job_id);
    (state, Vec::new())
}

fn destroy_failed(
    state: State,
    job_id: JobId,
    _handle: HandleId,
    fence: Fence,
) -> (State, Vec<Effect>) {
    let lease_info = match state.leases.lease_info(&job_id) {
        Some((fence, _, _)) => Some(fence),
        None => None,
    };
    let Some(current_fence) = lease_info else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    (state, Vec::new())
}

fn released_no_lease(mut state: State, job_id: JobId, _fence: Fence) -> (State, Vec<Effect>) {
    state.retired.insert(job_id);
    (state, Vec::new())
}

/// Move a live lease's deadline forward. Every path that does not extend
/// returns the input state: no lease (released and destroyed, so it is
/// never resurrected), a fence other than the live one, a `Draining` or
/// `Expired` lease, or a deadline at or below the current one (which
/// makes a redelivered `Renewed` idempotent).
fn renewed(
    mut state: State,
    job_id: JobId,
    fence: Fence,
    new_deadline_tick: Tick,
) -> (State, Vec<Effect>) {
    let Some((current_fence, current_state, current_deadline)) = state.leases.renew_info(&job_id)
    else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    if current_state == LeaseState::Draining || current_state == LeaseState::Expired {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::InvalidTransition {
                    from: current_state,
                    event: EVT_RENEWED,
                },
            }],
        );
    }
    if new_deadline_tick <= current_deadline {
        return (state, Vec::new());
    }
    let Some(lease) = state.leases.get_mut(&job_id) else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    lease.deadline_tick = new_deadline_tick;
    (state, Vec::new())
}

/// Expire one lease incarnation now. Same fence rule as [`released`]; a
/// lease already `Draining` or `Expired` is left as it is.
fn expired(mut state: State, job_id: JobId, fence: Fence) -> (State, Vec<Effect>) {
    let lease_info = match state.leases.lease_info(&job_id) {
        Some((fence, state, _)) => Some((fence, state)),
        None => None,
    };
    let Some((current_fence, current_state)) = lease_info else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    if fence != current_fence {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::StaleFence {
                    observed: fence,
                    current: current_fence,
                },
            }],
        );
    }
    if current_state == LeaseState::Draining || current_state == LeaseState::Expired {
        return (state, Vec::new());
    }
    let Some(lease) = state.leases.get_mut(&job_id) else {
        return (
            state,
            vec![Effect::Reject {
                job_id,
                reason: RejectReason::UnknownJob,
            }],
        );
    };
    lease.state = LeaseState::Expired;
    (state, Vec::new())
}

/// Replay an iterable of events into a [`State`]. Effects are discarded;
/// use [`replay_with_effects`] when the host has to carry them out.
pub fn replay<E>(events: E) -> State
where
    E: IntoIterator<Item = Event>,
{
    let mut state = State::default();
    for event in events {
        let (next, _) = apply(state, event);
        state = next;
    }
    state
}

/// Replay an iterable of events into `(state, effects)`. The host carries
/// out the returned effects after the replay.
pub fn replay_with_effects<E>(events: E) -> (State, Vec<Effect>)
where
    E: IntoIterator<Item = Event>,
{
    let mut state = State::default();
    let mut effects: Vec<Effect> = Vec::new();
    for event in events {
        let (next, mut more) = apply(state, event);
        state = next;
        if !more.is_empty() {
            effects.append(&mut more);
        }
    }
    (state, effects)
}
