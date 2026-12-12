//! The intake's runner-lease book, on `fleet-lease`.
//!
//! `saga_pipeline::runner::LeapBook` was deleted in `saga` (its lifecycle moved to the pure
//! `fleet-lease` fold plus `fleet-lease-store`/`runnerd`). This is the intake's thin adapter: it
//! keeps the `Requested -> ... -> Draining` book in a `fleet_lease::State` and answers the four
//! questions the HTTP surface asks (`request_spec`, `sweep`, `release`, `forget`).
//!
//! The runner backend itself is still a stub ([`crate::ports::NoRunners`]), so no handle is ever
//! spawned here; `forget` retires a lease with the sentinel handle `0`, which the fold accepts
//! for a lease that never had one.

use chrono::{DateTime, Utc};
use fleet_lease::{apply, Event, LeaseState as FoldState, Spec, State};
use saga_pipeline::runner::{LeaseState, RunnerLease, RunnerSpec};

#[derive(Debug, Default)]
pub struct Leases {
    state: State,
}

fn tick(now: DateTime<Utc>) -> u64 {
    now.timestamp().max(0) as u64
}

fn fold_spec(spec: &RunnerSpec) -> Spec {
    Spec {
        // The core treats the lane as opaque; sizing and TTL are what it uses.
        lane: 0,
        cpu: u16::try_from(spec.cpu).unwrap_or(u16::MAX),
        mem_gb: u16::try_from(spec.mem_gb).unwrap_or(u16::MAX),
        disk_gb: u16::try_from(spec.disk_gb).unwrap_or(u16::MAX),
        ttl_secs: u32::try_from(spec.ttl_secs).unwrap_or(0),
    }
}

fn lease_state(state: FoldState) -> LeaseState {
    match state {
        FoldState::Requested => LeaseState::Requested,
        FoldState::Provisioning => LeaseState::Provisioning,
        FoldState::Ready => LeaseState::Ready,
        FoldState::Busy => LeaseState::Busy,
        FoldState::Draining | FoldState::Expired => LeaseState::Draining,
    }
}

impl Leases {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a requested runner. Returns the lease and whether it is new (and so needs
    /// provisioning); a duplicate request returns the existing lease.
    pub fn request_spec(
        &mut self,
        job_id: u64,
        project: &str,
        spec: RunnerSpec,
        now: DateTime<Utc>,
    ) -> (RunnerLease, bool) {
        if let Some(existing) = self.state.leases.get(&job_id) {
            return (
                RunnerLease {
                    job_id,
                    project: project.to_string(),
                    spec,
                    state: lease_state(existing.state),
                    created_at: now,
                },
                false,
            );
        }
        let state = std::mem::take(&mut self.state);
        let (state, _) = apply(state, Event::Tick { now: tick(now) });
        let (state, _) = apply(
            state,
            Event::Requested {
                job_id,
                project: project.to_string(),
                spec: fold_spec(&spec),
                fence: 0,
            },
        );
        self.state = state;
        let state = self
            .state
            .leases
            .get(&job_id)
            .map_or(LeaseState::Requested, |l| lease_state(l.state));
        (
            RunnerLease {
                job_id,
                project: project.to_string(),
                spec,
                state,
                created_at: now,
            },
            true,
        )
    }

    /// Advance the clock and return every job whose lease is past its deadline or already
    /// draining: the caller releases its runner and then [`Self::forget`]s it.
    pub fn sweep(&mut self, now: DateTime<Utc>) -> Vec<u64> {
        let state = std::mem::take(&mut self.state);
        let (state, _) = apply(state, Event::Tick { now: tick(now) });
        self.state = state;
        self.state
            .leases
            .iter()
            .filter(|(_, l)| matches!(l.state, FoldState::Draining | FoldState::Expired))
            .map(|(job_id, _)| *job_id)
            .collect()
    }

    /// The job finished: its runner is no longer needed. Idempotent.
    pub fn release(&mut self, job_id: u64) {
        let Some(fence) = self.state.leases.get(&job_id).map(|l| l.fence) else {
            return;
        };
        let state = std::mem::take(&mut self.state);
        let (state, _) = apply(state, Event::Released { job_id, fence });
        self.state = state;
    }

    /// Drop a lease after its runner is gone (or was never created). Idempotent.
    pub fn forget(&mut self, job_id: u64) {
        let Some((fence, handle)) = self
            .state
            .leases
            .get(&job_id)
            .map(|l| (l.fence, l.handle.unwrap_or(0)))
        else {
            return;
        };
        let state = std::mem::take(&mut self.state);
        let (state, _) = apply(
            state,
            Event::Destroyed {
                job_id,
                handle,
                fence,
            },
        );
        self.state = state;
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.state.leases.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.leases.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saga_pipeline::lane::Lane;

    fn spec() -> RunnerSpec {
        RunnerSpec {
            lane: Lane::OciDocker,
            cpu: 2,
            mem_gb: 4,
            disk_gb: 20,
            arch: "x86_64".to_string(),
            ttl_secs: 60,
            job_id: Some(7),
        }
    }

    #[test]
    fn a_duplicate_request_is_not_fresh_and_release_then_forget_retires_it() {
        let now = Utc::now();
        let mut b = Leases::new();
        let (l, fresh) = b.request_spec(7, "acme/site", spec(), now);
        assert!(fresh);
        assert_eq!(l.job_id, 7);
        let (_, fresh) = b.request_spec(7, "acme/site", spec(), now);
        assert!(!fresh);
        assert_eq!(b.len(), 1);
        b.release(7);
        let due = b.sweep(now);
        assert_eq!(due, vec![7]);
        b.forget(7);
        assert!(b.is_empty());
    }

    #[test]
    fn a_lease_past_its_ttl_is_swept() {
        let now = Utc::now();
        let mut b = Leases::new();
        b.request_spec(9, "acme/site", spec(), now);
        assert!(b.sweep(now).is_empty());
        let later = now + chrono::Duration::seconds(61);
        assert_eq!(b.sweep(later), vec![9]);
    }
}
