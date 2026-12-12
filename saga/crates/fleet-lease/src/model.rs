//! Pure model: events, effects, lease state, and the [`State`] the apply fold rebuilds.
//!
//! No wall clock, no I/O. Time is an integer tick carried in [`Event::Tick`].

use crate::sorted_map::{SortedMap, SortedSet};

/// Identifier for a job. Webhook deliveries key on this.
pub type JobId = u64;
/// Identifier for a substrate handle (a runner allocation).
pub type HandleId = u64;
/// Monotonic logical time. The core never reads the wall clock.
pub type Tick = u64;
/// Monotonic fencing token. A lease with fence `F` rejects every event whose
/// `fence` field is strictly less than `F`.
pub type Fence = u64;

/// Backend-agnostic sizing for a runner allocation. The lane byte is opaque
/// to the core: callers map it to their own lane enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub lane: u8,
    pub cpu: u16,
    pub mem_gb: u16,
    pub disk_gb: u16,
    pub ttl_secs: u32,
}

/// State of a single lease as the fold sees it. `Draining` is the normal
/// teardown path (the job finished); `Expired` is the deadline-driven
/// teardown path. `Destroyed` is not a state of the lease: the lease is
/// removed from [`State::leases`] on [`Event::Destroyed`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeaseState {
    Requested,
    Provisioning,
    Ready,
    Busy,
    Draining,
    Expired,
}

// `Copy` is hand-rolled rather than `#[derive(Copy)]` to sidestep an
// Aeneas-44601605 preprocessing bug: the `update_array_default`
// pre-pass crashes on `#[derive(Copy)]` expansion with an internal
// error. The marker trait has no body, so the resulting machine code
// is identical. See `proofs/README.md` for the extraction table.
impl Copy for LeaseState {}

impl LeaseState {
    /// `true` once the handle is no longer doing useful work.
    pub const fn is_terminal_for_handle(self) -> bool {
        matches!(self, LeaseState::Draining | LeaseState::Expired)
    }
}

/// A single lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub job_id: JobId,
    pub project: String,
    pub spec: Spec,
    pub state: LeaseState,
    pub fence: Fence,
    pub deadline_tick: Tick,
    pub handle: Option<HandleId>,
}

/// Discriminant for the `event` field of [`RejectReason::InvalidTransition`].
///
/// A `u8` is used in place of a `&'static str` so the [`fold::apply`]
/// translation target stays free of string references (Aeneas does not
/// model Rust `&str`). The constant values are stable: the wire format
/// in `file_log.rs` does not carry the rejection reason, and tests
/// pattern-match on the variant rather than on the string.
pub type EventTag = u8;

pub const EVT_TICK: EventTag = 0;
pub const EVT_REQUESTED: EventTag = 1;
pub const EVT_SPAWNED: EventTag = 2;
pub const EVT_SPAWN_FAILED: EventTag = 3;
pub const EVT_MARKED_BUSY: EventTag = 4;
pub const EVT_RELEASED: EventTag = 5;
pub const EVT_DESTROYED: EventTag = 6;
pub const EVT_DESTROY_FAILED: EventTag = 7;
pub const EVT_RELEASED_NO_LEASE: EventTag = 8;
pub const EVT_RENEWED: EventTag = 9;
pub const EVT_EXPIRED: EventTag = 10;

/// Reason a fold rejects an event. Used for negative controls and for the
/// test harness to assert the rejection was the expected kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    StaleFence { observed: Fence, current: Fence },
    AlreadyRetired,
    InvalidTransition { from: LeaseState, event: EventTag },
    UnknownJob,
    UnknownHandle,
}

// `Copy` is hand-rolled rather than `#[derive(Copy)]` to sidestep an
// Aeneas-44601605 preprocessing bug (see LeaseState for details).
impl Copy for RejectReason {}

/// What the fold asks the host to do as a consequence of an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Spawn {
        job_id: JobId,
        spec: Spec,
        fence: Fence,
    },
    Destroy {
        job_id: JobId,
        handle: HandleId,
        fence: Fence,
    },
    /// A spawn attempt produced no handle (e.g. the backend failed). The
    /// host must record the failure and then emit [`Event::Destroyed`] with
    /// the sentinel handle `0` to retire the lease. This is the durable
    /// cleanup path the existing runnerd performs by forgetting the lease
    /// in the sweeper, lifted into the event log so it survives a
    /// restart.
    Forget {
        job_id: JobId,
        fence: Fence,
    },
    Reject {
        job_id: JobId,
        reason: RejectReason,
    },
}

/// One append-only event in the [`LeaseLog`]. Every event is fully
/// self-describing so replay rebuilds the same state without any
/// process-local tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Tick {
        now: Tick,
    },
    Requested {
        job_id: JobId,
        project: String,
        spec: Spec,
        /// Fence the caller has observed. A stale value is rejected; a fresh
        /// or equal value is accepted and creates (or refreshes) the lease.
        fence: Fence,
    },
    Spawned {
        job_id: JobId,
        handle: HandleId,
        fence: Fence,
    },
    SpawnFailed {
        job_id: JobId,
        fence: Fence,
    },
    MarkedBusy {
        job_id: JobId,
        fence: Fence,
    },
    Released {
        job_id: JobId,
        fence: Fence,
    },
    Destroyed {
        job_id: JobId,
        handle: HandleId,
        fence: Fence,
    },
    DestroyFailed {
        job_id: JobId,
        handle: HandleId,
        fence: Fence,
    },
    ReleasedNoLease {
        job_id: JobId,
        fence: Fence,
    },
    /// A heartbeat from the lease holder: move the deadline to
    /// `new_deadline_tick`. Only extends (a value at or below the current
    /// deadline is a no-op), only for the live lease's exact fence, and
    /// only while the lease is not `Draining`/`Expired`. Absolute, not a
    /// delta, so a redelivered heartbeat applies once.
    Renewed {
        job_id: JobId,
        fence: Fence,
        new_deadline_tick: Tick,
    },
    /// The clock or heartbeat source declares this lease incarnation dead
    /// before (or regardless of) its deadline. Same fence rule as
    /// `Released`; a no-op once the lease is `Draining`/`Expired`.
    /// Deadline-driven expiry still happens on [`Event::Tick`].
    Expired {
        job_id: JobId,
        fence: Fence,
    },
}

/// The whole state the fold knows about. Replay rebuilds one of these from a
/// [`LeaseLog`] (or an `IntoIterator<Item = Event>`) without any external
/// memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub now: Tick,
    pub leases: SortedMap<Lease>,
    pub handle_to_job: SortedMap<JobId>,
    pub retired: SortedSet,
    /// Highest fence assigned so far. A new lease's fence is `next_fence`
    /// (the value is then incremented). This counter is part of the state,
    /// not a process-local tombstone: replay rebuilds it deterministically.
    pub next_fence: Fence,
}

impl State {
    /// All lease job ids currently held.
    pub fn live_job_ids(&self) -> impl Iterator<Item = JobId> + '_ {
        self.leases.keys().copied()
    }

    /// All retired job ids (the ones we must refuse to re-provision).
    pub fn retired_job_ids(&self) -> impl Iterator<Item = JobId> + '_ {
        self.retired.iter().copied()
    }

    /// `true` when the given job id is held by exactly one live lease.
    pub fn has_lease(&self, job_id: JobId) -> bool {
        self.leases.contains_key(&job_id)
    }

    /// `true` when no lease in the state still has the given handle.
    pub fn handle_is_free(&self, handle: HandleId) -> bool {
        !self.handle_to_job.contains_key(&handle)
    }
}
