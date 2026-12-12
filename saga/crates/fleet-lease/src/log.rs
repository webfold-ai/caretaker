//! The append-only event log interface.
//!
//! The core [`crate::fold::apply`] does not take a log; `LeaseLog` lives in
//! a separate module so the pure fold stays free of trait objects and
//! closures. Hosts wire up a concrete log when they need durable state.

use std::collections::VecDeque;

use crate::model::Event;

/// Returned by [`LeaseLog::append`].
///
/// `offset` is the byte offset (or, for an in-memory log, the index) of the
/// record that was just written. `read_from(offset)` later resumes from
/// that exact spot, even if other writers have appended in the meantime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    pub offset: u64,
}

/// An append-only event log.
///
/// The host persists events in the order [`Self::append`] accepts them. The
/// core fold is replayed over the whole sequence (or a suffix starting at
/// `offset`) to rebuild state. `LeaseLog` is intentionally minimal so a
/// real implementation can sit on top of a file, a `redb` table, or any
/// durable byte stream.
pub trait LeaseLog {
    fn append(&mut self, event: &Event) -> Appended;
    fn read_from(&self, offset: u64) -> Vec<(Event, u64)>;
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Flush buffered writes to durable storage. The default is a no-op,
    /// which is correct for in-memory logs. Durable implementations
    /// (e.g. the `fleet-lease-store` adapter over `iotadb-log`) override
    /// this to fsync; hosts call it after each fully-processed input so a
    /// crash between inputs cannot lose a committed event inside an open
    /// group-commit window.
    fn sync(&mut self) {}

    /// The owner epoch of the process holding this log: persisted in the log, strictly
    /// increasing on every open of a durable log (`0` for logs with no notion of one, e.g.
    /// [`InMemoryLog`]). It is the high half of the fence sent to the target
    /// ([`Self::target_fence`]), so two owners of a log — or two logs — do not issue colliding
    /// target fences. It lives OUTSIDE the pure fold: the fold's per-lease `Fence` counter is
    /// unchanged.
    fn owner_epoch(&self) -> u64 {
        0
    }

    /// The owner epoch that was current when `job_id`'s lease was issued (its `Requested`
    /// event). A lease issued by an earlier incarnation keeps that incarnation's epoch when a
    /// later owner adopts it, so the fence recorded on its resource stays valid for the adopter.
    fn lease_epoch(&self, _job_id: u64) -> u64 {
        0
    }

    /// The fence that goes to the target for `job_id`'s lease: `(lease_epoch << 32) | fence`.
    /// `None` when the fold counter no longer fits in 32 bits (the host must then refuse new
    /// leases until a restart raises the epoch) — never a silent wrap.
    fn target_fence(&self, job_id: u64, fold_fence: u64) -> Option<u64> {
        if fold_fence > u64::from(u32::MAX) {
            return None;
        }
        Some((self.lease_epoch(job_id) << 32) | fold_fence)
    }

    /// Sticky storage failure. Hosts must check this before applying an
    /// appended event or carrying out its effects. In-memory logs cannot fail.
    fn failure(&self) -> Option<String> {
        None
    }
}

/// In-memory log for tests and for callers that wrap their own durability
/// layer (a write-through cache, an in-process replay buffer).
#[derive(Debug, Default)]
pub struct InMemoryLog {
    events: VecDeque<Event>,
}

impl InMemoryLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_events<I>(events: I) -> Self
    where
        I: IntoIterator<Item = Event>,
    {
        let mut log = Self::new();
        for event in events {
            log.append(&event);
        }
        log
    }

    pub fn iter(&self) -> impl Iterator<Item = &Event> {
        self.events.iter()
    }
}

impl LeaseLog for InMemoryLog {
    fn append(&mut self, event: &Event) -> Appended {
        let offset = self.events.len() as u64;
        self.events.push_back(event.clone());
        Appended { offset }
    }

    fn read_from(&self, offset: u64) -> Vec<(Event, u64)> {
        let start = offset as usize;
        self.events
            .iter()
            .skip(start)
            .enumerate()
            .map(|(i, event)| (event.clone(), (start + i) as u64))
            .collect()
    }

    fn len(&self) -> u64 {
        self.events.len() as u64
    }
}
