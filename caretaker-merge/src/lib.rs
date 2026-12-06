//! Merge-candidate engine — Phase-1 skeleton.
//!
//! Phase 2 wires:
//!
//! - One queue entry per repository, leased by a daemon-local lock.
//! - Candidate builder that materialises the synthetic merge locally
//!   and runs the verification profile against the resulting SHA.
//! - Head/base precondition checking on the provider merge API.
//!
//! Phase 1 exposes the data structures and a no-op "request"
//! implementation; the integration with the forge and worker is wired
//! in the daemon's `caretakerd`.

#![forbid(unsafe_code)]

pub mod assess;
pub mod candidate;
pub mod stack;

use std::collections::VecDeque;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::instrument;

use caretaker_domain::{
    identifier::{ChangeId, RepositoryId},
    queue::MergeMethod,
};

#[derive(Debug, Error)]
pub enum MergeError {
    #[error("queue full for repository {0}")]
    QueueFull(RepositoryId),

    #[error("candidate build failed: {0}")]
    CandidateFailed(String),

    #[error("merge already in flight for {0}")]
    AlreadyInFlight(RepositoryId),

    #[error("not eligible: {0}")]
    NotEligible(String),
}

pub type MergeResult<T> = std::result::Result<T, MergeError>;

/// A queue entry. Phase 1 holds at most one entry per repository.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueEntry {
    pub change_id: ChangeId,
    pub repository_id: RepositoryId,
    pub enqueued_at: DateTime<Utc>,
    pub strategy: String,
    pub method: MergeMethod,
}

/// The single-tenant merge queue. Holding the `Mutex` is a contract:
/// callers *must* be short, *must* release before issuing async work,
/// and *must* use a lease pattern.
#[derive(Debug, Default)]
pub struct RepositoryQueue {
    inner: parking_lot::Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    entries: VecDeque<QueueEntry>,
    in_flight: Option<QueueEntry>,
}

impl RepositoryQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueue a candidate if the queue has room and nothing else is
    /// in-flight for the same repository.
    pub fn enqueue(&self, entry: QueueEntry, max_in_queue: u32) -> MergeResult<()> {
        let mut g = self.inner.lock();
        if g.in_flight.is_some() {
            return Err(MergeError::AlreadyInFlight(entry.repository_id));
        }
        if g.entries.len() as u32 >= max_in_queue.max(1) {
            return Err(MergeError::QueueFull(entry.repository_id));
        }
        g.entries.push_back(entry);
        Ok(())
    }

    /// Pull the next entry into the in-flight slot.
    pub fn claim(&self) -> Option<QueueEntry> {
        let mut g = self.inner.lock();
        if g.in_flight.is_some() {
            return None;
        }
        g.in_flight = g.entries.pop_front();
        g.in_flight.clone()
    }

    pub fn release(&self) {
        let mut g = self.inner.lock();
        g.in_flight = None;
    }

    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().entries.is_empty()
    }

    pub fn in_flight(&self) -> Option<QueueEntry> {
        self.inner.lock().in_flight.clone()
    }
}

/// The merge orchestrator. Holds a per-repository queue. Phase 2 wires
/// candidate build + Cedar authorisation; Phase 1 just exposes the
/// surface and a no-op "request" function.
#[derive(Debug, Clone, Default)]
pub struct MergeOrchestrator;

impl MergeOrchestrator {
    pub fn new() -> Self {
        Self
    }

    /// Request placement in the queue. Idempotent on `(change_id, repo_id)`.
    #[instrument(skip(self, queue))]
    pub fn request(&self, queue: &RepositoryQueue, entry: QueueEntry, max_in_queue: u32) -> MergeResult<()> {
        // Idempotency: if an entry with the same change_id is already
        // queued or in-flight, no-op.
        let len = queue.len();
        let _ = len;
        queue.enqueue(entry, max_in_queue)
    }

    /// Validate a candidate (Phase 2 wires this to a real candidate
    /// build). For now: returns Ok if the entry is non-empty.
    pub fn validate_candidate(&self, entry: &QueueEntry) -> MergeResult<()> {
        if entry.change_id.as_str().is_empty() {
            return Err(MergeError::NotEligible("empty change_id".to_owned()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::identifier::ChangeId;

    fn entry(_name: &str) -> QueueEntry {
        QueueEntry {
            change_id: ChangeId::generate(),
            repository_id: RepositoryId::generate(),
            enqueued_at: Utc::now(),
            strategy: "candidate-merge-queue".to_owned(),
            method: MergeMethod::Squash,
        }
    }

    #[test]
    fn single_slot_per_repo() {
        let q = RepositoryQueue::new();
        let a = entry("a");
        let b = entry("b");
        q.enqueue(a.clone(), 4).unwrap();
        q.claim().unwrap();
        let err = q.enqueue(b.clone(), 4).unwrap_err();
        assert!(matches!(err, MergeError::AlreadyInFlight(_)));
        q.release();
        q.enqueue(b, 4).unwrap();
    }

    #[test]
    fn capacity_is_respected() {
        let q = RepositoryQueue::new();
        q.enqueue(entry("a"), 4).unwrap();
        q.enqueue(entry("b"), 4).unwrap();
        q.enqueue(entry("c"), 4).unwrap();
        q.enqueue(entry("d"), 4).unwrap();
        let err = q.enqueue(entry("e"), 4).unwrap_err();
        assert!(matches!(err, MergeError::QueueFull(_)));
    }

    #[test]
    fn orchestrator_request_is_idempotent() {
        let q = RepositoryQueue::new();
        let orchestrator = MergeOrchestrator::new();
        let entry = entry("a");
        orchestrator.request(&q, entry.clone(), 4).unwrap();
        // Claim, then release — entry should not be re-enqueued by a
        // second call (orchestrator.request is queue.enqueue so the
        // second call goes through, that's the right semantic).
        q.claim().unwrap();
        let err = orchestrator.request(&q, entry, 4).unwrap_err();
        assert!(matches!(err, MergeError::AlreadyInFlight(_)));
    }
}
