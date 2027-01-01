//! In-memory, diff-pinned PR/MR review intake queue.
//!
//! The queue deduplicates a change by tenant, provider instance, repository,
//! and native change id. A new webhook revision replaces the candidate with
//! the latest base/head pair. Durable storage and source materialization are
//! supplied by the service layer, not this type.

mod live;

use std::collections::BTreeMap;

use caretaker_domain::TenantId;
use caretaker_domain::{ChangeId, ReviewRun, ReviewRunState};
use caretaker_forge::{NormalisedEvent, NormalisedPayload};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReviewCandidate {
    pub tenant_id: TenantId,
    pub provider: caretaker_domain::ProviderKind,
    pub instance: String,
    pub repository: caretaker_domain::RepositoryRef,
    pub native_change_id: String,
    pub title: String,
    pub source_branch: caretaker_domain::BranchName,
    pub source_head_sha: caretaker_domain::GitSha,
    pub target_branch: caretaker_domain::BranchName,
    pub base_sha: caretaker_domain::GitSha,
    pub author: String,
    pub is_fork: bool,
    pub is_draft: bool,
    pub web_url: String,
    pub labels: Vec<String>,
    pub observed_at: DateTime<Utc>,
}

impl ReviewCandidate {
    fn key(&self) -> String {
        Self::key_for(
            &self.tenant_id,
            self.provider,
            &self.instance,
            &self.repository.id,
            &self.native_change_id,
        )
    }

    fn key_for(
        tenant_id: &TenantId,
        provider: caretaker_domain::ProviderKind,
        instance: &str,
        repository_id: &caretaker_domain::RepositoryId,
        native_change_id: &str,
    ) -> String {
        format!("{tenant_id}:{provider}:{instance}:{repository_id}:{native_change_id}")
    }

    pub fn change_id(&self) -> caretaker_domain::ChangeId {
        caretaker_domain::ChangeId::from_stable_key(&self.key())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReviewQueue {
    #[serde(default)]
    delivery_revisions: BTreeMap<String,u64>,
    candidates: BTreeMap<String, ReviewCandidate>,
    completed: BTreeMap<String, caretaker_domain::ReviewRun>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewFreshness {
    Pending,
    Current,
    Superseded,
}

/// Read model for one canonical PR/MR. A superseded run is retained beside
/// the current queued candidate so consumers cannot mistake stale findings
/// for results on the latest diff.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReviewChangeStatus {
    pub change_id: ChangeId,
    pub freshness: ReviewFreshness,
    pub candidate: Option<ReviewCandidate>,
    pub latest_run: Option<ReviewRun>,
}

impl ReviewQueue {
    /// Add or refresh a candidate from a normalized webhook event.
    /// Returns `true` when the event represents a reviewable change revision.
    pub fn enqueue_event(&mut self, event: NormalisedEvent) -> bool {
        self.upsert_event(event).is_some()
    }

    /// Upsert a normalized event and return work only when it represents a
    /// new base/head pair that has not already completed successfully.
    pub fn upsert_event(&mut self, event: NormalisedEvent) -> Option<ReviewCandidate> {
        let change = match event.payload {
            NormalisedPayload::ChangeOpened(change) | NormalisedPayload::ChangeRevisionUpdated(change) => {
                change
            }
            NormalisedPayload::ChangeClosed {
                repository_id,
                native_change_id,
                ..
            }
            | NormalisedPayload::ChangeMerged {
                repository_id,
                native_change_id,
                ..
            } => {
                let key = ReviewCandidate::key_for(
                    &event.tenant_id,
                    event.provider,
                    &event.instance,
                    &repository_id,
                    &native_change_id,
                );
                // A delayed close must not retire a later observed revision.
                if self.candidates.get(&key).is_some_and(|c| c.observed_at > event.observed_at) {
                    return None;
                }
                self.candidates.remove(&key);
                if let Some(run) = self.completed.get_mut(&key) {
                    run.state = ReviewRunState::Superseded;
                }
                return None;
            }
            _ => return None,
        };
        let candidate = ReviewCandidate {
            tenant_id: event.tenant_id,
            provider: event.provider,
            instance: event.instance,
            repository: change.repository,
            native_change_id: change.native_change_id,
            title: change.title,
            source_branch: change.source_branch,
            source_head_sha: change.source_head_sha,
            target_branch: change.target_branch,
            base_sha: change.base_sha,
            author: change.author,
            is_fork: change.is_fork,
            is_draft: change.is_draft,
            web_url: change.web_url,
            labels: change.labels,
            observed_at: event.observed_at,
        };
        let key = candidate.key();
        if let Some(existing) = self.candidates.get(&key) {
            if existing.observed_at > candidate.observed_at
                || (existing.base_sha == candidate.base_sha
                    && existing.source_head_sha == candidate.source_head_sha)
            {
                return None;
            }
        }
        if let Some(run) = self.completed.get_mut(&key) {
            if run.base_sha == candidate.base_sha
                && run.head_sha == candidate.source_head_sha
                && run.state == ReviewRunState::Completed
            {
                self.candidates.remove(&key);
                return None;
            }
            if run.started_at > candidate.observed_at {
                // Ignoring stale intake must preserve outstanding work.
                return None;
            }
        }
        if let Some(run) = self.completed.get_mut(&key) {
            if run.base_sha != candidate.base_sha || run.head_sha != candidate.source_head_sha {
                run.state = ReviewRunState::Superseded;
            }
        }
        self.candidates.insert(key, candidate.clone());
        Some(candidate)
    }

    /// Record a run only if it still matches the queued revision. Completed
    /// runs release the candidate; inconclusive attempts remain queued.
    pub fn record_run(&mut self, candidate: &ReviewCandidate, run: caretaker_domain::ReviewRun) -> bool {
        let key = candidate.key();
        let matches_current = self.candidates.get(&key).is_some_and(|current| {
            current.base_sha == run.base_sha
                && current.source_head_sha == run.head_sha
                && current.change_id() == run.change_id
                && current.repository.id == run.repository_id
        });
        if !matches_current {
            return false;
        }
        if run.state == ReviewRunState::Completed {
            self.candidates.remove(&key);
        }
        self.completed.insert(key, run);
        true
    }

    /// Refresh a queued candidate from the forge's authoritative change API
    /// snapshot before source acquisition. A corrected base/head pair
    /// supersedes any older result and remains queued for its exact revision.
    pub fn refresh_revision(
        &mut self,
        candidate: &ReviewCandidate,
        base_sha: caretaker_domain::GitSha,
        head_sha: caretaker_domain::GitSha,
    ) -> Option<ReviewCandidate> {
        let key = candidate.key();
        let current = self.candidates.get_mut(&key)?;
        // The forge fetch ran outside the queue lock. Discard its response
        // if another webhook replaced the candidate in the meantime.
        if current != candidate {
            return None;
        }
        if current.base_sha != base_sha || current.source_head_sha != head_sha {
            current.base_sha = base_sha;
            current.source_head_sha = head_sha;
            if let Some(run) = self.completed.get_mut(&key) {
                run.state = ReviewRunState::Superseded;
            }
        }
        Some(current.clone())
    }

    /// Return a stable snapshot for the read-only review queue API.
    pub fn pending(&self) -> Vec<ReviewCandidate> {
        self.pending_limited(usize::MAX)
    }

    /// Return no more than `limit` queued candidates for bounded API reads.
    pub fn pending_limited(&self, limit: usize) -> Vec<ReviewCandidate> {
        self.candidates.values().take(limit).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    pub fn completed_runs(&self) -> Vec<caretaker_domain::ReviewRun> {
        self.completed_runs_limited(usize::MAX)
    }

    /// Return no more than `limit` recorded review runs for bounded API reads.
    pub fn completed_runs_limited(&self, limit: usize) -> Vec<caretaker_domain::ReviewRun> {
        self.completed.values().take(limit).cloned().collect()
    }

    pub fn completed_count(&self) -> usize {
        self.completed.len()
    }

    /// Look up the latest queued/completed state for a stable change id.
    /// Results are marked current only when their SHA pair matches the
    /// currently queued revision or there is no newer queued revision.
    pub fn lookup_change(&self, change_id: &ChangeId) -> Option<ReviewChangeStatus> {
        let candidate = self
            .candidates
            .values()
            .find(|candidate| candidate.change_id() == *change_id)
            .cloned();
        let latest_run = self
            .completed
            .values()
            .find(|run| run.change_id == *change_id)
            .cloned();
        if candidate.is_none() && latest_run.is_none() {
            return None;
        }
        let freshness = match (&candidate, &latest_run) {
            (Some(_), Some(run)) if run.state == ReviewRunState::Superseded => ReviewFreshness::Pending,
            (Some(candidate), Some(run))
                if candidate.base_sha == run.base_sha
                    && candidate.source_head_sha == run.head_sha
                    && run.state == ReviewRunState::Completed =>
            {
                ReviewFreshness::Current
            }
            (Some(_), _) => ReviewFreshness::Pending,
            (None, Some(run)) if run.state == ReviewRunState::Completed => ReviewFreshness::Current,
            (None, Some(_)) => ReviewFreshness::Superseded,
            (None, None) => return None,
        };
        Some(ReviewChangeStatus {
            change_id: change_id.clone(),
            freshness,
            candidate,
            latest_run,
        })
    }
}
