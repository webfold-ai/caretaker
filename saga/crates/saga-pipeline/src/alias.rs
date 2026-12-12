//! The environment alias table: which release an environment serves, with promote and rollback
//! as pointer flips over an append-only history.
//!
//! INV-02/INV-03: a rollback is a flip to the previous release, never a rebuild, and the history
//! is durable so the previous release is always re-pointable. [`AliasTable`] is the pure model;
//! `edge-lb`'s `rollout.rs` persists the [`AliasEvent`] log and reads [`AliasTable::live`] when
//! routing. [`AliasTable::replay`] rebuilds the table from the log alone, which is what makes
//! the log the source of truth.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlipKind {
    Promote,
    Rollback,
    /// The alias was taken out of service (a torn-down preview). Nothing is live afterwards and
    /// there is nothing to roll back to; a later promote starts a fresh line.
    Retire,
}

/// One append-only flip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasEvent {
    pub seq: u64,
    pub at: DateTime<Utc>,
    pub kind: FlipKind,
    /// The release that was live before the flip.
    pub from: Option<String>,
    /// The release that is live after it. Empty for [`FlipKind::Retire`].
    pub to: String,
    pub actor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AliasError {
    #[error("release {0:?} is already live")]
    AlreadyLive(String),
    #[error("release id must not be empty")]
    EmptyRelease,
    #[error("nothing to roll back to")]
    NothingToRollBackTo,
    #[error("nothing is live to retire")]
    NothingToRetire,
    #[error("event log is inconsistent at seq {0}")]
    BadLog(u64),
}

/// The live release plus the stack of releases that were live before it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AliasTable {
    /// Live release last. A rollback pops it; a promote pushes.
    stack: Vec<String>,
    log: Vec<AliasEvent>,
}

impl AliasTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The release the environment serves right now.
    #[must_use]
    pub fn live(&self) -> Option<&str> {
        self.stack.last().map(String::as_str)
    }

    /// The release a rollback would restore.
    #[must_use]
    pub fn previous(&self) -> Option<&str> {
        self.stack.iter().rev().nth(1).map(String::as_str)
    }

    #[must_use]
    pub fn log(&self) -> &[AliasEvent] {
        &self.log
    }

    fn next_seq(&self) -> u64 {
        self.log.len() as u64 + 1
    }

    /// Make `release` live. Promoting what is already live is refused so a retried request does
    /// not pollute the history.
    pub fn promote(
        &mut self,
        release: &str,
        actor: &str,
        at: DateTime<Utc>,
    ) -> Result<AliasEvent, AliasError> {
        if release.is_empty() {
            return Err(AliasError::EmptyRelease);
        }
        if self.live() == Some(release) {
            return Err(AliasError::AlreadyLive(release.to_string()));
        }
        let ev = AliasEvent {
            seq: self.next_seq(),
            at,
            kind: FlipKind::Promote,
            from: self.live().map(str::to_string),
            to: release.to_string(),
            actor: actor.to_string(),
        };
        self.stack.push(release.to_string());
        self.log.push(ev.clone());
        Ok(ev)
    }

    /// Flip back to the release that was live before the current one. Repeating walks further
    /// back; a promote after a rollback starts a new line.
    pub fn rollback(&mut self, actor: &str, at: DateTime<Utc>) -> Result<AliasEvent, AliasError> {
        if self.stack.len() < 2 {
            return Err(AliasError::NothingToRollBackTo);
        }
        let from = self.stack.pop();
        let to = self
            .live()
            .map(str::to_string)
            .ok_or(AliasError::NothingToRollBackTo)?;
        let ev = AliasEvent {
            seq: self.next_seq(),
            at,
            kind: FlipKind::Rollback,
            from,
            to,
            actor: actor.to_string(),
        };
        self.log.push(ev.clone());
        Ok(ev)
    }

    /// Take the alias out of service: nothing is live afterwards, and the rollback history is
    /// discarded (the thing it pointed at is gone).
    pub fn retire(&mut self, actor: &str, at: DateTime<Utc>) -> Result<AliasEvent, AliasError> {
        let from = self
            .live()
            .map(str::to_string)
            .ok_or(AliasError::NothingToRetire)?;
        let ev = AliasEvent {
            seq: self.next_seq(),
            at,
            kind: FlipKind::Retire,
            from: Some(from),
            to: String::new(),
            actor: actor.to_string(),
        };
        self.stack.clear();
        self.log.push(ev.clone());
        Ok(ev)
    }

    /// Rebuild a table from its event log, checking each event is consistent with the state the
    /// log so far implies.
    pub fn replay(events: &[AliasEvent]) -> Result<Self, AliasError> {
        let mut t = Self::new();
        for e in events {
            if e.seq != t.next_seq() || t.live().map(str::to_string) != e.from {
                return Err(AliasError::BadLog(e.seq));
            }
            match e.kind {
                FlipKind::Promote => t.stack.push(e.to.clone()),
                FlipKind::Rollback => {
                    t.stack.pop();
                    if t.live() != Some(e.to.as_str()) {
                        return Err(AliasError::BadLog(e.seq));
                    }
                }
                FlipKind::Retire => {
                    if !e.to.is_empty() {
                        return Err(AliasError::BadLog(e.seq));
                    }
                    t.stack.clear();
                }
            }
            t.log.push(e.clone());
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use chrono::Duration;

    use super::*;

    fn t(n: i64) -> DateTime<Utc> {
        DateTime::<Utc>::UNIX_EPOCH + Duration::minutes(n)
    }

    #[test]
    fn promote_makes_the_release_live_and_keeps_the_old_one_re_pointable() {
        let mut a = AliasTable::new();
        a.promote("r1", "alice", t(1)).unwrap();
        a.promote("r2", "alice", t(2)).unwrap();
        assert_eq!(a.live(), Some("r2"));
        assert_eq!(a.previous(), Some("r1"));
    }

    #[test]
    fn rollback_is_a_flip_not_a_rebuild_and_walks_back() {
        let mut a = AliasTable::new();
        for (minute, r) in (0..).zip(["r1", "r2", "r3"]) {
            a.promote(r, "alice", t(minute)).unwrap();
        }
        let ev = a.rollback("bob", t(10)).unwrap();
        assert_eq!((ev.from.as_deref(), ev.to.as_str()), (Some("r3"), "r2"));
        assert_eq!(a.live(), Some("r2"));
        a.rollback("bob", t(11)).unwrap();
        assert_eq!(a.live(), Some("r1"));
        assert_eq!(
            a.rollback("bob", t(12)),
            Err(AliasError::NothingToRollBackTo)
        );
    }

    #[test]
    fn a_retried_promote_does_not_pollute_history() {
        let mut a = AliasTable::new();
        a.promote("r1", "alice", t(1)).unwrap();
        assert_eq!(
            a.promote("r1", "alice", t(2)),
            Err(AliasError::AlreadyLive("r1".into()))
        );
        assert_eq!(a.log().len(), 1);
    }

    #[test]
    fn promote_after_rollback_starts_a_new_line() {
        let mut a = AliasTable::new();
        for r in ["r1", "r2"] {
            a.promote(r, "alice", t(0)).unwrap();
        }
        a.rollback("bob", t(1)).unwrap();
        a.promote("r3", "alice", t(2)).unwrap();
        assert_eq!(a.live(), Some("r3"));
        assert_eq!(
            a.previous(),
            Some("r1"),
            "r2 was rolled back, not a rollback target"
        );
    }

    #[test]
    fn the_log_alone_rebuilds_the_table() {
        let mut table = AliasTable::new();
        table.promote("r1", "alice", t(1)).unwrap();
        table.promote("r2", "alice", t(2)).unwrap();
        table.rollback("bob", t(3)).unwrap();
        table.promote("r3", "alice", t(4)).unwrap();
        let rebuilt = AliasTable::replay(table.log()).unwrap();
        assert_eq!(table, rebuilt);
    }

    #[test]
    fn a_tampered_log_is_rejected() {
        let mut a = AliasTable::new();
        a.promote("r1", "alice", t(1)).unwrap();
        a.promote("r2", "alice", t(2)).unwrap();
        let mut log = a.log().to_vec();
        log[1].from = Some("rX".into());
        assert_eq!(AliasTable::replay(&log), Err(AliasError::BadLog(2)));
        let mut log = a.log().to_vec();
        log.swap(0, 1);
        assert!(AliasTable::replay(&log).is_err());
    }

    #[test]
    fn retiring_takes_the_alias_out_of_service_and_clears_history() {
        let mut a = AliasTable::new();
        a.promote("r1", "alice", t(1)).unwrap();
        a.promote("r2", "alice", t(2)).unwrap();
        let ev = a.retire("sweeper", t(3)).unwrap();
        assert_eq!(
            (ev.kind, ev.from.as_deref(), ev.to.as_str()),
            (FlipKind::Retire, Some("r2"), "")
        );
        assert_eq!(a.live(), None);
        assert_eq!(
            a.rollback("bob", t(4)),
            Err(AliasError::NothingToRollBackTo)
        );
        assert_eq!(a.retire("sweeper", t(5)), Err(AliasError::NothingToRetire));
        // A later promote starts a fresh line, with no memory of r1/r2.
        a.promote("r3", "alice", t(6)).unwrap();
        assert_eq!(a.previous(), None);
    }

    #[test]
    fn a_retire_replays_and_a_forged_retire_does_not() {
        let mut a = AliasTable::new();
        a.promote("r1", "alice", t(1)).unwrap();
        a.retire("sweeper", t(2)).unwrap();
        a.promote("r2", "alice", t(3)).unwrap();
        assert_eq!(AliasTable::replay(a.log()).unwrap(), a);

        let mut log = a.log().to_vec();
        log[1].to = "r1".into();
        assert!(
            AliasTable::replay(&log).is_err(),
            "a retire that names a release is forged"
        );
    }

    #[test]
    fn empty_release_ids_are_refused() {
        assert_eq!(
            AliasTable::new().promote("", "a", t(0)),
            Err(AliasError::EmptyRelease)
        );
    }
}
