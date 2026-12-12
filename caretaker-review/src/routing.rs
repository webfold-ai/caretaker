//! Review routing from review stamps.
//!
//! The ranking mirrors PostHog/stamphog's "stamps given" leaderboard (MIT; see NOTICE and
//! `caretaker_domain::stamp`), turned from a scoreboard into a routing input: who has recently
//! approved changes in this repository, so a new change can be offered to reviewers who actually
//! review. It is ADVISORY: it suggests reviewers, it never approves, never satisfies a required
//! review and never authorises a merge.

use std::collections::{BTreeMap, BTreeSet};

use caretaker_domain::stamp::{ReviewStamp, StampAction, StampActor};
use caretaker_domain::ChangeId;
use chrono::{DateTime, Utc};

/// One reviewer's standing over a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewerStanding {
    pub reviewer: StampActor,
    /// Distinct changes this reviewer stamped (and did not withdraw) inside the window.
    pub changes_stamped: usize,
    /// The most recent stamp inside the window.
    pub last_stamp_at: DateTime<Utc>,
}

/// Rank reviewers by the stamps they gave at or after `since`.
///
/// Rules: the latest record per dedupe key wins, so a withdrawn stamp does not count; a reviewer
/// counts once per change however many emoji they used (stamphog counted every reaction; one
/// change stamped five ways is still one review); self-stamps (giver == requester) are ignored.
/// Order: more changes stamped first, then the most recent stamp, then the reviewer name, so the
/// order is total and deterministic.
pub fn rank_reviewers(stamps: &[ReviewStamp], since: DateTime<Utc>) -> Vec<ReviewerStanding> {
    let mut latest: BTreeMap<String, &ReviewStamp> = BTreeMap::new();
    for s in stamps {
        let key = s.dedupe_key();
        match latest.get(&key) {
            Some(prev) if prev.occurred_at > s.occurred_at => {}
            _ => {
                latest.insert(key, s);
            }
        }
    }
    let mut per: BTreeMap<StampActor, (BTreeSet<ChangeId>, DateTime<Utc>)> = BTreeMap::new();
    for s in latest.values() {
        if s.action != StampAction::Given || s.occurred_at < since {
            continue;
        }
        if s.requester.as_ref() == Some(&s.giver) {
            continue;
        }
        let e = per
            .entry(s.giver.clone())
            .or_insert_with(|| (BTreeSet::new(), s.occurred_at));
        e.0.insert(s.change_id.clone());
        if s.occurred_at > e.1 {
            e.1 = s.occurred_at;
        }
    }
    let mut out: Vec<ReviewerStanding> = per
        .into_iter()
        .map(|(reviewer, (changes, last))| ReviewerStanding {
            reviewer,
            changes_stamped: changes.len(),
            last_stamp_at: last,
        })
        .collect();
    out.sort_by(|a, b| {
        b.changes_stamped
            .cmp(&a.changes_stamped)
            .then(b.last_stamp_at.cmp(&a.last_stamp_at))
            .then(a.reviewer.cmp(&b.reviewer))
    });
    out
}

/// Up to `n` reviewers to offer a change to, best first, never its own author.
pub fn suggest_reviewers(
    ranking: &[ReviewerStanding],
    author: Option<&StampActor>,
    n: usize,
) -> Vec<StampActor> {
    ranking
        .iter()
        .filter(|r| Some(&r.reviewer) != author)
        .take(n)
        .map(|r| r.reviewer.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::stamp::{StampEmoji, StampSource};
    use caretaker_domain::RepositoryId;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_700_000_000 + secs, 0).unwrap()
    }

    fn actor(s: &str) -> StampActor {
        StampActor::new(s).unwrap()
    }

    fn st(change: &str, giver: &str, author: &str, emoji: &str, action: StampAction, t: i64) -> ReviewStamp {
        ReviewStamp {
            change_id: ChangeId(format!("chg_{change}")),
            repository_id: RepositoryId("repo_1".into()),
            giver: actor(giver),
            requester: Some(actor(author)),
            source: StampSource::ChatReaction {
                emoji: StampEmoji::parse(emoji).unwrap(),
            },
            action,
            head_sha: None,
            occurred_at: at(t),
        }
    }

    #[test]
    fn counts_distinct_changes_not_reactions() {
        let s = vec![
            st("a", "alice", "carol", "stamp", StampAction::Given, 1),
            st("a", "alice", "carol", "lgtm", StampAction::Given, 2),
            st("a", "alice", "carol", "check", StampAction::Given, 3),
            st("b", "bob", "carol", "stamp", StampAction::Given, 4),
            st("c", "bob", "carol", "stamp", StampAction::Given, 5),
        ];
        let r = rank_reviewers(&s, at(0));
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].reviewer, actor("bob"));
        assert_eq!(r[0].changes_stamped, 2);
        assert_eq!(r[1].reviewer, actor("alice"));
        assert_eq!(r[1].changes_stamped, 1);
    }

    #[test]
    fn a_withdrawn_stamp_does_not_count_and_order_of_input_does_not_matter() {
        let mut s = vec![
            st("a", "alice", "carol", "stamp", StampAction::Withdrawn, 9),
            st("a", "alice", "carol", "stamp", StampAction::Given, 1),
        ];
        assert!(rank_reviewers(&s, at(0)).is_empty());
        s.reverse();
        assert!(rank_reviewers(&s, at(0)).is_empty());
        // re-given after the withdrawal counts again
        s.push(st("a", "alice", "carol", "stamp", StampAction::Given, 12));
        assert_eq!(rank_reviewers(&s, at(0)).len(), 1);
    }

    #[test]
    fn window_and_self_stamps_are_excluded() {
        let s = vec![
            st("a", "alice", "carol", "stamp", StampAction::Given, 1),
            st("b", "dave", "dave", "stamp", StampAction::Given, 50),
            st("c", "erin", "carol", "stamp", StampAction::Given, 100),
        ];
        let r = rank_reviewers(&s, at(10));
        assert_eq!(
            r.iter().map(|x| x.reviewer.as_str()).collect::<Vec<_>>(),
            vec!["erin"]
        );
    }

    #[test]
    fn ties_break_on_recency_then_name_and_author_is_never_suggested() {
        let s = vec![
            st("a", "zed", "carol", "stamp", StampAction::Given, 5),
            st("b", "amy", "carol", "stamp", StampAction::Given, 5),
            st("c", "bea", "carol", "stamp", StampAction::Given, 9),
        ];
        let r = rank_reviewers(&s, at(0));
        assert_eq!(
            r.iter().map(|x| x.reviewer.as_str()).collect::<Vec<_>>(),
            vec!["bea", "amy", "zed"]
        );
        let sug = suggest_reviewers(&r, Some(&actor("bea")), 2);
        assert_eq!(sug, vec![actor("amy"), actor("zed")]);
        assert!(suggest_reviewers(&r, None, 0).is_empty());
    }
}
