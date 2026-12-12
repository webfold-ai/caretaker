//! Review stamps: who approved which change, recorded as data.
//!
//! A *stamp* is an approval signal given to a change, either by the forge itself (a submitted
//! review with the verdict "approved") or outside it (a reaction with an approval emoji on the
//! message that links the change). The signal, its normalisation and the emoji vocabulary are taken
//! from PostHog/stamphog (MIT, Copyright (c) 2025 PostHog Inc.), read at commit
//! f29ec51055f42f45f24370b5092119cf1e4fb4ca (`convex/slack.ts`, `convex/stamps.ts`); see NOTICE.
//! No stamphog source is included: the Convex application, the Slack bot and the leaderboard UI
//! are not taken, and the emoji table below holds names only (stamphog's image URLs name a
//! specific chat workspace and are left out).
//!
//! A stamp is ADVISORY. It is evidence of who looked at a change and a ranking input for review
//! routing; it never satisfies a required review and never grants merge authority (AGENTS.md: "Do
//! not give AI agents merge authority"; the required-review state stays `ReviewState` driven by
//! `ApprovalGrant`). `ReviewStamp::to_evidence` therefore produces `EvidenceStatus::Neutral`,
//! which `EvidenceStatus::counts_as_passed` rejects.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::evaluation::{EvaluationSubject, ProfileId};
use crate::evidence::{Conclusion, Evidence, EvidenceKind, EvidenceStatus, ProducerIdentity};
use crate::identifier::{ChangeId, EvidenceId, GitSha, RepositoryId};

/// The approval emoji vocabulary, as stamphog tracks it at the commit named in the module doc
/// (`STAMP_EMOJIS` in `convex/slack.ts`). That table holds 20 names; stamphog's README says "19
/// tracked variants", which does not match its own code. The code is what is taken.
pub const STAMP_EMOJI_NAMES: [&str; 20] = [
    "stamp",
    "stampstamp",
    "approved_stamp",
    "rubberstamp",
    "fixed-stamp",
    "kirby-stamp",
    "party-rubber-stamp",
    "turbo-stamp",
    "sloth-zootopia-stamp",
    "bufo-fastest-stamp-in-the-west",
    "please-sir-i-want-some-more-stamp",
    "lgtm",
    "lgtm2",
    "bufo-lgtm",
    "check",
    "gold_check",
    "cowboy-check",
    "done",
    "white_check_mark",
    "heavy_check_mark",
];

/// Normalise an emoji name the way stamphog does (`normalizeEmoji`): drop every `:`, trim, lower-case.
pub fn normalize_emoji(raw: &str) -> String {
    raw.replace(':', "").trim().to_lowercase()
}

/// One approval emoji from [`STAMP_EMOJI_NAMES`]. Construction is the membership check, so a
/// `StampEmoji` is always a tracked variant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StampEmoji(String);

impl StampEmoji {
    /// `Some` when `raw`, normalised, is a tracked approval emoji; `None` for any other reaction
    /// (stamphog's `emoji_not_tracked`).
    pub fn parse(raw: &str) -> Option<Self> {
        let n = normalize_emoji(raw);
        STAMP_EMOJI_NAMES.contains(&n.as_str()).then_some(Self(n))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for StampEmoji {
    type Error = StampError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or(StampError::UntrackedEmoji(value))
    }
}

impl From<StampEmoji> for String {
    fn from(value: StampEmoji) -> Self {
        value.0
    }
}

/// A participant named by the system that observed the stamp: a forge login or a chat user id.
/// Restricted to `[A-Za-z0-9._@+-]` (1..=128 chars), the same alphabet as `HumanId`, so it is safe
/// in logs, labels and SQL parameters. It is NOT an authenticated principal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StampActor(String);

impl StampActor {
    pub fn new(handle: &str) -> Result<Self, StampError> {
        let ok = !handle.is_empty()
            && handle.len() <= 128
            && handle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | '-'));
        if ok {
            Ok(Self(handle.to_owned()))
        } else {
            Err(StampError::InvalidActor(handle.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for StampActor {
    type Error = StampError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<StampActor> for String {
    fn from(value: StampActor) -> Self {
        value.0
    }
}

/// Where the approval signal was observed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum StampSource {
    /// The forge's own review with the verdict "approved".
    ForgeApproval,
    /// A reaction with a tracked approval emoji on a chat message that links the change.
    ChatReaction { emoji: StampEmoji },
}

impl StampSource {
    /// The stable source label (stamphog's `source` column: `slack:reaction:<emoji>`).
    pub fn label(&self) -> String {
        match self {
            Self::ForgeApproval => "forge:approval".to_owned(),
            Self::ChatReaction { emoji } => format!("chat:reaction:{}", emoji.as_str()),
        }
    }
}

/// Whether the stamp was given or withdrawn. Records are append-only: a removed reaction is a
/// `Withdrawn` record with the same `dedupe_key`, never a delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StampAction {
    Given,
    Withdrawn,
}

/// One stamp event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewStamp {
    pub change_id: ChangeId,
    pub repository_id: RepositoryId,
    /// Who gave the stamp (stamphog: the user who added the reaction).
    pub giver: StampActor,
    /// The author of the change, when known (stamphog: the author of the reacted message).
    pub requester: Option<StampActor>,
    pub source: StampSource,
    pub action: StampAction,
    /// The head commit the stamp was given against, when the observer knows it. A stamp on an
    /// older head is still recorded; routing decides how much an old stamp is worth.
    pub head_sha: Option<GitSha>,
    pub occurred_at: DateTime<Utc>,
}

impl ReviewStamp {
    /// The idempotency key: one stamp per (change, giver, source). Re-ingesting the same reaction
    /// (a webhook replay or a backfill) maps to the same key; a withdrawal shares the key of what
    /// it withdraws.
    pub fn dedupe_key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.change_id,
            self.giver.as_str(),
            self.source.label()
        )
    }

    /// The record as caretaker evidence against `subject`. Status is always `Neutral`: a stamp
    /// is a signal, not a check, so it can never count as passed (see the module doc).
    pub fn to_evidence(
        &self,
        subject: EvaluationSubject,
        producer: ProducerIdentity,
        profile_id: ProfileId,
    ) -> Evidence {
        let mut labels = BTreeMap::new();
        labels.insert("stamp.giver".to_owned(), self.giver.as_str().to_owned());
        if let Some(r) = &self.requester {
            labels.insert("stamp.requester".to_owned(), r.as_str().to_owned());
        }
        labels.insert("stamp.source".to_owned(), self.source.label());
        labels.insert(
            "stamp.action".to_owned(),
            match self.action {
                StampAction::Given => "given",
                StampAction::Withdrawn => "withdrawn",
            }
            .to_owned(),
        );
        labels.insert("stamp.dedupe_key".to_owned(), self.dedupe_key());
        if let Some(sha) = &self.head_sha {
            labels.insert("stamp.head_sha".to_owned(), sha.to_string());
        }
        Evidence {
            id: EvidenceId::generate(),
            subject,
            producer,
            profile_id,
            kind: EvidenceKind::ReviewStamp,
            status: EvidenceStatus::Neutral,
            conclusion: Some(Conclusion::Neutral),
            started_at: self.occurred_at,
            completed_at: Some(self.occurred_at),
            artifacts: Vec::new(),
            summary: format!(
                "{} {} by {}",
                self.source.label(),
                match self.action {
                    StampAction::Given => "given",
                    StampAction::Withdrawn => "withdrawn",
                },
                self.giver.as_str()
            ),
            details_url: None,
            attestation: None,
            labels,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StampError {
    #[error("not a tracked approval emoji: {0:?}")]
    UntrackedEmoji(String),
    #[error("stamp actor must be 1..=128 chars of [A-Za-z0-9._@+-]: {0:?}")]
    InvalidActor(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vocabulary_is_the_measured_twenty_and_unique() {
        let mut v = STAMP_EMOJI_NAMES.to_vec();
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), 20);
        for name in STAMP_EMOJI_NAMES {
            assert_eq!(normalize_emoji(name), name, "{name} must already be normalised");
        }
    }

    #[test]
    fn parse_normalises_like_stamphog() {
        assert_eq!(
            StampEmoji::parse(":LGTM:").map(String::from).as_deref(),
            Some("lgtm")
        );
        assert_eq!(
            StampEmoji::parse("  :white_check_mark: ")
                .map(String::from)
                .as_deref(),
            Some("white_check_mark")
        );
        assert!(StampEmoji::parse(":thumbsup:").is_none());
        assert!(StampEmoji::parse("").is_none());
    }

    #[test]
    fn serde_refuses_an_untracked_emoji() {
        let ok: Result<StampEmoji, _> = serde_json::from_str("\"rubberstamp\"");
        assert!(ok.is_ok());
        let bad: Result<StampEmoji, _> = serde_json::from_str("\"tada\"");
        assert!(bad.is_err());
    }

    #[test]
    fn actor_alphabet_is_enforced() {
        assert!(StampActor::new("U0123ABC").is_ok());
        assert!(StampActor::new("octo-cat").is_ok());
        assert!(StampActor::new("").is_err());
        assert!(StampActor::new("a b").is_err());
        assert!(StampActor::new("x/../y").is_err());
    }

    fn stamp(action: StampAction) -> ReviewStamp {
        ReviewStamp {
            change_id: ChangeId("chg_1".into()),
            repository_id: RepositoryId("repo_1".into()),
            giver: StampActor::new("alice").unwrap(),
            requester: Some(StampActor::new("bob").unwrap()),
            source: StampSource::ChatReaction {
                emoji: StampEmoji::parse("stamp").unwrap(),
            },
            action,
            head_sha: None,
            occurred_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
        }
    }

    #[test]
    fn withdrawal_shares_the_key_of_what_it_withdraws() {
        assert_eq!(
            stamp(StampAction::Given).dedupe_key(),
            stamp(StampAction::Withdrawn).dedupe_key()
        );
        assert_eq!(
            stamp(StampAction::Given).dedupe_key(),
            "chg_1|alice|chat:reaction:stamp"
        );
    }

    #[test]
    fn evidence_is_neutral_and_never_counts_as_passed() {
        let subject = EvaluationSubject {
            repository_id: RepositoryId("repo_1".into()),
            head_sha: GitSha::new("4fe2b0c"),
            base_sha: GitSha::new("3c5e8ca"),
            patch_id: crate::identifier::PatchId::generate(),
            policy_digest: crate::digest::Digest::sha256_hex("a"),
            profile_digest: crate::digest::Digest::sha256_hex("b"),
            environment: None,
        };
        let e = stamp(StampAction::Given).to_evidence(
            subject,
            ProducerIdentity {
                name: "caretaker-review".into(),
                version: None,
                config_digest: None,
            },
            ProfileId("review".into()),
        );
        assert_eq!(e.kind, EvidenceKind::ReviewStamp);
        assert_eq!(e.status, EvidenceStatus::Neutral);
        assert!(!e.status.counts_as_passed());
        assert_eq!(e.labels.get("stamp.giver").map(String::as_str), Some("alice"));
        assert_eq!(
            e.labels.get("stamp.source").map(String::as_str),
            Some("chat:reaction:stamp")
        );
    }
}
