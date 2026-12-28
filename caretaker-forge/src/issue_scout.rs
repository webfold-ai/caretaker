//! Read-only contribution discovery from source-bound forge evidence.
//!
//! Inspired by the contribution-discovery/claim concepts in
//! https://github.com/Ali-Karaki/issue-scout.dev and
//! https://github.com/Sultanast01/issue-scout (MIT). Original Rust code;
//! no upstream source copied. This is not a collector or write capability.
//! Adapters must supply authenticated issue/comment/timeline/policy snapshots
//! and attest complete pagination; change lifecycle snapshots alone are not
//! issue evidence. Never route security-sensitive items through this surface.
use std::collections::BTreeSet;

const MAX_RECORDS: usize = 4096;
const MAX_PAGES: u16 = 128;
const MAX_COMMENT_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub tenant: String,
    pub provider: String,
    pub instance: String,
    pub repository: String,
    pub issue: String,
}
impl Binding {
    fn valid(&self) -> bool {
        [
            &self.tenant,
            &self.provider,
            &self.instance,
            &self.repository,
            &self.issue,
        ]
        .iter()
        .all(|s| id(s))
    }
}
fn id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    Complete,
    Partial,
    RateLimited,
    Unavailable,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub binding: Binding,
    /// Stable adapter-issued observation identifier, not raw comment content.
    pub source_id: String,
    pub observed_at: u64,
    pub pages: u16,
    pub coverage: Coverage,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueState {
    Open,
    Closed,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyState {
    OrdinaryPublicContribution,
    Reserved,
    Protected,
    SecuritySensitive,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Open,
    Draft,
    Merged { at: u64 },
    ClosedUnmerged,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRelation {
    ResolvesIssue,
    MentionOnly,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedChange {
    pub binding: Binding,
    pub source_id: String,
    pub state: LinkState,
    /// Explicitly qualified by the forge, not inferred from arbitrary text.
    pub relation: LinkRelation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorKind {
    Human,
    Maintainer,
    Bot,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimAction {
    Claim,
    Release,
    NonClaim,
    Ambiguous,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimSource {
    Comment,
    Timeline,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimEvent {
    pub binding: Binding,
    pub source_id: String,
    /// Canonical immutable forge actor ID (not display name or mentioned user).
    pub actor_id: String,
    pub actor_kind: ActorKind,
    pub source: ClaimSource,
    /// Provider event time, bounded by the corresponding snapshot.
    pub observed_at: u64,
    pub action: ClaimAction,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueEvidence {
    pub binding: Binding,
    pub issue: Snapshot,
    pub comments: Snapshot,
    pub timeline: Snapshot,
    pub policy: Snapshot,
    pub state: IssueState,
    pub created_at: u64,
    pub policy_state: PolicyState,
    pub assigned_actor_ids: Vec<String>,
    pub links: Vec<LinkedChange>,
    pub claims: Vec<ClaimEvent>,
    /// Explicit repository-maintained beginner/help-wanted label or equivalent.
    /// This is only a readiness hint, not a task complexity or success guarantee.
    pub beginner_hint: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoutStatus {
    LikelyUnclaimed,
    Unavailable,
    Unknown,
    Excluded,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeginnerReadiness {
    BeginnerEstimate,
    NotEstablished,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    CompleteUnclaimedEvidence,
    Closed,
    Assigned,
    OpenLinkedChange,
    MergedAfterIssueCreated,
    ActiveClaim,
    Reserved,
    Protected,
    SecuritySensitive,
    InvalidEvidence,
    IncompleteCoverage,
    RateLimited,
    StaleEvidence,
    AmbiguousClaim,
    AmbiguousLink,
    UnknownState,
    UnknownPolicy,
}
impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompleteUnclaimedEvidence => "complete_unclaimed_evidence",
            Self::Closed => "closed",
            Self::Assigned => "assigned",
            Self::OpenLinkedChange => "open_linked_change",
            Self::MergedAfterIssueCreated => "merged_after_issue_created",
            Self::ActiveClaim => "active_claim",
            Self::Reserved => "reserved",
            Self::Protected => "protected",
            Self::SecuritySensitive => "security_sensitive",
            Self::InvalidEvidence => "invalid_evidence",
            Self::IncompleteCoverage => "incomplete_coverage",
            Self::RateLimited => "rate_limited",
            Self::StaleEvidence => "stale_evidence",
            Self::AmbiguousClaim => "ambiguous_claim",
            Self::AmbiguousLink => "ambiguous_link",
            Self::UnknownState => "unknown_state",
            Self::UnknownPolicy => "unknown_policy",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoutResult {
    pub status: ScoutStatus,
    pub reason: Reason,
    /// Oldest admitted source observation, not the classifier execution time.
    pub source_observed_at: Option<u64>,
    pub beginner_readiness: BeginnerReadiness,
}
fn result(
    status: ScoutStatus,
    reason: Reason,
    source_observed_at: Option<u64>,
    hint: bool,
) -> ScoutResult {
    ScoutResult {
        status,
        reason,
        source_observed_at,
        beginner_readiness: if hint && status == ScoutStatus::LikelyUnclaimed {
            BeginnerReadiness::BeginnerEstimate
        } else {
            BeginnerReadiness::NotEstablished
        },
    }
}

/// Deterministic evaluation with caller-injected UTC epoch seconds and
/// bounded freshness policy. Absence is never free without complete evidence.
pub fn classify(e: &IssueEvidence, now: u64, max_age_seconds: u64) -> ScoutResult {
    use Reason as R;
    use ScoutStatus as S;
    let invalid = || result(S::Unknown, R::InvalidEvidence, None, false);
    if !e.binding.valid()
        || max_age_seconds == 0
        || max_age_seconds > 86_400
        || e.created_at == 0
        || e.created_at > now
        || e.assigned_actor_ids.len() > MAX_RECORDS
        || e.claims.len() > MAX_RECORDS
        || e.links.len() > MAX_RECORDS
        || e.assigned_actor_ids.iter().any(|a| !id(a))
    {
        return invalid();
    }
    let sources = [&e.issue, &e.comments, &e.timeline, &e.policy];
    let mut source_ids = BTreeSet::new();
    if sources.iter().any(|s| {
        s.binding != e.binding
            || !id(&s.source_id)
            || !source_ids.insert(s.source_id.as_str())
            || (s.pages == 0 && s.coverage == Coverage::Complete)
            || s.pages > MAX_PAGES
            || s.observed_at < e.created_at
            || s.observed_at > now
    }) {
        return invalid();
    }
    let observed = sources.iter().map(|s| s.observed_at).min();
    let out = |status, reason| result(status, reason, observed, e.beginner_hint);

    // Policy exclusions are intentionally evaluated before availability.
    if e.policy_state == PolicyState::SecuritySensitive {
        return out(S::Excluded, R::SecuritySensitive);
    }
    if e.policy_state == PolicyState::Protected {
        return out(S::Excluded, R::Protected);
    }
    if e.policy_state == PolicyState::Reserved {
        return out(S::Unavailable, R::Reserved);
    }
    if sources.iter().any(|s| s.coverage == Coverage::RateLimited) {
        return out(S::Unknown, R::RateLimited);
    }
    if sources.iter().any(|s| s.coverage != Coverage::Complete) {
        return out(S::Unknown, R::IncompleteCoverage);
    }
    if sources
        .iter()
        .any(|s| now - s.observed_at > max_age_seconds)
    {
        return out(S::Unknown, R::StaleEvidence);
    }
    if e.policy_state != PolicyState::OrdinaryPublicContribution {
        return out(S::Unknown, R::UnknownPolicy);
    }
    if e.state == IssueState::Closed {
        return out(S::Unavailable, R::Closed);
    }
    if e.state != IssueState::Open {
        return out(S::Unknown, R::UnknownState);
    }
    if !e.assigned_actor_ids.is_empty() {
        return out(S::Unavailable, R::Assigned);
    }

    let mut links = BTreeSet::new();
    let mut ambiguous_link = false;
    for l in &e.links {
        if l.binding != e.binding || !id(&l.source_id) || !links.insert(l.source_id.as_str()) {
            return invalid();
        }
        if let LinkState::Merged { at } = l.state {
            if at == 0 || at > e.timeline.observed_at {
                return invalid();
            }
            if at < e.created_at {
                continue;
            } // old historical PR, not this issue.
        }
        if l.relation == LinkRelation::MentionOnly || l.state == LinkState::ClosedUnmerged {
            continue;
        }
        if l.relation != LinkRelation::ResolvesIssue {
            ambiguous_link = true;
            continue;
        }
        match l.state {
            LinkState::Open | LinkState::Draft => return out(S::Unavailable, R::OpenLinkedChange),
            LinkState::Merged { .. } => return out(S::Unavailable, R::MergedAfterIssueCreated),
            LinkState::Unknown => ambiguous_link = true,
            LinkState::ClosedUnmerged => {}
        }
    }
    if ambiguous_link {
        return out(S::Unknown, R::AmbiguousLink);
    }

    let mut event_ids = BTreeSet::new();
    let mut events: Vec<&ClaimEvent> = e.claims.iter().collect();
    if events.iter().any(|c| {
        c.binding != e.binding
            || !id(&c.source_id)
            || !id(&c.actor_id)
            || !event_ids.insert(c.source_id.as_str())
            || c.observed_at < e.created_at
            || c.observed_at
                > match c.source {
                    ClaimSource::Comment => e.comments.observed_at,
                    ClaimSource::Timeline => e.timeline.observed_at,
                }
    }) {
        return invalid();
    }
    events.sort_unstable_by(|a, b| {
        a.observed_at
            .cmp(&b.observed_at)
            .then(a.source_id.cmp(&b.source_id))
    });
    let mut active = BTreeSet::new();
    let mut previous: Option<&ClaimEvent> = None;
    let mut ambiguous_claim = false;
    // Equal-time opposed claims by the same actor do not have established order.
    // An ordered provider event sequence can be represented by distinct times;
    // otherwise refuse availability, rather than break a tie by arbitrary ID.
    let mut timestamp_actions = BTreeSet::new();
    for c in events {
        if previous.is_some_and(|p| p.observed_at != c.observed_at) {
            timestamp_actions.clear();
        }
        previous = Some(c);
        if c.action == ClaimAction::NonClaim {
            continue;
        }
        if !matches!(c.actor_kind, ActorKind::Human | ActorKind::Maintainer) {
            if c.actor_kind == ActorKind::Unknown || c.action != ClaimAction::Release {
                ambiguous_claim = true;
            }
            continue; // bot/unknown never releases a human claim.
        }
        match c.action {
            ClaimAction::Claim => {
                if timestamp_actions.contains(&(c.actor_id.as_str(), false)) {
                    ambiguous_claim = true;
                }
                timestamp_actions.insert((c.actor_id.as_str(), true));
                active.insert(c.actor_id.as_str());
            }
            ClaimAction::Release => {
                if timestamp_actions.contains(&(c.actor_id.as_str(), true)) {
                    ambiguous_claim = true;
                }
                timestamp_actions.insert((c.actor_id.as_str(), false));
                active.remove(c.actor_id.as_str());
            }
            ClaimAction::Ambiguous => ambiguous_claim = true,
            ClaimAction::NonClaim => {}
        }
    }
    if !active.is_empty() {
        return out(S::Unavailable, R::ActiveClaim);
    }
    if ambiguous_claim {
        return out(S::Unknown, R::AmbiguousClaim);
    }
    out(S::LikelyUnclaimed, R::CompleteUnclaimedEvidence)
}

/// Conservative comment normalizer. Only explicit standalone first-person
/// forms are accepted. Arbitrary prose is never trusted to release an actor.
/// Unknown authored content stays ambiguous, even when it might be harmless.
/// Quoted code/offers are not claims. Caller owns source/actor binding and
/// comment pagination; this helper does not inspect live forges.
pub fn normalize_comment(actor: ActorKind, body: &str) -> ClaimAction {
    use ClaimAction as A;
    if body.len() > MAX_COMMENT_BYTES || body.contains('\0') {
        return A::Ambiguous;
    }
    if actor == ActorKind::Bot {
        return A::NonClaim;
    }
    if actor == ActorKind::Unknown {
        return A::Ambiguous;
    }
    let mut fence: Option<char> = None;
    let mut authored = Vec::new();
    for line in body.lines() {
        if line.starts_with("    ") || line.starts_with('\t') {
            continue;
        }
        let s = line.trim();
        if let Some(delimiter) = fence {
            if s.starts_with(if delimiter == '\x60' {
                "\x60\x60\x60"
            } else {
                "~~~"
            }) {
                fence = None;
            }
            continue;
        }
        if s.starts_with("\x60\x60\x60") {
            fence = Some('\x60');
            continue;
        }
        if s.starts_with("~~~") {
            fence = Some('~');
            continue;
        }
        if s.starts_with('>') || s.is_empty() {
            continue;
        }
        authored.push(s);
    }
    if fence.is_some() {
        return A::Ambiguous;
    }
    if authored.is_empty() {
        return A::NonClaim;
    }
    if authored.len() != 1 {
        return A::Ambiguous;
    }
    let s = authored[0].to_ascii_lowercase();
    let s = s.trim_end_matches(['.', '!', '?']);
    match s {
        "/take"
        | "/claim"
        | "i am working on this"
        | "i'm working on this"
        | "i will work on this"
        | "i'll work on this"
        | "i'd like to work on this"
        | "i would like to work on this"
        | "please assign me"
        | "can i work on this"
        | "can you assign this to me"
        | "can i take this" => A::Claim,
        "/release"
        | "i no longer want to work on this"
        | "i'm no longer working on this"
        | "i am no longer working on this"
        | "i am releasing my claim"
        | "i'm releasing my claim"
        | "please unassign me" => A::Release,
        "thanks" | "thank you" => A::NonClaim,
        "this is available" | "anyone can take this" | "feel free to work on this"
            if actor == ActorKind::Maintainer =>
        {
            A::NonClaim
        }
        _ => A::Ambiguous,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 10_000;
    fn evidence() -> IssueEvidence {
        let b = Binding {
            tenant: "t".into(),
            provider: "forge".into(),
            instance: "example".into(),
            repository: "repo".into(),
            issue: "7".into(),
        };
        let snap = |name: &str| Snapshot {
            binding: b.clone(),
            source_id: name.into(),
            observed_at: NOW - 10,
            pages: 1,
            coverage: Coverage::Complete,
        };
        IssueEvidence {
            binding: b.clone(),
            issue: snap("i"),
            comments: snap("c"),
            timeline: snap("t"),
            policy: snap("p"),
            state: IssueState::Open,
            created_at: 9000,
            policy_state: PolicyState::OrdinaryPublicContribution,
            assigned_actor_ids: vec![],
            links: vec![],
            claims: vec![],
            beginner_hint: true,
        }
    }
    fn claim(
        e: &IssueEvidence,
        actor: &str,
        n: &str,
        t: u64,
        action: ClaimAction,
        kind: ActorKind,
    ) -> ClaimEvent {
        ClaimEvent {
            binding: e.binding.clone(),
            source_id: n.into(),
            actor_id: actor.into(),
            actor_kind: kind,
            source: ClaimSource::Comment,
            observed_at: t,
            action,
        }
    }
    fn link(e: &IssueEvidence, state: LinkState, relation: LinkRelation) -> LinkedChange {
        LinkedChange {
            binding: e.binding.clone(),
            source_id: "pr".into(),
            state,
            relation,
        }
    }
    fn reason(e: &IssueEvidence) -> Reason {
        classify(e, NOW, 120).reason
    }
    #[test]
    fn only_complete_fresh_evidence_allows_likely_free() {
        let mut e = evidence();
        let r = classify(&e, NOW, 120);
        assert_eq!(r.status, ScoutStatus::LikelyUnclaimed);
        assert_eq!(r.beginner_readiness, BeginnerReadiness::BeginnerEstimate);
        assert_eq!(r.source_observed_at, Some(9990));
        e.comments.coverage = Coverage::Partial;
        assert_eq!(reason(&e), Reason::IncompleteCoverage);
        e.comments.coverage = Coverage::RateLimited;
        assert_eq!(reason(&e), Reason::RateLimited);
        e.comments.coverage = Coverage::Complete;
        e.timeline.observed_at = 9500;
        assert_eq!(reason(&e), Reason::StaleEvidence);
    }
    #[test]
    fn source_scope_time_and_bounds_fail_closed() {
        let mut e = evidence();
        e.comments.binding.issue = "another".into();
        assert_eq!(reason(&e), Reason::InvalidEvidence);
        let mut e = evidence();
        e.comments.observed_at = NOW + 1;
        assert_eq!(reason(&e), Reason::InvalidEvidence);
        let mut e = evidence();
        e.comments.pages = 129;
        assert_eq!(reason(&e), Reason::InvalidEvidence);
        let mut e = evidence();
        e.timeline.source_id = e.issue.source_id.clone();
        assert_eq!(reason(&e), Reason::InvalidEvidence);
    }
    #[test]
    fn policy_state_and_assignment_are_not_free() {
        let mut e = evidence();
        e.policy_state = PolicyState::SecuritySensitive;
        assert_eq!(classify(&e, NOW, 120).status, ScoutStatus::Excluded);
        e.policy_state = PolicyState::Protected;
        assert_eq!(reason(&e), Reason::Protected);
        e.policy_state = PolicyState::Reserved;
        assert_eq!(reason(&e), Reason::Reserved);
        e.policy_state = PolicyState::Unknown;
        assert_eq!(reason(&e), Reason::UnknownPolicy);
        e.policy_state = PolicyState::OrdinaryPublicContribution;
        e.assigned_actor_ids.push("actor".into());
        assert_eq!(reason(&e), Reason::Assigned);
        e.assigned_actor_ids.clear();
        e.state = IssueState::Closed;
        assert_eq!(reason(&e), Reason::Closed);
    }
    #[test]
    fn only_actual_open_or_newly_merged_link_blocks() {
        let mut e = evidence();
        for (state, relation, expected) in [
            (
                LinkState::Merged { at: 8999 },
                LinkRelation::ResolvesIssue,
                Reason::CompleteUnclaimedEvidence,
            ),
            (
                LinkState::Merged { at: 9000 },
                LinkRelation::ResolvesIssue,
                Reason::MergedAfterIssueCreated,
            ),
            (
                LinkState::Open,
                LinkRelation::ResolvesIssue,
                Reason::OpenLinkedChange,
            ),
            (
                LinkState::Draft,
                LinkRelation::ResolvesIssue,
                Reason::OpenLinkedChange,
            ),
            (
                LinkState::Open,
                LinkRelation::MentionOnly,
                Reason::CompleteUnclaimedEvidence,
            ),
            (
                LinkState::ClosedUnmerged,
                LinkRelation::ResolvesIssue,
                Reason::CompleteUnclaimedEvidence,
            ),
            (
                LinkState::Open,
                LinkRelation::Unknown,
                Reason::AmbiguousLink,
            ),
        ] {
            e.links = vec![link(&e, state, relation)];
            assert_eq!(reason(&e), expected);
        }
    }
    #[test]
    fn claims_release_only_same_actor_and_bot_cannot_clear() {
        let mut e = evidence();
        e.claims = vec![
            claim(&e, "a", "1", 9100, ClaimAction::Claim, ActorKind::Human),
            claim(&e, "b", "2", 9200, ClaimAction::Release, ActorKind::Human),
            claim(&e, "a", "3", 9300, ClaimAction::Release, ActorKind::Bot),
        ];
        assert_eq!(reason(&e), Reason::ActiveClaim);
        e.claims.push(claim(
            &e,
            "a",
            "4",
            9400,
            ClaimAction::Release,
            ActorKind::Human,
        ));
        assert_eq!(reason(&e), Reason::CompleteUnclaimedEvidence);
    }
    #[test]
    fn equal_time_opposed_claim_and_ambiguous_prose_unknown() {
        let mut e = evidence();
        e.claims = vec![
            claim(&e, "a", "1", 9100, ClaimAction::Claim, ActorKind::Human),
            claim(&e, "a", "2", 9100, ClaimAction::Release, ActorKind::Human),
        ];
        assert_eq!(reason(&e), Reason::AmbiguousClaim);
        e.claims = vec![claim(
            &e,
            "a",
            "1",
            9100,
            ClaimAction::Ambiguous,
            ActorKind::Human,
        )];
        assert_eq!(reason(&e), Reason::AmbiguousClaim);
    }
    #[test]
    fn normalizer_explicit_claims_release_and_exclusions() {
        use ClaimAction::*;
        assert_eq!(normalize_comment(ActorKind::Human, "/take"), Claim);
        assert_eq!(
            normalize_comment(ActorKind::Human, "Can I work on this?"),
            Claim
        );
        assert_eq!(
            normalize_comment(ActorKind::Human, "Please assign me!"),
            Claim
        );
        assert_eq!(normalize_comment(ActorKind::Human, "/release"), Release);
        assert_eq!(normalize_comment(ActorKind::Bot, "/release"), NonClaim);
        assert_eq!(
            normalize_comment(ActorKind::Maintainer, "Feel free to work on this."),
            NonClaim
        );
        assert_eq!(
            normalize_comment(ActorKind::Human, "> /take\n> /release"),
            NonClaim
        );
        assert_eq!(
            normalize_comment(ActorKind::Human, "\x60\x60\x60\n/take\n\x60\x60\x60"),
            NonClaim
        );
        assert_eq!(
            normalize_comment(ActorKind::Human, "@other releases the claim"),
            Ambiguous
        );
        assert_eq!(
            normalize_comment(ActorKind::Human, "I might work on this"),
            Ambiguous
        );
        assert_eq!(
            normalize_comment(ActorKind::Human, "\x60\x60\x60\n/take"),
            Ambiguous
        );
    }
    #[test]
    fn empty_partial_page_and_timeline_provenance() {
        let mut e = evidence();
        e.comments.pages = 0;
        e.comments.coverage = Coverage::RateLimited;
        assert_eq!(reason(&e), Reason::RateLimited);
        e.comments.pages = 1;
        e.comments.coverage = Coverage::Complete;
        e.timeline.observed_at = 9950;
        let mut c = claim(&e, "a", "ev", 9980, ClaimAction::Claim, ActorKind::Human);
        c.source = ClaimSource::Timeline;
        e.claims = vec![c];
        assert_eq!(reason(&e), Reason::InvalidEvidence);
        e.claims[0].observed_at = 9940;
        assert_eq!(reason(&e), Reason::ActiveClaim);
        e.claims[0].actor_kind = ActorKind::Unknown;
        e.claims[0].action = ClaimAction::Release;
        assert_eq!(reason(&e), Reason::AmbiguousClaim);
    }
}
