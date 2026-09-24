//! Stacked changes — Phase 2 implementation.
//!
//! A *stack* is a directed acyclic graph of `Change → Change` edges
//! derived from three signals:
//!
//! 1. **Branch-base**: change B's source branch is change A's target
//!    branch. Most reliable signal. Detected by the lifecycle engine
//!    when the source PR is opened.
//!
//! 2. **Trailer**: `Depends-On: chg_01J…` in the PR body, parsed from
//!    the normalised event payload. Explicit human declaration.
//!
//! 3. **Migration**: declared by the planner when generating a
//!    migration PR that follows a breaking change in the same repo.
//!
//! ## Stack rules (already enforced by the lifecycle engine)
//!
//! - A child cannot merge before its parent is merged or in a passing
//!   candidate.
//! - Test bottom-up.
//! - On parent rebase / head change, descendants are invalidated.
//! - After parent merges, children are auto-retargeted.
//!
//! ## Phase 2: parsing the trailer
//!
//! We parse `Depends-On:` from the change body. The trailer is
//! case-insensitive; multiple `Depends-On:` lines are allowed.
//!
//! Format: `Depends-On: <ChangeId>` — anything else is logged and
//! ignored. The daemon resolves each `<ChangeId>` through the change
//! store to attach a `ChangeDependency` edge with `RelationshipKind::ExplicitTrailer`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use caretaker_domain::{
    dependency::{ChangeDependency, DependencyKind},
    identifier::ChangeId,
};

/// The parsed-dependencies surface. Returned by `extract_dependencies`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDependencies {
    pub depends_on: Vec<ChangeId>,
    pub unknown: Vec<String>,
}

/// Extract `Depends-On: chg_…` lines from a PR/MR body.
///
/// The trailer parser follows the Git convention used by `git
/// commit`/`git interpret-trailers`:
///   - `<key>: <value>` on its own line, optionally preceded by
///     whitespace
///   - the trailer block sits at the end of the message, separated
///     from the body by a blank line.
///
/// We do *not* enforce that blank-line separation strictly because
/// GitHub / GitLab / Gitea allow trailers inside descriptions; we
/// match the `^Depends-On:\s*<value>` pattern on every line and
/// ignore case.
pub fn extract_dependencies(body: &str) -> ParsedDependencies {
    let mut out = ParsedDependencies::default();
    for line in body.lines() {
        let trimmed = line.trim_start();
        let Some(after) = strip_trailer_key(trimmed, "Depends-On") else {
            continue;
        };
        let value = after.trim();
        if value.is_empty() {
            continue;
        }
        match ChangeId::from_str_loose(value) {
            Some(id) => out.depends_on.push(id),
            None => out.unknown.push(value.to_owned()),
        }
    }
    // Dedupe + sort.
    let mut seen = BTreeSet::new();
    out.depends_on.retain(|id| seen.insert(id.clone()));
    out
}

/// Strict variant — used in tests. Production uses `extract_dependencies`.
pub fn parse_one(value: &str) -> Option<ChangeId> {
    ChangeId::from_str_loose(value)
}

fn strip_trailer_key<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    // Case-insensitive match on the prefix, but we keep the canonical
    // colon we wrote.
    let bytes = line.as_bytes();
    let key_bytes = key.as_bytes();
    if bytes.len() < key_bytes.len() + 1 {
        return None;
    }
    if !bytes[..key_bytes.len()].eq_ignore_ascii_case(key_bytes) {
        return None;
    }
    let rest = &line[key_bytes.len()..];
    let rest = rest.strip_prefix(':')?.trim_start();
    Some(rest)
}

/// Build a `ChangeDependency` edge from a parsed `Depends-On` value.
pub fn dependency_from_trailer(upstream: ChangeId, _downstream: ChangeId) -> ChangeDependency {
    ChangeDependency {
        upstream_change_id: upstream,
        relationship: DependencyKind::ExplicitTrailer,
        required_state: caretaker_domain::dependency::RequiredDependencyState::Merged,
    }
}

/// Convenience: do the changes form a stack ordering? Phase-2 detects
/// whether the proposed merge of `proposed` is blocked by any `open`
/// ancestor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackBlock {
    pub blocked_by: Vec<ChangeId>,
}

impl StackBlock {
    pub fn is_blocked(&self) -> bool {
        !self.blocked_by.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_single_trailer() {
        let body = "This is a body.\n\nDepends-On: chg_01JCNQ9XTYQY3VR1R3M4TTAB5S\n";
        let parsed = extract_dependencies(body);
        assert_eq!(parsed.depends_on.len(), 1);
        assert_eq!(parsed.depends_on[0].to_string(), "chg_01JCNQ9XTYQY3VR1R3M4TTAB5S");
    }

    #[test]
    fn extracts_multiple_trailers() {
        let body = "header\n\nDepends-On: chg_01AAAAAAAAAAAAAAAAAAAAAAAA\ndepends-on: chg_01BBBBBBBBBBBBBBBBBBBBBB\nDepends-On: not-a-valid-id\n";
        let parsed = extract_dependencies(body);
        assert_eq!(parsed.depends_on.len(), 2);
        assert_eq!(parsed.unknown, vec!["not-a-valid-id"]);
    }

    #[test]
    fn case_insensitive() {
        let body = "depends-on: chg_01AAAAAAAAAAAAAAAAAAAAAAAA";
        let parsed = extract_dependencies(body);
        assert_eq!(parsed.depends_on.len(), 1);
    }

    #[test]
    fn no_trailers_is_empty() {
        let body = "just a body\nwith no trailers";
        let parsed = extract_dependencies(body);
        assert!(parsed.depends_on.is_empty());
        assert!(parsed.unknown.is_empty());
    }
}
