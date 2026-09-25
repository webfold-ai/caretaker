//! Auto-merge policy evaluation.
//!
//! The `AutoMerge` bundle carries an allow-list and a deny-list of
//! rules. Each rule is a small JSON document that matches a subset of
//! updates. `AutoMergeEvaluator` walks an update through both lists and
//! returns the verdict.
//!
//! Tier-classification is the load-bearing knob: a rule with
//! `repository_tiers: ["tier-0"]` only matches Tier-0 repos. A rule
//! without `repository_tiers` matches every tier. The deny-list is
//! evaluated first and short-circuits on a hit (the architecture rule
//! "deny before allow" — a single Tier-0 deny trumps every allow).
//!
//! Threat model:
//! - A repo that is *misclassified* as Tier-3 gets looser rules. The
//!   classifier runs at inventory time, before any policy is loaded,
//!   so a forge adapter that lies about its own repo gets caught by
//!   the inventory tier, not the policy.
//! - A rule with `advisory_severity_at_or_above` set only matches when
//!   an advisory at or above that severity is in play. Used for the
//!   "merge urgent security updates even on Tier-0" override.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use caretaker_inventory::Criticality;

/// Tier label strings (matches `caretaker_inventory::Criticality::as_str`).
const TIER_0: &str = "tier-0";
const TIER_1: &str = "tier-1";
const TIER_2: &str = "tier-2";
const TIER_3: &str = "tier-3";

/// One auto-merge rule (allow-list or deny-list entry).
///
/// JSON-friendly mirror of the in-memory `AutoMergeRule`; we keep
/// `&str`-typed fields so the evaluator can run against the live
/// `PolicyData` without serialising back and forth.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Rule {
    /// What kind of update this rule applies to: `"patch"`,
    /// `"minor"`, `"major"`, `"security"`, `"toolchain"`. Empty = all.
    #[serde(default)]
    pub update_types: Vec<String>,
    /// Match a specific dependency role (`"runtime"`, `"build"`,
    /// `"dev"`). Empty = all.
    #[serde(default)]
    pub dependency_roles: Vec<String>,
    /// Match a repository tier (one of `tier-0`..`tier-3`). Empty =
    /// all tiers.
    #[serde(default)]
    pub repository_tiers: Vec<String>,
    /// Match updates with an advisory at or above this severity
    /// (`"low"`, `"medium"`, `"high"`, `"critical"`). `None` =
    /// no severity constraint.
    #[serde(default)]
    pub advisory_severity_at_or_above: Option<String>,
    /// Whether the merge may be a direct commit (vs a PR). `None`
    /// means no preference.
    #[serde(default)]
    pub direct: Option<bool>,
}

/// What an update looks like to the evaluator. Constructed by the
/// planner from a `PlanUpdate` + the `RepositoryClassification` it
/// targets.
#[derive(Debug, Clone)]
pub struct UpdateRequest<'a> {
    /// "patch" | "minor" | "major" | "security" | "toolchain"
    pub update_type: &'a str,
    /// "runtime" | "build" | "dev"
    pub dependency_role: &'a str,
    /// The tier of the repository the update targets.
    pub tier: Criticality,
    /// If the update is driven by an advisory, its severity. `None`
    /// when there's no advisory in play.
    pub advisory_severity: Option<&'a str>,
}

/// The verdict of evaluating one update against one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// The rule matches this update.
    Hit,
    /// The rule does not match.
    Miss,
}

impl Rule {
    /// Does this rule apply to `update`? A rule with empty
    /// constraints matches every update; a rule with non-empty
    /// constraints matches only updates where every specified field
    /// matches.
    pub fn matches(&self, update: &UpdateRequest<'_>) -> Match {
        if !self.update_types.is_empty() && !self.update_types.iter().any(|t| t == update.update_type) {
            return Match::Miss;
        }
        if !self.dependency_roles.is_empty()
            && !self.dependency_roles.iter().any(|r| r == update.dependency_role)
        {
            return Match::Miss;
        }
        if !self.repository_tiers.is_empty()
            && !self.repository_tiers.iter().any(|t| t == tier_label(update.tier))
        {
            return Match::Miss;
        }
        if let Some(min_severity) = &self.advisory_severity_at_or_above {
            match update.advisory_severity {
                Some(actual) => {
                    if !severity_at_least(actual, min_severity) {
                        return Match::Miss;
                    }
                }
                None => return Match::Miss,
            }
        }
        Match::Hit
    }
}

/// The evaluator — given an update, walks the deny-list first, then
/// the allow-list, and returns the verdict.
#[derive(Debug, Clone, Default)]
pub struct AutoMergeEvaluator {
    pub allow: Vec<Rule>,
    pub deny: Vec<Rule>,
}

impl AutoMergeEvaluator {
    pub fn evaluate(&self, update: &UpdateRequest<'_>) -> Verdict {
        // Deny-list first. Any single hit short-circuits to Deny.
        for rule in &self.deny {
            if matches!(rule.matches(update), Match::Hit) {
                return Verdict::Deny {
                    reason: format!(
                        "deny rule matched (update_type={}, tier={}, role={})",
                        update.update_type,
                        tier_label(update.tier),
                        update.dependency_role,
                    ),
                };
            }
        }
        // Allow-list next. Empty allow-list is deny-by-default — every
        // tier refuses until an explicit allow rule is loaded. This
        // matches the architecture rule "Tier-0 repos require two-eyes
        // human merge approval": a missing allow-list is a *more*
        // conservative policy, not a *less* one.
        if self.allow.is_empty() {
            return Verdict::Deny {
                reason: "no allow-list configured; deny-by-default".to_owned(),
            };
        }
        for rule in &self.allow {
            if matches!(rule.matches(update), Match::Hit) {
                return Verdict::Allow {
                    reason: format!(
                        "allow rule matched (update_type={}, tier={}, role={})",
                        update.update_type,
                        tier_label(update.tier),
                        update.dependency_role,
                    ),
                };
            }
        }
        Verdict::Deny {
            reason: "no allow rule matched; conservative default".to_owned(),
        }
    }
}

/// The decision returned by `AutoMergeEvaluator::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow { reason: String },
    Deny { reason: String },
}

impl Verdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Verdict::Allow { .. })
    }
}

/// Map a `Criticality` to the canonical tier label string.
pub fn tier_label(tier: Criticality) -> &'static str {
    match tier {
        Criticality::Tier0 => TIER_0,
        Criticality::Tier1 => TIER_1,
        Criticality::Tier2 => TIER_2,
        Criticality::Tier3 => TIER_3,
    }
}

/// Severity ordering: low < medium < high < critical. Returns true if
/// `actual` is at or above `min` in the ordering.
pub fn severity_at_least(actual: &str, min: &str) -> bool {
    let rank = |s: &str| match s.to_ascii_lowercase().as_str() {
        "low" => 0,
        "medium" => 1,
        "high" => 2,
        "critical" => 3,
        _ => -1,
    };
    rank(actual) >= rank(min) && rank(actual) >= 0
}

/// Strict-mode filter: a rule with `tiers` set is *only* applied to
/// those tiers. Returns the set of tiers this rule applies to, or
/// `None` if the rule is tier-agnostic.
pub fn rule_tier_scope(rule: &Rule) -> Option<HashSet<String>> {
    if rule.repository_tiers.is_empty() {
        return None;
    }
    Some(rule.repository_tiers.iter().cloned().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tier0_update() -> UpdateRequest<'static> {
        UpdateRequest {
            update_type: "patch",
            dependency_role: "runtime",
            tier: Criticality::Tier0,
            advisory_severity: None,
        }
    }

    fn tier3_update() -> UpdateRequest<'static> {
        UpdateRequest {
            update_type: "patch",
            dependency_role: "runtime",
            tier: Criticality::Tier3,
            advisory_severity: None,
        }
    }

    #[test]
    fn empty_rule_matches_everything() {
        let r = Rule::default();
        assert_eq!(r.matches(&tier0_update()), Match::Hit);
        assert_eq!(r.matches(&tier3_update()), Match::Hit);
    }

    #[test]
    fn update_type_filter() {
        let r = Rule {
            update_types: vec!["minor".to_owned(), "major".to_owned()],
            ..Rule::default()
        };
        assert_eq!(r.matches(&tier0_update()), Match::Miss);
        let minor_update = UpdateRequest {
            update_type: "minor",
            ..tier0_update()
        };
        assert_eq!(r.matches(&minor_update), Match::Hit);
    }

    #[test]
    fn tier_filter() {
        let r = Rule {
            repository_tiers: vec!["tier-0".to_owned()],
            ..Rule::default()
        };
        assert_eq!(r.matches(&tier0_update()), Match::Hit);
        assert_eq!(r.matches(&tier3_update()), Match::Miss);
    }

    #[test]
    fn severity_filter_blocks_when_advisory_missing() {
        let r = Rule {
            advisory_severity_at_or_above: Some("high".to_owned()),
            ..Rule::default()
        };
        // No advisory — doesn't match.
        assert_eq!(r.matches(&tier0_update()), Match::Miss);
        let high_update = UpdateRequest {
            advisory_severity: Some("high"),
            ..tier0_update()
        };
        assert_eq!(r.matches(&high_update), Match::Hit);
    }

    #[test]
    fn severity_filter_ordering() {
        // low < medium < high < critical.
        assert!(!severity_at_least("low", "high"));
        assert!(severity_at_least("high", "high"));
        assert!(severity_at_least("critical", "high"));
        assert!(!severity_at_least("unknown", "low"));
    }

    #[test]
    fn evaluator_deny_short_circuits() {
        let mut e = AutoMergeEvaluator::default();
        e.allow.push(Rule {
            repository_tiers: vec!["tier-0".to_owned()],
            ..Rule::default()
        });
        e.deny.push(Rule {
            update_types: vec!["major".to_owned()],
            ..Rule::default()
        });
        let major_update = UpdateRequest {
            update_type: "major",
            ..tier0_update()
        };
        let v = e.evaluate(&major_update);
        assert!(!v.is_allowed(), "deny must short-circuit allow");
    }

    #[test]
    fn evaluator_empty_allow_list_is_deny_by_default() {
        // Empty allow-list must be deny-by-default — Tier-3 dev tooling
        // and Tier-0 production alike. Production bundles ship at
        // least one allow rule; an empty list is the conservative
        // posture.
        let e = AutoMergeEvaluator::default();
        assert!(!e.evaluate(&tier3_update()).is_allowed());
        assert!(!e.evaluate(&tier0_update()).is_allowed());
    }

    #[test]
    fn evaluator_tier0_with_empty_allow_is_denied() {
        let e = AutoMergeEvaluator::default();
        let v = e.evaluate(&tier0_update());
        assert!(!v.is_allowed());
    }

    #[test]
    fn tier_label_is_canonical() {
        assert_eq!(tier_label(Criticality::Tier0), "tier-0");
        assert_eq!(tier_label(Criticality::Tier1), "tier-1");
        assert_eq!(tier_label(Criticality::Tier2), "tier-2");
        assert_eq!(tier_label(Criticality::Tier3), "tier-3");
    }

    #[test]
    fn rule_tier_scope_returns_none_when_unset() {
        let r = Rule::default();
        assert!(rule_tier_scope(&r).is_none());
    }

    #[test]
    fn rule_tier_scope_returns_set_when_set() {
        let r = Rule {
            repository_tiers: vec!["tier-0".to_owned(), "tier-1".to_owned()],
            ..Rule::default()
        };
        let scope = rule_tier_scope(&r).unwrap();
        assert!(scope.contains("tier-0"));
        assert!(scope.contains("tier-1"));
        assert_eq!(scope.len(), 2);
    }
}
